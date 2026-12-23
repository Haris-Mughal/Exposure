"""Planning rules and risk arithmetic for the Exposure Stage 1 service."""
from __future__ import annotations

import functools
import re

VERSION_RE = re.compile(
    r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


@functools.lru_cache(maxsize=None)
def parse_version(text: str) -> tuple[int, int, int]:
    found = VERSION_RE.fullmatch(text) if isinstance(text, str) else None
    if not found:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in found.groups())


def has_fixed_version(text: str) -> bool:
    return isinstance(text, str) and VERSION_RE.fullmatch(text) is not None


def inside(version: str, ranges: list[dict]) -> bool:
    at = parse_version(version)
    for one in ranges:
        intro = one["introduced"]
        fixed = one["fixed"]
        if intro is not None and at < parse_version(intro):
            continue
        if fixed is not None and at >= parse_version(fixed):
            continue
        return True
    return False


def fix_by(opened_day: int, severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def weight(criticality: int, severity: int, exploited_day, day: int,
           due: int | None) -> int:
    value = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        value *= 10
    if due is not None and day > due:
        value *= 5
    return value


def build_plan(day: int, slots: int, deployments: dict, exposures: dict,
               advisories: dict, releases_by_pkg: dict) -> list[dict]:
    """Spec 14 starting policy, which satisfies rules 3 and 4 of spec 1."""
    if slots <= 0:
        return []
    weekday = day % 7
    candidates = []
    for deployment_id, held in exposures.items():
        dep = deployments.get(deployment_id)
        if dep is None or weekday not in dep["windows"]:
            continue
        for advisory_id, exposure in held.items():
            package = exposure["package"]
            running = exposure["version"]
            adv = advisories.get(advisory_id)
            if adv is None:
                continue
            running_at = parse_version(running)
            target = None
            for version in releases_by_pkg.get(package, ()):
                if parse_version(version) <= running_at:
                    continue
                if not inside(version, adv["ranges"]):
                    target = version
                    break
            if target is None:
                continue
            w = weight(dep["criticality"], adv["severity"], adv["exploited_day"],
                       day, exposure["fix_by"])
            candidates.append((-w, deployment_id, advisory_id, package, target))
    candidates.sort(key=lambda row: (row[0], row[1], row[2]))
    upgrades: list[dict] = []
    taken: set[tuple[str, str]] = set()
    for _negw, deployment_id, _advisory_id, package, target in candidates:
        if len(upgrades) >= slots:
            break
        pair = (deployment_id, package)
        if pair in taken:
            continue
        taken.add(pair)
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": target})
    return upgrades
