"""Planning rules, slot accounting and risk arithmetic for the Exposure Stage 2 service."""
from __future__ import annotations

import versions

ECOSYSTEMS = versions.ECOSYSTEMS
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def has_version(ecosystem: str, text: str) -> bool:
    try:
        versions.order(ecosystem, text)
        return True
    except ValueError:
        return False


def inside(ecosystem: str, version: str, ranges: list[dict]) -> bool:
    at = versions.order(ecosystem, version)
    for one in ranges:
        intro = one["introduced"]
        fixed = one["fixed"]
        if intro is not None and at < versions.order(ecosystem, intro):
            continue
        if fixed is not None and at >= versions.order(ecosystem, fixed):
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


def cost(upgrades: list[dict]) -> int:
    """Slots taken: a plain upgrade takes one; non-plain upgrades of one package to the
    same semantic version share one slot across deployments."""
    grouped = {(u["ecosystem"], u["package"], versions.order(u["ecosystem"], u["version"]))
               for u in upgrades if u["ecosystem"] != "plain"}
    return len(grouped) + sum(1 for u in upgrades if u["ecosystem"] == "plain")


def build_plan(day: int, slots: int, deployments: dict, exposures: dict,
               advisories: dict, releases_by_key: dict, yanks: list,
               freezes: list) -> list[dict]:
    """Spec stage 2 starting policy with shared slots, yanks and freezes."""
    if slots <= 0:
        return []
    weekday = day % 7
    frozen = {fz["deployment_id"] for fz in freezes
              if fz["from"] <= day <= fz["until"]}
    yanked: dict[str, set] = {}
    for yank in yanks:
        key = f"{yank['ecosystem']}/{yank['package']}"
        yanked.setdefault(key, set()).add(
            versions.order(yank["ecosystem"], yank["version"]))

    available: dict[str, list[tuple]] = {}

    def targets(key: str, ecosystem: str) -> list[tuple]:
        rows = available.get(key)
        if rows is None:
            gone = yanked.get(key, ())
            rows = []
            for version in releases_by_key.get(key, ()):
                at = versions.order(ecosystem, version)
                if at not in gone:
                    rows.append((at, version))
            rows.sort(key=lambda row: row[0])
            available[key] = rows
        return rows

    candidates = []
    for deployment_id, held in exposures.items():
        dep = deployments.get(deployment_id)
        if dep is None or weekday not in dep["windows"] or deployment_id in frozen:
            continue
        for advisory_id, exposure in held.items():
            advisory = advisories.get(advisory_id)
            if advisory is None:
                continue
            ecosystem = exposure["ecosystem"]
            package = exposure["package"]
            key = f"{ecosystem}/{package}"
            running_at = versions.order(ecosystem, exposure["version"])
            ranges = advisory["ranges"]
            closes = False
            for at, version in targets(key, ecosystem):
                if at <= running_at:
                    continue
                if not inside(ecosystem, version, ranges):
                    closes = True
                    break
            if not closes:
                continue
            value = weight(dep["criticality"], advisory["severity"],
                           advisory["exploited_day"], day, exposure["fix_by"])
            candidates.append((-value, deployment_id, advisory_id, ecosystem,
                               package, key, exposure["version"], ranges))
    candidates.sort(key=lambda row: (row[0], row[1], row[2]))

    upgrades: list[dict] = []
    taken: set[tuple[str, str]] = set()
    for _negw, deployment_id, _advisory_id, ecosystem, package, key, running, \
            ranges in candidates:
        if (deployment_id, key) in taken:
            continue
        running_at = versions.order(ecosystem, running)
        chosen = None
        for at, version in targets(key, ecosystem):
            if at <= running_at:
                continue
            if inside(ecosystem, version, ranges):
                continue
            trial = upgrades + [{"deployment_id": deployment_id,
                                 "ecosystem": ecosystem, "package": package,
                                 "version": version}]
            if cost(trial) <= slots:
                chosen = version
                break
        if chosen is None:
            continue
        taken.add((deployment_id, key))
        upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                         "package": package, "version": chosen})
    return upgrades
