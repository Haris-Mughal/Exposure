"""In-memory state machine and request pipeline for Exposure Stage 3."""
from __future__ import annotations

import copy
import gc
import hashlib
import hmac
import json
import re
import threading
from pathlib import Path
from urllib.parse import parse_qsl

import planner
import versions

# The service keeps acyclic JSON-like state; collect young garbage less often so a
# large quarter does not pay a full-heap generation-2 scan inside one request.
gc.set_threshold(7000, 20, 100000)

SERVICE_KEY4 = b"exposure-stage-4-export-integrity-key-c3f8e1a6d947"
SERVICE_KEY3 = b"exposure-stage-3-export-integrity-key-9e2c4b7a5d16"
SERVICE_KEY = b"exposure-stage-2-export-integrity-key-7d3a9c5e1b84"
LEGACY_KEY = b"exposure-stage-1-export-integrity-key-4f1c9a7e2b6d"
EXPORT_FORMAT4 = "exposure-stage-4-export"
EXPORT_FORMAT3 = "exposure-stage-3-export"
EXPORT_FORMAT = "exposure-stage-2-export"
LEGACY_FORMAT = "exposure-stage-1-export"
EXPORT_VERSION = 1
STATE_EVENT_KINDS = ("release", "advisory", "exploited", "scan", "change",
                     "token", "plan", "yank", "freeze", "amendment",
                     "withdrawal", "acceptance")

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DIGITS_RE = re.compile(r"[0-9]+")
ROLE_NAMES = ("feed", "scanner", "ops")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status = status
        self.code = code
        self.message = message
        super().__init__(message)

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def vfail(message: str = "invalid request"):
    raise ApiError(422, "validation_failed", message)


# --- value validators -------------------------------------------------------

def need_obj(value, name: str = "value") -> dict:
    if not isinstance(value, dict):
        vfail(f"{name} must be an object")
    return value


def need_list(value, name: str = "value") -> list:
    if not isinstance(value, list):
        vfail(f"{name} must be a list")
    return value


def need_str(value, name: str = "value") -> str:
    if not isinstance(value, str):
        vfail(f"{name} must be a string")
    return value


def need_nonempty_str(value, name: str = "value") -> str:
    if not isinstance(value, str) or value == "":
        vfail(f"{name} must be a non-empty string")
    return value


def need_int(value, name: str, lo: int | None = None,
             hi: int | None = None) -> int:
    if type(value) is not int:
        vfail(f"{name} must be an integer")
    if lo is not None and value < lo:
        vfail(f"{name} out of range")
    if hi is not None and value > hi:
        vfail(f"{name} out of range")
    return value


def need_keys(obj, required, optional=(), name: str = "object") -> None:
    need_obj(obj, name)
    keys = set(obj.keys())
    required_set = set(required)
    if not required_set <= keys or not keys <= (required_set | set(optional)):
        vfail(f"unexpected fields in {name}")


def v_id(value, name: str = "id") -> str:
    need_str(value, name)
    if not ID_RE.fullmatch(value):
        vfail(f"invalid {name}")
    return value


def v_pkg(value, name: str = "package") -> str:
    need_str(value, name)
    if not PKG_RE.fullmatch(value):
        vfail(f"invalid {name}")
    return value


def v_ecosystem(value, name: str = "ecosystem") -> str:
    if not isinstance(value, str) or value not in versions.ECOSYSTEMS:
        vfail(f"invalid {name}")
    return value


def v_version(value, ecosystem: str, name: str = "version") -> str:
    need_str(value, name)
    if not planner.has_version(ecosystem, value):
        vfail(f"invalid {name}")
    return value


def v_day(value) -> int:
    return need_int(value, "day", 0)


def v_slots(value) -> int:
    return need_int(value, "slots", 0, 1000)


def v_criticality(value) -> int:
    return need_int(value, "criticality", 1, 5)


def v_windows(value) -> list[int]:
    need_list(value, "windows")
    if not value:
        vfail("windows must not be empty")
    seen = set()
    out = []
    for one in value:
        if type(one) is not int or one < 0 or one > 6:
            vfail("invalid window")
        if one in seen:
            vfail("duplicate window")
        seen.add(one)
        out.append(one)
    return out


def v_ranges(value, ecosystem: str) -> list[dict]:
    need_list(value, "ranges")
    if not (1 <= len(value) <= 10):
        vfail("ranges must hold 1 to 10 ranges")
    out = []
    for one in value:
        need_keys(one, ("introduced", "fixed"), name="range")
        intro = one["introduced"]
        fixed = one["fixed"]
        if intro is not None:
            v_version(intro, ecosystem, "introduced")
        if fixed is not None:
            v_version(fixed, ecosystem, "fixed")
        if intro is not None and fixed is not None:
            if not versions.order(ecosystem, intro) < versions.order(ecosystem, fixed):
                vfail("introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


def v_requires(value, ecosystem: str, own_package: str) -> list[dict]:
    need_list(value, "requires")
    if len(value) > 10:
        vfail("requires must hold at most 10 requirements")
    seen: set[str] = set()
    out: list[dict] = []
    for one in value:
        need_keys(one, ("package", "range"), name="requirement")
        package = v_pkg(one["package"], "required package")
        if package == own_package:
            vfail("a release cannot require itself")
        if package in seen:
            vfail("duplicate requirement package")
        seen.add(package)
        rng = one["range"]
        need_keys(rng, ("introduced", "fixed"), name="range")
        intro = rng["introduced"]
        fixed = rng["fixed"]
        if intro is not None:
            v_version(intro, ecosystem, "introduced")
        if fixed is not None:
            v_version(fixed, ecosystem, "fixed")
        if intro is not None and fixed is not None:
            if not versions.order(ecosystem, intro) < versions.order(ecosystem, fixed):
                vfail("introduced must be older than fixed")
        out.append({"package": package,
                    "range": {"introduced": intro, "fixed": fixed}})
    return out


def split_pkg_key(key, name: str = "packages") -> tuple[str, str]:
    if not isinstance(key, str):
        vfail(f"invalid {name} key")
    parts = key.split("/")
    if len(parts) != 2:
        vfail(f"invalid {name} key")
    ecosystem, package = parts
    v_ecosystem(ecosystem)
    v_pkg(package)
    return ecosystem, package


def parse_body_object(body_bytes: bytes) -> dict:
    if not body_bytes:
        vfail("request body is required")
    try:
        text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        vfail("body is not UTF-8")

    def pairs_hook(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate key")
        return dict(pairs)

    def reject_constant(_text):
        raise ValueError("invalid constant")

    try:
        obj = json.loads(text, object_pairs_hook=pairs_hook,
                         parse_constant=reject_constant)
    except ValueError:
        vfail("malformed JSON body")
    if not isinstance(obj, dict):
        vfail("body must be a JSON object")
    return obj


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def request_day(event: dict) -> int:
    kind = event["t"]
    if kind in ("release", "yank", "freeze"):
        return event["rec"]["day"]
    if kind == "advisory":
        return event["rec"]["published_day"]
    if kind == "plan":
        return event["plan"]["day"]
    if kind == "acceptance":
        return event["from"]
    return event["day"]


class Engine:
    """Derived exposure timelines and read views for a basis plus a prefix of events."""

    def __init__(self, basis: dict, tops_cache: dict | None = None):
        self._tops_cache = {} if tops_cache is None else tops_cache
        self._pkg_names: dict[str, str] = {}
        self._scan_cand: dict[tuple, tuple] = {}
        self._union_cache: dict[str, list] = {}
        self.base_deps: dict[str, dict] = {}
        self.seed_scan: dict[str, tuple] = {}
        self.imported_exposures: dict[str, list] = {}
        self.adv_meta: dict[str, dict] = {}
        self.adv_key: dict[str, str] = {}
        self.adv_eco: dict[str, str] = {}
        self.adv_by_pkg: dict[str, list] = {}
        self.adv_revisions: dict[str, list] = {}
        self.adv_gone: dict[str, tuple] = {}
        self.exploited: dict[str, int | None] = {}
        self.releases: dict[str, dict] = {}
        self.scan_moments: dict[str, list] = {}
        self.changes: dict[str, list] = {}
        self.acceptances: dict[tuple, list] = {}
        self.dep_keys: dict[str, set] = {}
        self.key_deps: dict[str, set] = {}
        self.timeline_cache: dict[str, list] = {}
        self.rows_cache: dict[int, list] = {}
        self.crit_cache: dict[int, dict] = {}
        self.win_cache: dict[int, dict] = {}
        self._init_basis(basis)

    def _add_runner(self, dep: str, key: str) -> None:
        self.dep_keys.setdefault(dep, set()).add(key)
        self.key_deps.setdefault(key, set()).add(dep)

    def _init_basis(self, basis: dict) -> None:
        if basis["kind"] == "reset":
            for row in basis["reset"]["deployments"]:
                dep = row["deployment_id"]
                self.base_deps[dep] = {
                    "team_id": row["team_id"],
                    "criticality": row["criticality"],
                    "windows": list(row["windows"]),
                }
            return
        state = basis["state"]
        floor = basis["floor_day"]
        for dep, row in state["deployments"].items():
            self.base_deps[dep] = {
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
            }
            packages = dict(row["packages"])
            self.seed_scan[dep] = (floor, 0, packages, row["last_scan_day"])
            self.dep_keys.setdefault(dep, set())
            for key in packages:
                self._add_runner(dep, key)
        for exp in state["exposures"]:
            dep = exp["deployment_id"]
            key = f"{exp['ecosystem']}/{exp['package']}"
            self.imported_exposures.setdefault(dep, []).append(copy.deepcopy(exp))
            self._add_runner(dep, key)
        for advisory_id, row in state["advisories"].items():
            key = f"{row['ecosystem']}/{row['package']}"
            self.adv_meta[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": row["ecosystem"],
                "package": row["package"], "published_day": row["published_day"],
                "likelihood": row["likelihood"],
            }
            self.adv_key[advisory_id] = f"{row['ecosystem']}/{row['package']}"
            self.adv_eco[advisory_id] = row["ecosystem"]
            ranges = copy.deepcopy(row["ranges"])
            self.adv_revisions[advisory_id] = [
                (0, -1, ranges, row["severity"],
                 self._ordered_ranges(ranges, row["ecosystem"]))]
            self.adv_by_pkg.setdefault(key, []).append(advisory_id)
            self.exploited[advisory_id] = row.get("exploited_day")
        for rel in state["releases"]:
            key = f"{rel['ecosystem']}/{rel['package']}"
            at = versions.order(rel["ecosystem"], rel["version"])
            self.releases.setdefault(key, {})[at] = tuple(
                f"{rel['ecosystem']}/{req['package']}"
                for req in rel.get("requires", []))

    def _invalidate_key(self, key: str) -> None:
        for dep in self.key_deps.get(key, ()):
            self.timeline_cache.pop(dep, None)

    def apply_event(self, ev: dict, seq: int) -> None:
        self.rows_cache.clear()
        self.crit_cache.clear()
        self.win_cache.clear()
        kind = ev["t"]
        if kind == "release":
            rec = ev["rec"]
            key = f"{rec['ecosystem']}/{rec['package']}"
            at = versions.order(rec["ecosystem"], rec["version"])
            self.releases.setdefault(key, {})[at] = tuple(
                f"{rec['ecosystem']}/{req['package']}"
                for req in rec.get("requires", []))
        elif kind == "advisory":
            self._scan_cand.clear()
            self._union_cache.clear()
            rec = ev["rec"]
            advisory_id = rec["advisory_id"]
            key = f"{rec['ecosystem']}/{rec['package']}"
            self.adv_meta[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": rec["ecosystem"],
                "package": rec["package"], "published_day": rec["published_day"],
                "likelihood": rec["likelihood"],
            }
            self.adv_key[advisory_id] = f"{rec['ecosystem']}/{rec['package']}"
            self.adv_eco[advisory_id] = rec["ecosystem"]
            ranges = copy.deepcopy(rec["ranges"])
            self.adv_revisions[advisory_id] = [
                (rec["published_day"], seq, ranges, rec["severity"],
                 self._ordered_ranges(ranges, rec["ecosystem"]))]
            self.adv_by_pkg.setdefault(key, []).append(advisory_id)
            self.exploited[advisory_id] = None
            self._advance_advisory(advisory_id, rec["published_day"], seq, key)
        elif kind == "amendment":
            self._scan_cand.clear()
            self._union_cache.clear()
            advisory_id = ev["advisory_id"]
            meta = self.adv_meta[advisory_id]
            key = f"{meta['ecosystem']}/{meta['package']}"
            revs = self.adv_revisions[advisory_id]
            ranges, severity, ordered = revs[-1][2], revs[-1][3], revs[-1][4]
            if "ranges" in ev:
                ranges = copy.deepcopy(ev["ranges"])
                ordered = self._ordered_ranges(ranges, meta["ecosystem"])
            if "severity" in ev:
                severity = ev["severity"]
            revs.append((ev["day"], seq, ranges, severity, ordered))
            self._advance_advisory(advisory_id, ev["day"], seq, key)
        elif kind == "withdrawal":
            advisory_id = ev["advisory_id"]
            meta = self.adv_meta[advisory_id]
            key = f"{meta['ecosystem']}/{meta['package']}"
            self.adv_gone[advisory_id] = (ev["day"], seq)
            self._advance_advisory(advisory_id, ev["day"], seq, key)
        elif kind == "exploited":
            since = ev["since"] if "since" in ev else ev["day"]
            self.exploited[ev["advisory_id"]] = since
        elif kind == "scan":
            dep = ev["deployment_id"]
            packages = dict(ev["packages"])
            self.scan_moments.setdefault(dep, []).append(
                (ev["day"], seq, packages))
            for key in packages:
                self._add_runner(dep, key)
            self.timeline_cache.pop(dep, None)
        elif kind == "change":
            self.changes.setdefault(ev["deployment_id"], []).append(
                (ev["day"], seq, ev.get("criticality"), ev.get("windows")))
        elif kind == "acceptance":
            pair = (ev["deployment_id"], ev["advisory_id"])
            self.acceptances.setdefault(pair, []).append(
                (ev["from"], ev["until"]))

    def _scan_advisories(self, key: str, at: tuple) -> tuple:
        ck = (key, at)
        cached = self._scan_cand.get(ck)
        if cached is not None:
            return cached
        out = []
        union_cache = self._union_cache
        for aid in self.adv_by_pkg.get(key, ()):
            union = union_cache.get(aid)
            if union is None:
                union = []
                for rev in self.adv_revisions.get(aid, ()):
                    union.extend(rev[4])
                union_cache[aid] = union
            for intro, fixed in union:
                if (intro is None or at >= intro) and (fixed is None or at < fixed):
                    out.append(aid)
                    break
        result = tuple(out)
        self._scan_cand[ck] = result
        return result

    @staticmethod
    def _ordered_ranges(ranges, ecosystem: str) -> list:
        out = []
        for one in ranges:
            intro = one["introduced"]
            fixed = one["fixed"]
            out.append((None if intro is None else
                        versions.order(ecosystem, intro),
                        None if fixed is None else
                        versions.order(ecosystem, fixed)))
        return out

    def _covering(self, advisory_id: str, at: tuple):
        gone = self.adv_gone.get(advisory_id)
        if gone is not None and gone <= at:
            return None
        for day, seq, ranges, severity, ordered in reversed(
                self.adv_revisions.get(advisory_id, ())):
            if (day, seq) <= at:
                return ranges, severity, ordered
        return None

    def severity_on(self, advisory_id: str, day: int):
        for rday, _seq, _ranges, severity, _ordered in reversed(
                self.adv_revisions.get(advisory_id, ())):
            if rday <= day:
                return severity
        return None

    def _tops_for(self, running: dict) -> dict:
        sig = frozenset(running.items())
        cached = self._tops_cache.get(sig)
        if cached is not None:
            return cached
        edges: dict[str, tuple] = {}
        releases = self.releases
        order = versions.order
        names = self._pkg_names
        for key, version in running.items():
            name = names.get(key)
            if name is None:
                name = key.split("/", 1)[1]
                names[key] = name
            ecosystem = key.split("/", 1)[0]
            try:
                at = order(ecosystem, version)
            except ValueError:
                edges[key] = ()
                continue
            reqs = releases.get(key, {}).get(at)
            if not reqs:
                edges[key] = ()
                continue
            edges[key] = tuple(dep for dep in reqs if dep in running)
        required: set[str] = set()
        for found in edges.values():
            required.update(found)
        via: dict[str, list] = {key: [] for key in running}
        for top in running:
            if top in required:
                continue
            name = names[top]
            seen: set = set()
            stack = [top]
            while stack:
                key = stack.pop()
                if key in seen:
                    continue
                seen.add(key)
                via[key].append(name)
                deps = edges[key]
                if deps:
                    stack.extend(deps)
        result = {key: (v[0],) if len(v) == 1 else tuple(sorted(v))
                  for key, v in via.items()}
        self._tops_cache[sig] = result
        return result

    def _evaluate(self, state: dict, advisory_id: str, day: int,
                  seq: int) -> None:
        meta = self.adv_meta.get(advisory_id)
        if meta is None:
            return
        key = f"{meta['ecosystem']}/{meta['package']}"
        running = state["running"]
        version = running.get(key)
        held = state["held"]
        if version is None:
            record = held.pop(advisory_id, None)
            if record is not None:
                record["closed_day"] = day
            return
        cov = self._covering(advisory_id, (day, seq))
        if cov is None:
            record = held.pop(advisory_id, None)
            if record is not None:
                record["closed_day"] = day
            return
        at = versions.order(meta["ecosystem"], version)
        covered = False
        for intro, fixed in cov[2]:
            if (intro is None or at >= intro) and (fixed is None or at < fixed):
                covered = True
                break
        if not covered:
            record = held.pop(advisory_id, None)
            if record is not None:
                record["closed_day"] = day
            return
        record = held.get(advisory_id)
        if record is None:
            record = {"advisory_id": advisory_id, "key": key,
                      "opened_day": day, "closed_day": None, "changes": []}
            held[advisory_id] = record
            state["made"].append(record)
        via = list(state["tops"].get(key, []))
        changes = record["changes"]
        if changes and changes[-1][0] == day:
            changes.pop()
        if not changes or changes[-1][1] != version or changes[-1][2] != via:
            changes.append([day, version, via])

    def _advance_advisory(self, advisory_id: str, day: int, seq: int,
                          key: str) -> None:
        for dep in list(self.key_deps.get(key, ())):
            state = self.timeline_cache.get(dep)
            if state is None or not state["started"]:
                continue
            self._evaluate(state, advisory_id, day, seq)

    def _build_moments(self, dep: str):
        moments: list[tuple] = []
        seed = self.seed_scan.get(dep)
        if seed is not None:
            moments.append((seed[0], 0, 0, None, dict(seed[2])))
        for day, seq, packages in self.scan_moments.get(dep, ()):
            moments.append((day, seq, 1, None, packages))
        advs: set[str] = set()
        adv_by_pkg = self.adv_by_pkg
        for key in self.dep_keys.get(dep, ()):
            advs.update(adv_by_pkg.get(key, ()))
        revs_by = self.adv_revisions
        gone_by = self.adv_gone
        active: dict[str, list | None] = {}
        for aid in advs:
            revs = revs_by.get(aid)
            active[aid] = None
            if revs:
                start = 0
                first = revs[0]
                if first[1] == -1:
                    active[aid] = first[4]
                    start = 1
                elif first[1] >= 1:
                    moments.append((first[0], first[1], 2, aid, first[4]))
                    start = 1
                for rday, rseq, _ranges, _severity, ordered in revs[start:]:
                    if rseq >= 1:
                        moments.append((rday, rseq, 2, aid, ordered))
            gone = gone_by.get(aid)
            if gone is not None and gone[1] >= 1:
                moments.append((gone[0], gone[1], 2, aid, None))
        moments.sort()
        return moments, active

    def _build_new_moments(self, dep: str, min_seq: int) -> list[tuple]:
        moments: list[tuple] = []
        for day, seq, packages in self.scan_moments.get(dep, ()):
            if seq >= min_seq:
                moments.append((day, seq, 1, None, packages))
        adv_by_pkg = self.adv_by_pkg
        advs: set[str] = set()
        for key in self.dep_keys.get(dep, ()):
            advs.update(adv_by_pkg.get(key, ()))
        revs_by = self.adv_revisions
        gone_by = self.adv_gone
        for aid in advs:
            for rday, rseq, _ranges, _severity, ordered in revs_by.get(aid, ()):
                if rseq >= min_seq:
                    moments.append((rday, rseq, 2, aid, ordered))
            gone = gone_by.get(aid)
            if gone is not None and gone[1] >= min_seq:
                moments.append((gone[0], gone[1], 2, aid, None))
        moments.sort()
        return moments

    def _process_moments(self, dep: str, state: dict, moments: list[tuple],
                         active: dict, started: bool,
                         owned: set | None = None) -> None:
        made = state["made"]
        held = state["held"]
        running: dict = state["running"]
        tops: dict = state["tops"]
        imported = self.imported_exposures.get(dep, ())
        order = versions.order
        adv_key = self.adv_key
        adv_eco = self.adv_eco
        adv_by_pkg = self.adv_by_pkg

        made_pos = state.get("_pos")

        def own(record):
            if owned is None or id(record) in owned:
                return record
            clone = dict(record)
            clone["changes"] = [list(ch) for ch in record["changes"]]
            pos = made_pos[id(record)]
            made[pos] = clone
            made_pos[id(clone)] = pos
            owned.add(id(clone))
            return clone

        def evaluate(aid, day, run, tops_map) -> None:
            key = adv_key[aid]
            version = run.get(key)
            if version is None:
                record = held.pop(aid, None)
                if record is not None:
                    record = own(record)
                    record["closed_day"] = day
                return
            ordered = active.get(aid)
            if ordered is None:
                record = held.pop(aid, None)
                if record is not None:
                    record = own(record)
                    record["closed_day"] = day
                return
            at = order(adv_eco[aid], version)
            covered = False
            for intro, fixed in ordered:
                if (intro is None or at >= intro) and (fixed is None or at < fixed):
                    covered = True
                    break
            if not covered:
                record = held.pop(aid, None)
                if record is not None:
                    record = own(record)
                    record["closed_day"] = day
                return
            record = held.get(aid)
            if record is None:
                record = {"advisory_id": aid, "key": key,
                          "opened_day": day, "closed_day": None, "changes": []}
                held[aid] = record
                if made_pos is not None:
                    made_pos[id(record)] = len(made)
                    if owned is not None:
                        owned.add(id(record))
                made.append(record)
            elif owned is not None and id(record) not in owned:
                record = own(record)
                held[aid] = record
            via = tops_map.get(key, ())
            changes = record["changes"]
            if changes and changes[-1][0] == day:
                changes.pop()
            if not changes or changes[-1][1] != version or changes[-1][2] != via:
                changes.append([day, version, via])

        for day, seq, kind, aid, data in moments:
            if kind == 0:
                running = dict(data)
                tops = self._tops_for(running)
                state["running"] = running
                state["tops"] = tops
                started = True
                for exp in imported:
                    eaid = exp["advisory_id"]
                    if eaid in held:
                        continue
                    key = exp["ecosystem"] + "/" + exp["package"]
                    record = {
                        "advisory_id": eaid, "key": key,
                        "opened_day": exp["opened_day"], "closed_day": None,
                        "changes": [[exp["opened_day"], exp["version"],
                                     list(tops.get(key, ()))]],
                    }
                    held[eaid] = record
                    made.append(record)
            elif kind == 1:
                old_running = running
                old_tops = tops
                new_running = dict(data)
                new_tops = self._tops_for(new_running)
                running = new_running
                tops = new_tops
                state["running"] = running
                state["tops"] = tops
                started = True
                changed_keys = {key for key in set(old_running) | set(new_running)
                                if old_running.get(key) != new_running.get(key)}
                check: set[str] = set()
                for key in changed_keys:
                    if key not in new_running:
                        continue
                    version = new_running[key]
                    if key in adv_by_pkg:
                        try:
                            at = order(key.split("/", 1)[0], version)
                        except ValueError:
                            at = None
                        if at is not None:
                            check.update(self._scan_advisories(key, at))
                for haid in held:
                    if haid in check:
                        continue
                    hkey = adv_key.get(haid)
                    if hkey is None:
                        continue
                    if hkey in changed_keys:
                        check.add(haid)
                    elif old_tops.get(hkey, []) != new_tops.get(hkey, []):
                        check.add(haid)
                for changed in check:
                    evaluate(changed, day, running, tops)
            else:
                active[aid] = data
                if not started:
                    continue
                key = adv_key.get(aid)
                if key not in running and aid not in held:
                    continue
                evaluate(aid, day, running, tops)
        state["running"] = running
        state["tops"] = tops
        state["started"] = started
        state["_active"] = active

    def _timeline_state(self, dep: str) -> dict:
        cached = self.timeline_cache.get(dep)
        if cached is not None:
            return cached
        state = {"made": [], "held": {}, "running": {}, "tops": {},
                 "started": False, "_active": {}, "_last": (-1, -1)}
        moments, active = self._build_moments(dep)
        self._process_moments(dep, state, moments, active, False)
        if moments:
            state["_last"] = max((m[0], m[1]) for m in moments)
        self.timeline_cache[dep] = state
        return state

    def _reuse_timeline(self, dep: str, prev: dict, base_cut: int) -> None:
        new_moments = self._build_new_moments(dep, base_cut + 1)
        if not new_moments:
            self.timeline_cache[dep] = prev
            return
        prev_last = prev["_last"]
        if (new_moments[0][0], new_moments[0][1]) < prev_last:
            self._timeline_state(dep)
            return
        made = list(prev["made"])
        held = dict(prev["held"])
        has_adv = False
        for moment in new_moments:
            if moment[2] == 2:
                has_adv = True
                break
        active = (dict(prev.get("_active", {})) if has_adv
                  else prev.get("_active", {}))
        state = {"made": made, "held": held,
                 "running": prev["running"],
                 "tops": prev["tops"], "started": prev["started"],
                 "_active": active,
                 "_last": prev_last,
                 "_pos": {id(rec): index
                          for index, rec in enumerate(made)}}
        self._process_moments(dep, state, new_moments, active,
                              state["started"], set())
        state.pop("_pos", None)
        state["_last"] = max((m[0], m[1]) for m in new_moments)
        if prev_last > state["_last"]:
            state["_last"] = prev_last
        self.timeline_cache[dep] = state

    def _timeline(self, dep: str) -> list:
        return self._timeline_state(dep)["made"]

    def rows_at(self, day: int) -> list[dict]:
        cached = self.rows_cache.get(day)
        if cached is not None:
            return cached
        rows: list[dict] = []
        for dep in sorted(self.base_deps):
            for record in self._timeline(dep):
                if record["opened_day"] > day:
                    continue
                if record["closed_day"] is not None and \
                        record["closed_day"] <= day:
                    continue
                change = None
                for item in record["changes"]:
                    if item[0] <= day:
                        change = item
                    else:
                        break
                if change is None:
                    continue
                advisory_id = record["advisory_id"]
                meta = self.adv_meta.get(advisory_id)
                if meta is None:
                    continue
                severity = self.severity_on(advisory_id, day)
                if severity is None:
                    continue
                due = planner.fix_by(record["opened_day"], severity)
                exploited_day = self.exploited.get(advisory_id)
                exploited = exploited_day is not None and exploited_day <= day
                until = None
                for start, end in self.acceptances.get((dep, advisory_id), ()):
                    if start <= day <= end and (until is None or end > until):
                        until = end
                rows.append({
                    "deployment_id": dep, "advisory_id": advisory_id,
                    "ecosystem": meta["ecosystem"], "package": meta["package"],
                    "version": change[1], "via": list(change[2]),
                    "opened_day": record["opened_day"], "fix_by": due,
                    "exploited": exploited,
                    "overdue": day > due and until is None,
                    "accepted_until": until,
                })
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        self.rows_cache[day] = rows
        return rows

    def _crit_map(self, day: int) -> dict:
        cached = self.crit_cache.get(day)
        if cached is not None:
            return cached
        values = {dep: row["criticality"] for dep, row in self.base_deps.items()}
        for dep, rows in self.changes.items():
            if dep not in values:
                continue
            value = values[dep]
            for cday, _seq, criticality, _windows in rows:
                if cday <= day and criticality is not None:
                    value = criticality
            values[dep] = value
        self.crit_cache[day] = values
        return values

    def _win_map(self, day: int) -> dict:
        cached = self.win_cache.get(day)
        if cached is not None:
            return cached
        values = {dep: list(row["windows"]) for dep, row in self.base_deps.items()}
        for dep, rows in self.changes.items():
            if dep not in values:
                continue
            value = values[dep]
            for cday, _seq, _criticality, windows in rows:
                if cday <= day and windows is not None:
                    value = list(windows)
            values[dep] = value
        self.win_cache[day] = values
        return values

    def summary_at(self, day: int) -> dict:
        crit = self._crit_map(day)
        open_count = overdue = exploited_open = risk = 0
        for row in self.rows_at(day):
            open_count += 1
            if row["overdue"]:
                overdue += 1
            if row["exploited"]:
                exploited_open += 1
            if row["accepted_until"] is None:
                severity = self.severity_on(row["advisory_id"], day)
                exploited_day = self.exploited.get(row["advisory_id"]) \
                    if row["exploited"] else None
                risk += planner.weight(
                    crit.get(row["deployment_id"], 1), severity,
                    exploited_day, day, row["fix_by"])
        return {"day": day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def deployment_at(self, dep: str, day: int):
        candidates = []
        seed = self.seed_scan.get(dep)
        if seed is not None and seed[0] <= day:
            candidates.append((seed[0], 0, seed[2]))
        for sday, seq, packages in self.scan_moments.get(dep, ()):
            if sday <= day:
                candidates.append((sday, seq, packages))
        if candidates:
            best = max(candidates, key=lambda item: (item[0], item[1]))
            packages = dict(best[2])
        else:
            packages = {}
        last_days = [sday for sday, _seq, _packages in
                     self.scan_moments.get(dep, ()) if sday <= day]
        if seed is not None and seed[3] is not None and seed[3] <= day:
            last_days.append(seed[3])
        last_scan = max(last_days) if last_days else None
        return packages, last_scan

    def has_open(self, dep: str, advisory_id: str, day: int) -> bool:
        for record in self._timeline(dep):
            if record["advisory_id"] == advisory_id and \
                    record["opened_day"] <= day and \
                    (record["closed_day"] is None or record["closed_day"] > day):
                return True
        return False


class Service:
    def __init__(self, store):
        self.store = store
        self.lock = threading.RLock()
        self._clear_state()
        for event in store.load():
            self._apply_event(event)

    # --- state -------------------------------------------------------------

    def _clear_state(self) -> None:
        self.teams: dict[str, str] = {}
        self.role_tokens: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        self.token_index: dict[str, str] = {}
        self.deployments: dict[str, dict] = {}
        self.changes: list[dict] = []
        self.releases: list[dict] = []
        self.release_orders: set[tuple[str, tuple]] = set()
        self.releases_by_pkg: dict[str, list[str]] = {}
        self.advisories: dict[str, dict] = {}
        self.advisories_by_pkg: dict[str, list[str]] = {}
        self.scans: list[dict] = []
        self.token_history: list[dict] = []
        self.exposures: dict[str, dict[str, dict]] = {}
        self.plans: list[dict] = []
        self.plan_days: set[int] = set()
        self.yanks: list[dict] = []
        self.yanked_orders: set[tuple[str, tuple]] = set()
        self.freezes: list[dict] = []
        self.highest_day = 0
        self.idem: dict[tuple[str, str], dict] = {}
        self.release_requires: dict[str, dict[tuple, list]] = {}
        self.basis: dict = {"kind": "reset", "reset": {
            "teams": [], "deployments": [], "feed_token": "",
            "scanner_token": "", "ops_token": ""}}
        self.events: list[dict] = []
        self.floor_day: int | None = None
        self.import_day: int | None = None
        self.import_index: int = 0
        self.engine: Engine | None = None
        self.version: int = 0
        self._prefix_cache: dict[tuple, Engine] = {}
        self._prefix_by_cut: dict[int, Engine] = {}
        self._tops_cache: dict = {}

    def _load_reset(self, reset: dict) -> None:
        self._clear_state()
        self.role_tokens = {
            "feed": reset["feed_token"],
            "scanner": reset["scanner_token"],
            "ops": reset["ops_token"],
        }
        for role, token in self.role_tokens.items():
            self.token_index[token] = role
            self.used_tokens.add(token)
        for row in reset["teams"]:
            self.teams[row["team_id"]] = row["token"]
            self.token_index[row["token"]] = "team:" + row["team_id"]
            self.used_tokens.add(row["token"])
        for row in reset["deployments"]:
            self.deployments[row["deployment_id"]] = {
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": {},
                "last_scan_day": None,
                "_best_scan": None,
            }

    @staticmethod
    def _pkg_key(ecosystem: str, package: str) -> str:
        return f"{ecosystem}/{package}"

    def _add_release(self, rec: dict) -> None:
        ecosystem, package, version, day = (rec["ecosystem"], rec["package"],
                                            rec["version"], rec["day"])
        key = self._pkg_key(ecosystem, package)
        at = versions.order(ecosystem, version)
        requires = copy.deepcopy(rec.get("requires", []))
        self.releases.append({"ecosystem": ecosystem, "package": package,
                              "version": version, "day": day,
                              "requires": requires})
        self.release_orders.add((key, at))
        self.release_requires.setdefault(key, {})[at] = copy.deepcopy(requires)
        found = self.releases_by_pkg.setdefault(key, [])
        index = 0
        while index < len(found) and versions.order(ecosystem, found[index]) < at:
            index += 1
        if index == len(found) or versions.order(ecosystem, found[index]) != at:
            found.insert(index, version)

    def _requires_for(self, key: str, version: str) -> list[dict]:
        ecosystem = key.split("/", 1)[0]
        try:
            at = versions.order(ecosystem, version)
        except ValueError:
            return []
        return self.release_requires.get(key, {}).get(at, [])

    def _release_spelling(self, key: str, at: tuple) -> str | None:
        ecosystem = key.split("/")[0]
        for version in self.releases_by_pkg.get(key, ()):
            if versions.order(ecosystem, version) == at:
                return version
        return None

    def _add_advisory(self, rec: dict) -> None:
        record = copy.deepcopy(rec)
        record.setdefault("amended_day", None)
        record.setdefault("withdrawn_day", None)
        advisory_id = record["advisory_id"]
        self.advisories[advisory_id] = record
        key = self._pkg_key(record["ecosystem"], record["package"])
        self.advisories_by_pkg.setdefault(key, []).append(advisory_id)

    def _apply_scan(self, deployment_id: str, day: int, packages: dict,
                    seq: int = 1) -> None:
        dep = self.deployments[deployment_id]
        best = dep.get("_best_scan")
        if best is None or (day, seq) > best:
            dep["packages"] = dict(packages)
            dep["_best_scan"] = (day, seq)
        previous = dep["last_scan_day"]
        dep["last_scan_day"] = day if previous is None else max(previous, day)
        self.scans.append({"deployment_id": deployment_id, "day": day,
                           "packages": dict(packages)})

    def _apply_change(self, deployment_id: str, day: int, criticality,
                      windows) -> None:
        dep = self.deployments[deployment_id]
        entry = {"deployment_id": deployment_id, "day": day}
        if criticality is not None:
            dep["criticality"] = criticality
            entry["criticality"] = criticality
        if windows is not None:
            dep["windows"] = list(windows)
            entry["windows"] = list(windows)
        self.changes.append(entry)

    def _apply_token(self, caller_kind: str, target: str, new_token: str,
                     day: int) -> None:
        if caller_kind == "role":
            old = self.role_tokens[target]
            self.role_tokens[target] = new_token
            self.token_index.pop(old, None)
            self.token_index[new_token] = target
        else:
            old = self.teams[target]
            self.teams[target] = new_token
            self.token_index.pop(old, None)
            self.token_index[new_token] = "team:" + target
        self.used_tokens.add(old)
        self.used_tokens.add(new_token)
        self.token_history.append({
            "caller_kind": caller_kind, "target": target, "old_token": old,
            "new_token": new_token, "day": day,
        })

    def _apply_yank(self, rec: dict) -> None:
        record = copy.deepcopy(rec)
        self.yanks.append(record)
        key = self._pkg_key(record["ecosystem"], record["package"])
        self.yanked_orders.add(
            (key, versions.order(record["ecosystem"], record["version"])))

    def _apply_freeze(self, rec: dict) -> None:
        self.freezes.append(copy.deepcopy(rec))

    def _load_state(self, state: dict) -> None:
        self._clear_state()
        self.role_tokens = dict(state["role_tokens"])
        self.teams = dict(state["teams"])
        self.used_tokens = set(state["used_tokens"])
        for role, token in self.role_tokens.items():
            self.token_index[token] = role
        for team_id, token in self.teams.items():
            self.token_index[token] = "team:" + team_id
        self.highest_day = state["highest_day"]
        for deployment_id, row in state["deployments"].items():
            last_scan = row["last_scan_day"]
            self.deployments[deployment_id] = {
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": dict(row["packages"]),
                "last_scan_day": last_scan,
                "_best_scan": None,
            }
        for rel in state["releases"]:
            self._add_release(rel)
        self.changes = copy.deepcopy(state["changes"])
        self.advisories = copy.deepcopy(state["advisories"])
        for adv in self.advisories.values():
            adv.setdefault("amended_day", None)
            adv.setdefault("withdrawn_day", None)
        for advisory_id, adv in self.advisories.items():
            key = self._pkg_key(adv["ecosystem"], adv["package"])
            self.advisories_by_pkg.setdefault(key, []).append(advisory_id)
        self.scans = copy.deepcopy(state["scans"])
        self.token_history = copy.deepcopy(state["token_history"])
        for exp in state["exposures"]:
            held = self.exposures.setdefault(exp["deployment_id"], {})
            held[exp["advisory_id"]] = {
                "ecosystem": exp["ecosystem"], "package": exp["package"],
                "version": exp["version"],
                "opened_day": exp["opened_day"], "fix_by": exp["fix_by"],
            }
        for plan in state["plans"]:
            record = copy.deepcopy(plan)
            self.plans.append(record)
            self.plan_days.add(record["day"])
        for yank in state.get("yanks", ()):
            self._apply_yank(yank)
        for freeze in state.get("freezes", ()):
            self._apply_freeze(freeze)

    def _apply_basis(self, basis: dict) -> None:
        if basis["kind"] == "reset":
            self._load_reset(basis["reset"])
        else:
            self._load_state(basis["state"])
        self.basis = copy.deepcopy(basis)
        self.events = []
        self._snap_cache = {}
        self.floor_day = basis["floor_day"] if basis["kind"] == "import" else None
        self.import_day = None
        self.import_index = 0
        self._prefix_cache = {}
        self._prefix_by_cut = {}
        self._tops_cache = {}
        if basis["kind"] == "import":
            for dep in self.deployments.values():
                dep["_best_scan"] = (basis["floor_day"], 0)
        self.engine = Engine(self.basis, self._tops_cache)

    def _apply_state_event(self, event: dict, seq: int = 1) -> None:
        kind = event["t"]
        if self.engine is not None:
            self.engine.apply_event(event, seq)
        if kind == "release":
            self._add_release(event["rec"])
        elif kind == "advisory":
            self._add_advisory(event["rec"])
        elif kind == "amendment":
            adv = self.advisories[event["advisory_id"]]
            if "ranges" in event:
                adv["ranges"] = copy.deepcopy(event["ranges"])
            if "severity" in event:
                adv["severity"] = event["severity"]
            adv["amended_day"] = event["day"]
        elif kind == "withdrawal":
            self.advisories[event["advisory_id"]]["withdrawn_day"] = event["day"]
        elif kind == "exploited":
            since = event["since"] if "since" in event else event["day"]
            self.advisories[event["advisory_id"]]["exploited_day"] = since
        elif kind == "scan":
            self._apply_scan(event["deployment_id"], event["day"],
                             event["packages"], seq)
        elif kind == "change":
            self._apply_change(event["deployment_id"], event["day"],
                               event.get("criticality"), event.get("windows"))
        elif kind == "token":
            self._apply_token(event["caller_kind"], event["target"],
                              event["new_token"], event["day"])
        elif kind == "plan":
            record = copy.deepcopy(event["plan"])
            self.plans.append(record)
            self.plan_days.add(record["day"])
        elif kind == "yank":
            self._apply_yank(event["rec"])
        elif kind == "freeze":
            self._apply_freeze(event["rec"])
        elif kind == "acceptance":
            pass
        else:
            raise RuntimeError(f"unknown event type {kind!r}")

    def _apply_event(self, event: dict) -> None:
        kind = event["t"]
        self._snap_cache = {}
        if kind == "reset":
            self._apply_basis({"kind": "reset", "reset": event["reset"]})
            self.version += 1
            self._prefix_cache = {}
            self._prefix_by_cut = {}
            return
        if kind == "import":
            payload = event["payload"]
            self._apply_basis(payload["basis"])
            for index, state_event in enumerate(payload["events"]):
                normalized = {name: value for name, value in state_event.items()
                              if name not in ("idem", "accept_day")}
                self._apply_state_event(copy.deepcopy(normalized), index + 1)
                self.events.append(copy.deepcopy(normalized))
            self.highest_day = payload["highest_day"]
            self.import_day = payload.get("import_day")
            self.import_index = payload.get("import_index", 0)
            self.idem = {}
            for record in payload["idempotency"]:
                self.idem[(record["caller"], record["key"])] = copy.deepcopy(record)
            self.version += 1
            self._prefix_cache = {}
            self._prefix_by_cut = {}
            return
        if kind in STATE_EVENT_KINDS:
            normalized = {name: value for name, value in event.items()
                          if name not in ("idem", "accept_day")}
            seq = len(self.events) + 1
            self._apply_state_event(copy.deepcopy(normalized), seq)
            self.events.append(copy.deepcopy(normalized))
            self.version += 1
            self._prefix_cache = {}
            self._prefix_by_cut = {}
        elif kind == "idem":
            pass
        else:
            raise RuntimeError(f"unknown event type {kind!r}")
        record = event.get("idem")
        if record is not None:
            self.idem[(record["caller"], record["key"])] = record
        accepted = event.get("accept_day")
        if accepted is not None and accepted > self.highest_day:
            self.highest_day = accepted

    def _persist(self, event: dict) -> None:
        self.store.append(event)
        self._apply_event(event)

    # --- request entry -----------------------------------------------------

    def handle(self, method: str, raw_path: str, query_string: str, headers,
               body_bytes: bytes):
        with self.lock:
            try:
                return self._handle(method, raw_path, query_string, headers,
                                    body_bytes)
            except ApiError as error:
                return error.status, error.body()

    def _handle(self, method: str, raw_path: str, query_string: str, headers,
                body_bytes: bytes):
        if method == "GET" and raw_path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and raw_path == "/dashboard":
            try:
                data = Path(__file__).with_name("dashboard.html").read_bytes()
            except OSError:
                return 404, error_body("not_found", "dashboard unavailable")
            return 200, data
        if raw_path == "/_test/reset":
            if method != "POST":
                return 404, error_body("not_found", "not found")
            return self.handle_reset(body_bytes)
        if raw_path == "/_test/export":
            if method != "GET":
                return 404, error_body("not_found", "not found")
            return 200, self.export_document()
        if raw_path == "/_test/import":
            if method != "POST":
                return 404, error_body("not_found", "not found")
            return self.handle_import(body_bytes)
        if raw_path.startswith("/_test/"):
            return 404, error_body("not_found", "not found")

        caller = self._authenticate(headers)

        if method == "POST" and raw_path == "/tokens":
            return self.ep_tokens(caller, raw_path, headers, body_bytes, query_string)
        if method == "POST" and raw_path == "/releases":
            return self.ep_releases(caller, raw_path, headers, body_bytes, query_string)
        if method == "POST" and raw_path == "/advisories":
            return self.ep_advisories(caller, raw_path, headers, body_bytes, query_string)
        if method == "POST" and raw_path == "/yanks":
            return self.ep_yanks(caller, raw_path, headers, body_bytes, query_string)
        if method == "POST" and raw_path == "/freezes":
            return self.ep_freezes(caller, raw_path, headers, body_bytes, query_string)
        if method == "POST" and raw_path == "/acceptances":
            return self.ep_acceptances(caller, raw_path, headers, body_bytes,
                                       query_string)
        if method == "POST" and raw_path == "/plans":
            return self.ep_plans(caller, raw_path, headers, body_bytes, query_string)
        if method == "GET" and raw_path == "/exposures":
            return self.ep_list_exposures(caller, query_string)
        if method == "GET" and raw_path == "/summary":
            return self.ep_summary(caller, query_string)

        parts = raw_path.split("/")
        if len(parts) == 3 and parts[0] == "" and parts[1] == "advisories" \
                and method == "GET":
            return self.ep_get_advisory(caller, parts[2], query_string)
        if len(parts) == 4 and parts[0] == "" and parts[1] == "advisories" \
                and parts[3] == "exploited" and method == "POST":
            return self.ep_exploited(caller, parts[2], raw_path, headers,
                                     body_bytes, query_string)
        if len(parts) == 4 and parts[0] == "" and parts[1] == "advisories" \
                and parts[3] == "amendments" and method == "POST":
            return self.ep_amendments(caller, parts[2], raw_path, headers,
                                      body_bytes, query_string)
        if len(parts) == 4 and parts[0] == "" and parts[1] == "advisories" \
                and parts[3] == "withdrawal" and method == "POST":
            return self.ep_withdrawal(caller, parts[2], raw_path, headers,
                                      body_bytes, query_string)
        if len(parts) == 3 and parts[0] == "" and parts[1] == "deployments" \
                and method == "GET":
            return self.ep_get_deployment(caller, parts[2], query_string)
        if len(parts) == 4 and parts[0] == "" and parts[1] == "deployments" \
                and parts[3] == "scans" and method == "POST":
            return self.ep_scan(caller, parts[2], raw_path, headers, body_bytes,
                                query_string)
        if len(parts) == 4 and parts[0] == "" and parts[1] == "deployments" \
                and parts[3] == "changes" and method == "POST":
            return self.ep_change(caller, parts[2], raw_path, headers,
                                  body_bytes, query_string)
        return 404, error_body("not_found", "not found")

    def _authenticate(self, headers) -> str:
        auth = headers.get("Authorization")
        if not isinstance(auth, str) or not auth.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "missing or invalid token")
        token = auth[len("Bearer "):]
        if not token or token not in self.token_index:
            raise ApiError(401, "unauthenticated", "unknown token")
        return self.token_index[token]

    @staticmethod
    def _forbid() -> None:
        raise ApiError(403, "forbidden", "caller may not make this call")

    @staticmethod
    def _team_of(caller: str):
        if caller.startswith("team:"):
            return caller[len("team:"):]
        return None

    # --- idempotency helpers ----------------------------------------------

    def _idem_prelude(self, caller: str, path: str, headers, body_bytes: bytes,
                      validate, query_string: str = ""):
        if query_string:
            vfail("unknown query parameter")
        obj = parse_body_object(body_bytes)
        canonical = canonical_json(obj)
        ctx = validate(obj)
        key = headers.get("Idempotency-Key")
        if not isinstance(key, str) or not (1 <= len(key) <= 200):
            vfail("Idempotency-Key header is required (1 to 200 characters)")
        previous = self.idem.get((caller, key))
        if previous is not None:
            if previous["path"] == path and previous["body"] == canonical:
                return "replay", previous["status"], copy.deepcopy(previous["resp"])
            raise ApiError(409, "idempotency_key_reuse",
                           "idempotency key reused with a different request")
        ctx["key"] = key
        ctx["canonical"] = canonical
        ctx["obj"] = obj
        return "new", ctx

    def _refuse_idem(self, caller: str, path: str, key: str, canonical: str,
                     status: int, code: str, message: str):
        body = error_body(code, message)
        event = {"t": "idem", "idem": {
            "caller": caller, "key": key, "path": path, "body": canonical,
            "status": status, "resp": body,
        }}
        self._persist(event)
        return status, copy.deepcopy(body)

    def _commit(self, event: dict, status: int, resp: dict, caller: str,
                path: str, key: str, canonical: str, day: int):
        event["idem"] = {
            "caller": caller, "key": key, "path": path, "body": canonical,
            "status": status, "resp": resp,
        }
        event["accept_day"] = day
        self._persist(event)
        return status, copy.deepcopy(resp)

    # --- reset / export / import ------------------------------------------

    def _validate_reset(self, obj: dict) -> dict:
        need_keys(obj, ("teams", "deployments", "feed_token", "scanner_token",
                        "ops_token"))
        teams_raw = need_list(obj["teams"], "teams")
        deployments_raw = need_list(obj["deployments"], "deployments")
        feed_token = need_nonempty_str(obj["feed_token"], "feed_token")
        scanner_token = need_nonempty_str(obj["scanner_token"], "scanner_token")
        ops_token = need_nonempty_str(obj["ops_token"], "ops_token")

        all_tokens: set[str] = set()
        for token in (feed_token, scanner_token, ops_token):
            if token in all_tokens:
                vfail("tokens must be unique")
            all_tokens.add(token)

        team_ids: set[str] = set()
        teams: list[dict] = []
        for row in teams_raw:
            need_keys(row, ("team_id", "token"), name="team")
            team_id = v_id(row["team_id"], "team_id")
            token = need_nonempty_str(row["token"], "token")
            if team_id in team_ids:
                vfail("duplicate team_id")
            if token in all_tokens:
                vfail("tokens must be unique")
            team_ids.add(team_id)
            all_tokens.add(token)
            teams.append({"team_id": team_id, "token": token})

        deployment_ids: set[str] = set()
        deployments: list[dict] = []
        for row in deployments_raw:
            need_keys(row, ("deployment_id", "team_id", "criticality", "windows"),
                      name="deployment")
            deployment_id = v_id(row["deployment_id"], "deployment_id")
            team_id = v_id(row["team_id"], "team_id")
            if team_id not in team_ids:
                vfail("deployment team_id is not a listed team")
            if deployment_id in deployment_ids:
                vfail("duplicate deployment_id")
            criticality = v_criticality(row["criticality"])
            windows = v_windows(row["windows"])
            deployment_ids.add(deployment_id)
            deployments.append({
                "deployment_id": deployment_id, "team_id": team_id,
                "criticality": criticality, "windows": windows,
            })
        return {
            "teams": teams, "deployments": deployments,
            "feed_token": feed_token, "scanner_token": scanner_token,
            "ops_token": ops_token,
        }

    def handle_reset(self, body_bytes: bytes):
        obj = parse_body_object(body_bytes)
        normalized = self._validate_reset(obj)
        event = {"t": "reset", "reset": normalized}
        self._persist(event)
        return 204, None

    def export_document(self) -> dict:
        idempotency = []
        for key in sorted(self.idem):
            rec = self.idem[key]
            idempotency.append({
                "caller": rec["caller"], "key": rec["key"],
                "path": rec["path"], "body": rec["body"],
                "status": rec["status"], "resp": copy.deepcopy(rec["resp"]),
            })
        payload = {
            "basis": copy.deepcopy(self.basis),
            "events": copy.deepcopy(self.events),
            "highest_day": self.highest_day,
            "import_day": self.import_day,
            "import_index": self.import_index,
            "idempotency": idempotency,
        }
        mac = hmac.new(SERVICE_KEY4, canonical_json(payload).encode("utf-8"),
                       hashlib.sha256).hexdigest()
        return {"format": EXPORT_FORMAT4, "version": EXPORT_VERSION,
                "payload": payload, "mac": mac}

    def handle_import(self, body_bytes: bytes):
        obj = parse_body_object(body_bytes)
        need_keys(obj, ("format", "version", "payload", "mac"))
        fmt = obj["format"]
        if not isinstance(fmt, str) or fmt not in (
                EXPORT_FORMAT4, EXPORT_FORMAT3, EXPORT_FORMAT, LEGACY_FORMAT):
            vfail("unrecognised export format")
        if type(obj["version"]) is not int or obj["version"] != EXPORT_VERSION:
            vfail("unrecognised export version")
        mac = need_str(obj["mac"], "mac")
        payload = need_obj(obj["payload"], "payload")
        if fmt == EXPORT_FORMAT4:
            key = SERVICE_KEY4
        elif fmt == EXPORT_FORMAT3:
            key = SERVICE_KEY3
        elif fmt == EXPORT_FORMAT:
            key = SERVICE_KEY
        else:
            key = LEGACY_KEY
        expected = hmac.new(key, canonical_json(payload).encode("utf-8"),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            vfail("export integrity check failed")
        if fmt == EXPORT_FORMAT4:
            normalized = self._validate_v4_payload(payload)
        elif fmt == EXPORT_FORMAT3:
            normalized = self._convert_v3_payload(payload)
        elif fmt == EXPORT_FORMAT:
            state = self._validate_payload(payload)
            normalized = self._legacy_to_payload(
                fmt, payload, state, self._floor_of_state(state))
        else:
            normalized = self._legacy_to_payload(
                fmt, payload, self._validate_legacy_payload(payload),
                self._floor_of_legacy(payload))
        event = {"t": "import", "payload": normalized}
        self._persist(event)
        return 204, None

    def _floor_of_legacy(self, payload: dict) -> int:
        days = [payload["highest_day"]]
        for row in payload["releases"]:
            days.append(row["day"])
        for row in payload["scans"]:
            days.append(row["day"])
        for row in payload["changes"]:
            days.append(row["day"])
        for row in payload["token_history"]:
            days.append(row["day"])
        for row in payload["plans"]:
            days.append(row["day"])
        for row in payload["deployments"].values():
            if row["last_scan_day"] is not None:
                days.append(row["last_scan_day"])
        return max(days)

    def _max_recorded_day(self, state: dict) -> int:
        days = [0]
        for key in ("releases", "scans", "changes", "token_history",
                    "plans", "yanks", "freezes"):
            for row in state.get(key, ()):
                days.append(row["day"])
        for adv in state["advisories"].values():
            days.append(adv["published_day"])
            if adv["exploited_day"] is not None:
                days.append(adv["exploited_day"])
        for exp in state["exposures"]:
            days.append(exp["opened_day"])
        for dep in state["deployments"].values():
            if dep["last_scan_day"] is not None:
                days.append(dep["last_scan_day"])
        return max(days)

    def _floor_of_state(self, state: dict) -> int:
        days = [state["highest_day"]]
        for row in state["releases"]:
            days.append(row["day"])
        for row in state["scans"]:
            days.append(row["day"])
        for row in state["changes"]:
            days.append(row["day"])
        for row in state["token_history"]:
            days.append(row["day"])
        for row in state["plans"]:
            days.append(row["day"])
        for row in state["yanks"]:
            days.append(row["day"])
        for row in state["freezes"]:
            days.append(row["day"])
        for row in state["deployments"].values():
            if row["last_scan_day"] is not None:
                days.append(row["last_scan_day"])
        return max(days)

    def _legacy_to_payload(self, fmt: str, payload: dict, state: dict,
                           floor_day: int) -> dict:
        idempotency = []
        for record in state["idempotency"]:
            idempotency.append(copy.deepcopy(record))
        idempotency.sort(key=lambda row: (row["caller"], row["key"]))
        clean_state = copy.deepcopy(state)
        clean_state.pop("idempotency", None)
        for adv in clean_state["advisories"].values():
            adv["amended_day"] = None
            adv["withdrawn_day"] = None
        basis = {"kind": "import", "format": fmt, "floor_day": floor_day,
                 "state": clean_state}
        return {"basis": basis, "events": [],
                "highest_day": state["highest_day"],
                "import_day": None, "import_index": 0,
                "idempotency": idempotency}

    # --- export payload validation ----------------------------------------

    def _validate_common_tokens(self, p: dict):
        teams_in = need_obj(p["teams"], "teams")
        teams: dict[str, str] = {}
        tokens_seen: set[str] = set()
        for team_id, token in teams_in.items():
            v_id(team_id, "team_id")
            need_nonempty_str(token, "token")
            if token in tokens_seen:
                vfail("duplicate token")
            tokens_seen.add(token)
            teams[team_id] = token
        roles_in = need_obj(p["role_tokens"], "role_tokens")
        need_keys(roles_in, ROLE_NAMES, name="role_tokens")
        role_tokens = {}
        for role in ROLE_NAMES:
            token = need_nonempty_str(roles_in[role], role)
            if token in tokens_seen:
                vfail("duplicate token")
            tokens_seen.add(token)
            role_tokens[role] = token
        used_raw = need_list(p["used_tokens"], "used_tokens")
        used_tokens: list[str] = []
        used_seen: set[str] = set()
        for token in used_raw:
            need_nonempty_str(token, "used_token")
            if token in used_seen:
                vfail("duplicate used_token")
            used_seen.add(token)
            used_tokens.append(token)
        if not tokens_seen <= used_seen:
            vfail("active tokens missing from used_tokens")
        return teams, role_tokens, used_tokens

    def _validate_token_history(self, raw: list, teams: dict) -> list[dict]:
        token_history: list[dict] = []
        for row in raw:
            need_keys(row, ("caller_kind", "target", "old_token", "new_token",
                            "day"), name="token_history")
            kind = row["caller_kind"]
            target = row["target"]
            day = need_int(row["day"], "day", 0)
            old_token = need_nonempty_str(row["old_token"], "old_token")
            new_token = need_nonempty_str(row["new_token"], "new_token")
            if kind == "role":
                if target not in ("feed", "scanner"):
                    vfail("invalid role target")
            elif kind == "team":
                v_id(target, "team_id")
                if target not in teams:
                    vfail("token history references unknown team")
            else:
                vfail("invalid caller_kind")
            token_history.append({
                "caller_kind": kind, "target": target, "old_token": old_token,
                "new_token": new_token, "day": day,
            })
        return token_history

    def _validate_idempotency(self, raw: list, teams: dict) -> list[dict]:
        idempotency: list[dict] = []
        idem_seen: set[tuple[str, str]] = set()
        for row in raw:
            need_keys(row, ("caller", "key", "path", "body", "status", "resp"),
                      name="idempotency record")
            caller = need_nonempty_str(row["caller"], "caller")
            if caller not in ("feed", "scanner", "ops"):
                if not caller.startswith("team:") or caller[len("team:"):] not in teams:
                    vfail("unknown idempotency caller")
            key = row["key"]
            if not isinstance(key, str) or not (1 <= len(key) <= 200):
                vfail("invalid idempotency key")
            path = need_nonempty_str(row["path"], "path")
            if not path.startswith("/"):
                vfail("invalid path")
            body = need_str(row["body"], "body")
            status = need_int(row["status"], "status", 100, 599)
            resp = need_obj(row["resp"], "resp")
            pair = (caller, key)
            if pair in idem_seen:
                vfail("duplicate idempotency record")
            idem_seen.add(pair)
            idempotency.append({
                "caller": caller, "key": key, "path": path, "body": body,
                "status": status, "resp": copy.deepcopy(resp),
            })
        return idempotency

    def _validate_legacy_payload(self, p: dict) -> dict:
        """Validate the exact Stage 1 export payload and upgrade it to Stage 2."""
        need_keys(p, ("teams", "role_tokens", "used_tokens", "deployments",
                      "changes", "releases", "advisories", "scans",
                      "token_history", "exposures", "plans", "highest_day",
                      "idempotency"), name="payload")
        highest_day = need_int(p["highest_day"], "highest_day", 0)
        teams, role_tokens, used_tokens = self._validate_common_tokens(p)

        deployments_in = need_obj(p["deployments"], "deployments")
        deployments: dict[str, dict] = {}
        for dep_id, row in deployments_in.items():
            v_id(dep_id, "deployment_id")
            need_keys(row, ("team_id", "criticality", "windows", "packages",
                            "last_scan_day"), name="deployment")
            team_id = v_id(row["team_id"], "team_id")
            if team_id not in teams:
                vfail("deployment references unknown team")
            criticality = v_criticality(row["criticality"])
            windows = v_windows(row["windows"])
            packages_in = need_obj(row["packages"], "packages")
            packages: dict[str, str] = {}
            for pkg, ver in packages_in.items():
                v_pkg(pkg)
                v_version(ver, "plain")
                packages["plain/" + pkg] = ver
            last_scan = row["last_scan_day"]
            if last_scan is not None:
                need_int(last_scan, "last_scan_day", 0)
            elif packages:
                vfail("packages without a scan")
            deployments[dep_id] = {
                "team_id": team_id, "criticality": criticality,
                "windows": windows, "packages": packages,
                "last_scan_day": last_scan,
            }

        releases_raw = need_list(p["releases"], "releases")
        releases: list[dict] = []
        release_pairs: set[tuple[str, tuple]] = set()
        for row in releases_raw:
            need_keys(row, ("package", "version", "day"), name="release")
            package = v_pkg(row["package"])
            version = v_version(row["version"], "plain")
            day = need_int(row["day"], "day", 0)
            pair = ("plain/" + package, versions.order("plain", version))
            if pair in release_pairs:
                vfail("duplicate release")
            release_pairs.add(pair)
            releases.append({"ecosystem": "plain", "package": package,
                             "version": version, "day": day, "requires": []})

        changes_raw = need_list(p["changes"], "changes")
        changes: list[dict] = []
        for row in changes_raw:
            need_keys(row, ("deployment_id", "day"), ("criticality", "windows"),
                      name="change")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            if dep_id not in deployments:
                vfail("change references unknown deployment")
            day = need_int(row["day"], "day", 0)
            entry: dict = {"deployment_id": dep_id, "day": day}
            if "criticality" in row:
                entry["criticality"] = v_criticality(row["criticality"])
            if "windows" in row:
                entry["windows"] = v_windows(row["windows"])
            if "criticality" not in entry and "windows" not in entry:
                vfail("change without fields")
            changes.append(entry)

        advisories_in = need_obj(p["advisories"], "advisories")
        advisories: dict[str, dict] = {}
        for advisory_id, row in advisories_in.items():
            v_id(advisory_id, "advisory_id")
            need_keys(row, ("advisory_id", "package", "ranges", "severity",
                            "likelihood", "published_day", "exploited_day"),
                      name="advisory")
            if row["advisory_id"] != advisory_id:
                vfail("advisory_id mismatch")
            package = v_pkg(row["package"])
            ranges = v_ranges(row["ranges"], "plain")
            severity = need_int(row["severity"], "severity", 0, 100)
            likelihood = need_int(row["likelihood"], "likelihood", 0, 1000)
            published = need_int(row["published_day"], "published_day", 0)
            exploited = row["exploited_day"]
            if exploited is not None:
                need_int(exploited, "exploited_day", 0)
            advisories[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": "plain",
                "package": package, "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": published,
                "exploited_day": exploited,
            }

        scans_raw = need_list(p["scans"], "scans")
        scans: list[dict] = []
        for row in scans_raw:
            need_keys(row, ("deployment_id", "day", "packages"), name="scan")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            if dep_id not in deployments:
                vfail("scan references unknown deployment")
            day = need_int(row["day"], "day", 0)
            packages_in = need_obj(row["packages"], "packages")
            packages = {}
            for pkg, ver in packages_in.items():
                v_pkg(pkg)
                v_version(ver, "plain")
                packages["plain/" + pkg] = ver
            scans.append({"deployment_id": dep_id, "day": day,
                          "packages": packages})

        token_history = self._validate_token_history(
            need_list(p["token_history"], "token_history"), teams)

        exposures_raw = need_list(p["exposures"], "exposures")
        exposures: list[dict] = []
        exposure_pairs: set[tuple[str, str]] = set()
        for row in exposures_raw:
            need_keys(row, ("deployment_id", "advisory_id", "package", "version",
                            "opened_day", "fix_by"), name="exposure")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            advisory_id = v_id(row["advisory_id"], "advisory_id")
            if dep_id not in deployments:
                vfail("exposure references unknown deployment")
            if advisory_id not in advisories:
                vfail("exposure references unknown advisory")
            package = v_pkg(row["package"])
            if package != advisories[advisory_id]["package"]:
                vfail("exposure package mismatch")
            version = v_version(row["version"], "plain")
            opened = need_int(row["opened_day"], "opened_day", 0)
            due = need_int(row["fix_by"], "fix_by", 0)
            pair = (dep_id, advisory_id)
            if pair in exposure_pairs:
                vfail("duplicate exposure")
            exposure_pairs.add(pair)
            exposures.append({
                "deployment_id": dep_id, "advisory_id": advisory_id,
                "ecosystem": "plain", "package": package, "version": version,
                "opened_day": opened, "fix_by": due,
            })

        plans_raw = need_list(p["plans"], "plans")
        plans: list[dict] = []
        plan_days: set[int] = set()
        for row in plans_raw:
            need_keys(row, ("day", "slots", "upgrades"), name="plan")
            day = need_int(row["day"], "day", 0)
            slots = v_slots(row["slots"])
            if day in plan_days:
                vfail("duplicate plan day")
            plan_days.add(day)
            upgrades_raw = need_list(row["upgrades"], "upgrades")
            upgrades = []
            for upgrade in upgrades_raw:
                need_keys(upgrade, ("deployment_id", "package", "version"),
                          name="upgrade")
                dep_id = v_id(upgrade["deployment_id"], "deployment_id")
                if dep_id not in deployments:
                    vfail("upgrade references unknown deployment")
                package = v_pkg(upgrade["package"])
                version = v_version(upgrade["version"], "plain")
                upgrades.append({"deployment_id": dep_id,
                                 "ecosystem": "plain", "package": package,
                                 "version": version})
            plans.append({"day": day, "slots": slots, "upgrades": upgrades})

        idempotency = self._validate_idempotency(
            need_list(p["idempotency"], "idempotency"), teams)

        state = copy.deepcopy({
            "teams": teams, "role_tokens": role_tokens,
            "used_tokens": used_tokens, "deployments": deployments,
            "changes": changes, "releases": releases,
            "advisories": advisories, "scans": scans,
            "token_history": token_history, "exposures": exposures,
            "plans": plans, "yanks": [], "freezes": [],
            "highest_day": highest_day, "idempotency": idempotency,
        })
        if highest_day != self._max_recorded_day(state):
            vfail("highest_day does not match recorded days")
        return state

    def _validate_payload(self, p: dict, require_requires: bool = False,
                          state4: bool = False) -> dict:
        need_keys(p, ("teams", "role_tokens", "used_tokens", "deployments",
                      "changes", "releases", "advisories", "scans",
                      "token_history", "exposures", "plans", "yanks",
                      "freezes", "highest_day", "idempotency"), name="payload")
        highest_day = need_int(p["highest_day"], "highest_day", 0)
        teams, role_tokens, used_tokens = self._validate_common_tokens(p)

        # deployments
        deployments_in = need_obj(p["deployments"], "deployments")
        deployments: dict[str, dict] = {}
        for dep_id, row in deployments_in.items():
            v_id(dep_id, "deployment_id")
            need_keys(row, ("team_id", "criticality", "windows", "packages",
                            "last_scan_day"), name="deployment")
            team_id = v_id(row["team_id"], "team_id")
            if team_id not in teams:
                vfail("deployment references unknown team")
            criticality = v_criticality(row["criticality"])
            windows = v_windows(row["windows"])
            packages_in = need_obj(row["packages"], "packages")
            packages: dict[str, str] = {}
            for composite, ver in packages_in.items():
                ecosystem, package = split_pkg_key(composite)
                v_version(ver, ecosystem)
                packages[composite] = ver
            last_scan = row["last_scan_day"]
            if last_scan is not None:
                need_int(last_scan, "last_scan_day", 0)
            elif packages:
                vfail("packages without a scan")
            deployments[dep_id] = {
                "team_id": team_id, "criticality": criticality,
                "windows": windows, "packages": packages,
                "last_scan_day": last_scan,
            }

        # releases
        releases_raw = need_list(p["releases"], "releases")
        releases: list[dict] = []
        release_orders: set[tuple[str, tuple]] = set()
        for row in releases_raw:
            if require_requires:
                need_keys(row, ("ecosystem", "package", "version", "day",
                                "requires"), name="release")
                if not isinstance(row["requires"], list) or row["requires"]:
                    vfail("imported releases must require nothing")
            else:
                need_keys(row, ("ecosystem", "package", "version", "day"),
                          name="release")
            ecosystem = v_ecosystem(row["ecosystem"])
            package = v_pkg(row["package"])
            version = v_version(row["version"], ecosystem)
            day = need_int(row["day"], "day", 0)
            pair = (f"{ecosystem}/{package}", versions.order(ecosystem, version))
            if pair in release_orders:
                vfail("duplicate release")
            release_orders.add(pair)
            releases.append({"ecosystem": ecosystem, "package": package,
                             "version": version, "day": day, "requires": []})

        # changes
        changes_raw = need_list(p["changes"], "changes")
        changes: list[dict] = []
        for row in changes_raw:
            need_keys(row, ("deployment_id", "day"), ("criticality", "windows"),
                      name="change")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            if dep_id not in deployments:
                vfail("change references unknown deployment")
            day = need_int(row["day"], "day", 0)
            entry: dict = {"deployment_id": dep_id, "day": day}
            if "criticality" in row:
                entry["criticality"] = v_criticality(row["criticality"])
            if "windows" in row:
                entry["windows"] = v_windows(row["windows"])
            if "criticality" not in entry and "windows" not in entry:
                vfail("change without fields")
            changes.append(entry)

        # advisories
        advisories_in = need_obj(p["advisories"], "advisories")
        advisories: dict[str, dict] = {}
        for advisory_id, row in advisories_in.items():
            v_id(advisory_id, "advisory_id")
            if state4:
                need_keys(row, ("advisory_id", "ecosystem", "package",
                                "ranges", "severity", "likelihood",
                                "published_day", "exploited_day",
                                "amended_day", "withdrawn_day"),
                          name="advisory")
                if row["amended_day"] is not None or \
                        row["withdrawn_day"] is not None:
                    vfail("basis advisory cannot be amended or withdrawn")
            else:
                need_keys(row, ("advisory_id", "ecosystem", "package", "ranges",
                                "severity", "likelihood", "published_day",
                                "exploited_day"), name="advisory")
            if row["advisory_id"] != advisory_id:
                vfail("advisory_id mismatch")
            ecosystem = v_ecosystem(row["ecosystem"])
            package = v_pkg(row["package"])
            ranges = v_ranges(row["ranges"], ecosystem)
            severity = need_int(row["severity"], "severity", 0, 100)
            likelihood = need_int(row["likelihood"], "likelihood", 0, 1000)
            published = need_int(row["published_day"], "published_day", 0)
            exploited = row["exploited_day"]
            if exploited is not None:
                need_int(exploited, "exploited_day", 0)
            record = {
                "advisory_id": advisory_id, "ecosystem": ecosystem,
                "package": package, "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": published,
                "exploited_day": exploited,
            }
            if state4:
                record["amended_day"] = None
                record["withdrawn_day"] = None
            advisories[advisory_id] = record

        # scans
        scans_raw = need_list(p["scans"], "scans")
        scans: list[dict] = []
        for row in scans_raw:
            need_keys(row, ("deployment_id", "day", "packages"), name="scan")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            if dep_id not in deployments:
                vfail("scan references unknown deployment")
            day = need_int(row["day"], "day", 0)
            packages_in = need_obj(row["packages"], "packages")
            packages = {}
            for composite, ver in packages_in.items():
                ecosystem, _package = split_pkg_key(composite)
                v_version(ver, ecosystem)
                packages[composite] = ver
            scans.append({"deployment_id": dep_id, "day": day,
                          "packages": packages})

        # token history
        token_history = self._validate_token_history(
            need_list(p["token_history"], "token_history"), teams)

        # exposures
        exposures_raw = need_list(p["exposures"], "exposures")
        exposures: list[dict] = []
        exposure_pairs: set[tuple[str, str]] = set()
        for row in exposures_raw:
            need_keys(row, ("deployment_id", "advisory_id", "ecosystem",
                            "package", "version", "opened_day", "fix_by"),
                      name="exposure")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            advisory_id = v_id(row["advisory_id"], "advisory_id")
            if dep_id not in deployments:
                vfail("exposure references unknown deployment")
            if advisory_id not in advisories:
                vfail("exposure references unknown advisory")
            ecosystem = v_ecosystem(row["ecosystem"])
            package = v_pkg(row["package"])
            adv = advisories[advisory_id]
            if ecosystem != adv["ecosystem"] or package != adv["package"]:
                vfail("exposure package mismatch")
            version = v_version(row["version"], ecosystem)
            opened = need_int(row["opened_day"], "opened_day", 0)
            due = need_int(row["fix_by"], "fix_by", 0)
            pair = (dep_id, advisory_id)
            if pair in exposure_pairs:
                vfail("duplicate exposure")
            exposure_pairs.add(pair)
            exposures.append({
                "deployment_id": dep_id, "advisory_id": advisory_id,
                "ecosystem": ecosystem, "package": package, "version": version,
                "opened_day": opened, "fix_by": due,
            })

        # plans
        plans_raw = need_list(p["plans"], "plans")
        plans: list[dict] = []
        plan_days: set[int] = set()
        for row in plans_raw:
            need_keys(row, ("day", "slots", "upgrades"), name="plan")
            day = need_int(row["day"], "day", 0)
            slots = v_slots(row["slots"])
            if day in plan_days:
                vfail("duplicate plan day")
            plan_days.add(day)
            upgrades_raw = need_list(row["upgrades"], "upgrades")
            upgrades = []
            upgrade_pairs: set[tuple[str, str]] = set()
            for upgrade in upgrades_raw:
                need_keys(upgrade, ("deployment_id", "ecosystem", "package",
                                    "version"), name="upgrade")
                dep_id = v_id(upgrade["deployment_id"], "deployment_id")
                if dep_id not in deployments:
                    vfail("upgrade references unknown deployment")
                ecosystem = v_ecosystem(upgrade["ecosystem"])
                package = v_pkg(upgrade["package"])
                version = v_version(upgrade["version"], ecosystem)
                pair = (dep_id, f"{ecosystem}/{package}")
                if pair in upgrade_pairs:
                    vfail("duplicate upgrade")
                upgrade_pairs.add(pair)
                upgrades.append({"deployment_id": dep_id,
                                 "ecosystem": ecosystem, "package": package,
                                 "version": version})
            plans.append({"day": day, "slots": slots, "upgrades": upgrades})

        # yanks
        yanks_raw = need_list(p["yanks"], "yanks")
        yanks: list[dict] = []
        yank_pairs: set[tuple[str, tuple]] = set()
        for row in yanks_raw:
            need_keys(row, ("ecosystem", "package", "version", "day"),
                      name="yank")
            ecosystem = v_ecosystem(row["ecosystem"])
            package = v_pkg(row["package"])
            version = v_version(row["version"], ecosystem)
            day = need_int(row["day"], "day", 0)
            key = f"{ecosystem}/{package}"
            at = versions.order(ecosystem, version)
            if (key, at) not in release_orders:
                vfail("yank references an unreleased version")
            if (key, at) in yank_pairs:
                vfail("duplicate yank")
            yank_pairs.add((key, at))
            spelling = next(r["version"] for r in releases
                            if r["ecosystem"] == ecosystem
                            and r["package"] == package
                            and versions.order(ecosystem, r["version"]) == at)
            yanks.append({"ecosystem": ecosystem, "package": package,
                          "version": spelling, "day": day})

        # freezes
        freezes_raw = need_list(p["freezes"], "freezes")
        freezes: list[dict] = []
        for row in freezes_raw:
            need_keys(row, ("deployment_id", "from", "until", "day"),
                      name="freeze")
            dep_id = v_id(row["deployment_id"], "deployment_id")
            if dep_id not in deployments:
                vfail("freeze references unknown deployment")
            day = need_int(row["day"], "day", 0)
            start = need_int(row["from"], "from", 0)
            until = need_int(row["until"], "until", 0)
            if start < day:
                vfail("freeze from must be at least day")
            if until < start:
                vfail("freeze until must be at least from")
            freezes.append({"deployment_id": dep_id, "from": start,
                            "until": until, "day": day})

        idempotency = self._validate_idempotency(
            need_list(p["idempotency"], "idempotency"), teams)

        state = copy.deepcopy({
            "teams": teams, "role_tokens": role_tokens,
            "used_tokens": used_tokens, "deployments": deployments,
            "changes": changes, "releases": releases,
            "advisories": advisories, "scans": scans,
            "token_history": token_history, "exposures": exposures,
            "plans": plans, "yanks": yanks, "freezes": freezes,
            "highest_day": highest_day, "idempotency": idempotency,
        })
        if highest_day != self._max_recorded_day(state):
            vfail("highest_day does not match recorded days")
        return state

    STATE_KEYS = ("teams", "role_tokens", "used_tokens", "deployments",
                  "changes", "releases", "advisories", "scans",
                  "token_history", "exposures", "plans", "yanks", "freezes",
                  "highest_day")

    def _validate_state(self, p: dict, state4: bool = False) -> dict:
        need_keys(p, self.STATE_KEYS, name="state")
        work = dict(p)
        work["idempotency"] = []
        state = self._validate_payload(work, require_requires=True, state4=state4)
        state.pop("idempotency")
        return state

    def _validate_event(self, event, temp: "Service", highest: int):
        need_obj(event, "event")
        kind = event.get("t")
        if kind == "release":
            need_keys(event, ("t", "rec"), name="release event")
            rec = need_obj(event["rec"], "rec")
            need_keys(rec, ("ecosystem", "package", "version", "day",
                            "requires"), name="release")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            version = v_version(rec["version"], ecosystem)
            day = v_day(rec["day"])
            requires = v_requires(rec["requires"], ecosystem, package)
            if day < highest:
                vfail("release event day goes backwards")
            key = f"{ecosystem}/{package}"
            at = versions.order(ecosystem, version)
            if (key, at) in temp.release_orders:
                vfail("duplicate release in events")
            normalized = {"t": "release", "rec": {
                "ecosystem": ecosystem, "package": package, "version": version,
                "day": day, "requires": requires}}
        elif kind == "advisory":
            need_keys(event, ("t", "rec"), name="advisory event")
            rec = need_obj(event["rec"], "rec")
            need_keys(rec, ("advisory_id", "ecosystem", "package", "ranges",
                            "severity", "likelihood", "published_day",
                            "exploited_day"), name="advisory")
            advisory_id = v_id(rec["advisory_id"], "advisory_id")
            if advisory_id in temp.advisories:
                vfail("duplicate advisory in events")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            ranges = v_ranges(rec["ranges"], ecosystem)
            severity = need_int(rec["severity"], "severity", 0, 100)
            likelihood = need_int(rec["likelihood"], "likelihood", 0, 1000)
            day = need_int(rec["published_day"], "published_day", 0)
            if rec["exploited_day"] is not None:
                vfail("advisory event cannot pre-set exploited_day")
            if day < highest:
                vfail("advisory event day goes backwards")
            normalized = {"t": "advisory", "rec": {
                "advisory_id": advisory_id, "ecosystem": ecosystem,
                "package": package, "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": day,
                "exploited_day": None}}
        elif kind == "exploited":
            need_keys(event, ("t", "advisory_id", "day"), name="exploited event")
            advisory_id = v_id(event["advisory_id"], "advisory_id")
            day = v_day(event["day"])
            record = temp.advisories.get(advisory_id)
            if record is None:
                vfail("exploited event references unknown advisory")
            if record["exploited_day"] is not None:
                vfail("advisory already exploited in events")
            if day < highest:
                vfail("exploited event day goes backwards")
            normalized = {"t": "exploited", "advisory_id": advisory_id,
                          "day": day}
        elif kind == "scan":
            need_keys(event, ("t", "deployment_id", "day", "packages"),
                      name="scan event")
            deployment_id = v_id(event["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("scan event references unknown deployment")
            day = v_day(event["day"])
            if day < highest:
                vfail("scan event day goes backwards")
            packages_in = need_obj(event["packages"], "packages")
            packages = {}
            for composite, version in packages_in.items():
                ecosystem, package = split_pkg_key(composite, "scan packages")
                v_version(version, ecosystem)
                if (composite, versions.order(ecosystem, version)) \
                        not in temp.release_orders:
                    vfail("scan event names an unreleased version")
                packages[composite] = version
            normalized = {"t": "scan", "deployment_id": deployment_id,
                          "day": day, "packages": packages}
        elif kind == "change":
            need_keys(event, ("t", "deployment_id", "day"),
                      ("criticality", "windows"), name="change event")
            deployment_id = v_id(event["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("change event references unknown deployment")
            day = v_day(event["day"])
            if day < highest:
                vfail("change event day goes backwards")
            normalized = {"t": "change", "deployment_id": deployment_id,
                          "day": day}
            if "criticality" in event:
                normalized["criticality"] = v_criticality(event["criticality"])
            if "windows" in event:
                normalized["windows"] = v_windows(event["windows"])
            if "criticality" not in normalized and "windows" not in normalized:
                vfail("change event without fields")
        elif kind == "token":
            need_keys(event, ("t", "caller_kind", "target", "new_token", "day"),
                      name="token event")
            caller_kind = event["caller_kind"]
            target = event["target"]
            if caller_kind == "role":
                if target not in ("feed", "scanner"):
                    vfail("invalid role target")
            elif caller_kind == "team":
                v_id(target, "team_id")
                if target not in temp.teams:
                    vfail("token event references unknown team")
            else:
                vfail("invalid caller_kind")
            new_token = need_nonempty_str(event["new_token"], "new_token")
            if new_token in temp.used_tokens:
                vfail("token event reuses a used token")
            day = v_day(event["day"])
            if day < highest:
                vfail("token event day goes backwards")
            normalized = {"t": "token", "caller_kind": caller_kind,
                          "target": target, "new_token": new_token, "day": day}
        elif kind == "plan":
            need_keys(event, ("t", "plan"), name="plan event")
            plan = need_obj(event["plan"], "plan")
            need_keys(plan, ("day", "slots", "upgrades"), name="plan")
            day = v_day(plan["day"])
            if day < highest:
                vfail("plan event day goes backwards")
            slots = v_slots(plan["slots"])
            if day in temp.plan_days:
                vfail("duplicate plan day in events")
            upgrades_raw = need_list(plan["upgrades"], "upgrades")
            upgrades = []
            seen: set = set()
            for upgrade in upgrades_raw:
                need_keys(upgrade, ("deployment_id", "ecosystem", "package",
                                    "version"), name="upgrade")
                dep_id = v_id(upgrade["deployment_id"], "deployment_id")
                dep = temp.deployments.get(dep_id)
                if dep is None:
                    vfail("plan upgrade references unknown deployment")
                ecosystem = v_ecosystem(upgrade["ecosystem"])
                package = v_pkg(upgrade["package"])
                version = v_version(upgrade["version"], ecosystem)
                key = f"{ecosystem}/{package}"
                pair = (dep_id, key)
                if pair in seen:
                    vfail("duplicate upgrade in plan event")
                seen.add(pair)
                running = dep["packages"].get(key)
                if running is None:
                    vfail("plan upgrade names a package not running")
                at = versions.order(ecosystem, version)
                if at <= versions.order(ecosystem, running):
                    vfail("plan upgrade is not newer than the running version")
                if (key, at) not in temp.release_orders:
                    vfail("plan upgrade names an unreleased version")
                if (key, at) in temp.yanked_orders:
                    vfail("plan upgrade names a yanked version")
                if day % 7 not in dep["windows"]:
                    vfail("plan upgrade is outside the deployment's windows")
                if any(fz["deployment_id"] == dep_id and
                       fz["from"] <= day <= fz["until"]
                       for fz in temp.freezes):
                    vfail("plan upgrade touches a frozen deployment")
                spelling = temp._release_spelling(key, at) or version
                upgrades.append({"deployment_id": dep_id,
                                 "ecosystem": ecosystem, "package": package,
                                 "version": spelling})
            if planner.cost(upgrades) > slots:
                vfail("plan upgrades exceed slots")
            normalized = {"t": "plan", "plan": {
                "day": day, "slots": slots, "upgrades": upgrades}}
        elif kind == "yank":
            need_keys(event, ("t", "rec"), name="yank event")
            rec = need_obj(event["rec"], "rec")
            need_keys(rec, ("ecosystem", "package", "version", "day"),
                      name="yank")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            version = v_version(rec["version"], ecosystem)
            day = v_day(rec["day"])
            if day < highest:
                vfail("yank event day goes backwards")
            key = f"{ecosystem}/{package}"
            at = versions.order(ecosystem, version)
            if (key, at) not in temp.release_orders:
                vfail("yank event names an unreleased version")
            if (key, at) in temp.yanked_orders:
                vfail("duplicate yank in events")
            spelling = temp._release_spelling(key, at) or version
            normalized = {"t": "yank", "rec": {
                "ecosystem": ecosystem, "package": package, "version": spelling,
                "day": day}}
        elif kind == "freeze":
            need_keys(event, ("t", "rec"), name="freeze event")
            rec = need_obj(event["rec"], "rec")
            need_keys(rec, ("deployment_id", "from", "until", "day"),
                      name="freeze")
            deployment_id = v_id(rec["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("freeze event references unknown deployment")
            day = need_int(rec["day"], "day", 0)
            start = need_int(rec["from"], "from", 0)
            until = need_int(rec["until"], "until", 0)
            if day < highest:
                vfail("freeze event day goes backwards")
            if start < day:
                vfail("freeze from must be at least day")
            if until < start:
                vfail("freeze until must be at least from")
            normalized = {"t": "freeze", "rec": {
                "deployment_id": deployment_id, "from": start,
                "until": until, "day": day}}
        else:
            vfail("unknown event type")
        return normalized

    def _validate_v3_payload(self, p: dict) -> dict:
        need_keys(p, ("basis", "events", "highest_day", "idempotency"),
                  name="payload")
        basis_raw = need_obj(p["basis"], "basis")
        kind = basis_raw.get("kind")
        if kind == "reset":
            need_keys(basis_raw, ("kind", "reset"), name="basis")
            reset = self._validate_reset(need_obj(basis_raw["reset"], "reset"))
            basis = {"kind": "reset", "reset": reset}
        elif kind == "import":
            need_keys(basis_raw, ("kind", "format", "floor_day", "state"),
                      name="basis")
            fmt = basis_raw["format"]
            if not isinstance(fmt, str) or fmt not in (EXPORT_FORMAT,
                                                       LEGACY_FORMAT):
                vfail("invalid basis format")
            floor_day = need_int(basis_raw["floor_day"], "floor_day", 0)
            state = self._validate_state(basis_raw["state"])
            if floor_day != self._floor_of_state(state):
                vfail("floor_day does not match the imported state")
            basis = {"kind": "import", "format": fmt, "floor_day": floor_day,
                     "state": state}
        else:
            vfail("invalid basis kind")
        highest_day = need_int(p["highest_day"], "highest_day", 0)
        events_raw = need_list(p["events"], "events")
        temp = object.__new__(Service)
        temp._clear_state()
        temp._apply_basis(basis)
        highest = temp.highest_day
        normalized_events = []
        for index, raw in enumerate(events_raw):
            normalized = self._validate_event(raw, temp, highest)
            temp._apply_state_event(copy.deepcopy(normalized), index + 1)
            day = planner.event_day(normalized)
            if day > highest:
                highest = day
            temp.highest_day = highest
            normalized_events.append(normalized)
        if highest_day != highest:
            vfail("highest_day does not match recorded days")
        idempotency = self._validate_idempotency(
            need_list(p["idempotency"], "idempotency"), temp.teams)
        return copy.deepcopy({"basis": basis, "events": normalized_events,
                              "highest_day": highest_day,
                              "idempotency": idempotency})

    def _convert_v3_payload(self, payload: dict) -> dict:
        v3 = self._validate_v3_payload(payload)
        basis_raw = v3["basis"]
        if basis_raw["kind"] == "reset":
            basis = {"kind": "reset", "reset": copy.deepcopy(basis_raw["reset"])}
        else:
            state = copy.deepcopy(basis_raw["state"])
            for adv in state["advisories"].values():
                adv["amended_day"] = None
                adv["withdrawn_day"] = None
            basis = {"kind": "import", "format": basis_raw["format"],
                     "floor_day": basis_raw["floor_day"], "state": state}
        events = []
        for ev in v3["events"]:
            if ev["t"] == "advisory":
                rec = copy.deepcopy(ev["rec"])
                rec["amended_day"] = None
                rec["withdrawn_day"] = None
                events.append({"t": "advisory", "rec": rec})
            elif ev["t"] == "exploited":
                events.append({"t": "exploited", "advisory_id": ev["advisory_id"],
                               "day": ev["day"], "since": ev["day"]})
            else:
                events.append(copy.deepcopy(ev))
        import_day = v3["highest_day"]
        basis_day = 0 if basis["kind"] == "reset" else basis["floor_day"]
        if import_day < basis_day:
            vfail("import_day is below the basis day")
        for ev in events:
            if request_day(ev) > import_day:
                vfail("import_day is below an event day")
        return {"basis": basis, "events": events,
                "highest_day": v3["highest_day"],
                "import_day": import_day, "import_index": len(events),
                "idempotency": v3["idempotency"]}

    def _validate_v4_event(self, raw, temp: "Service", highest: int) -> dict:
        need_obj(raw, "event")
        kind = raw.get("t")
        if kind == "release":
            need_keys(raw, ("t", "rec"), name="release event")
            rec = need_obj(raw["rec"], "rec")
            need_keys(rec, ("ecosystem", "package", "version", "day",
                            "requires"), name="release")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            version = v_version(rec["version"], ecosystem)
            day = v_day(rec["day"])
            requires = v_requires(rec["requires"], ecosystem, package)
            key = f"{ecosystem}/{package}"
            at = versions.order(ecosystem, version)
            if (key, at) in temp.release_orders:
                vfail("duplicate release in events")
            return {"t": "release", "rec": {
                "ecosystem": ecosystem, "package": package, "version": version,
                "day": day, "requires": requires}}
        if kind == "advisory":
            need_keys(raw, ("t", "rec"), name="advisory event")
            rec = need_obj(raw["rec"], "rec")
            need_keys(rec, ("advisory_id", "ecosystem", "package", "ranges",
                            "severity", "likelihood", "published_day",
                            "exploited_day", "amended_day", "withdrawn_day"),
                      name="advisory")
            advisory_id = v_id(rec["advisory_id"], "advisory_id")
            if advisory_id in temp.advisories:
                vfail("duplicate advisory in events")
            if rec["amended_day"] is not None or \
                    rec["withdrawn_day"] is not None:
                vfail("advisory publication cannot be amended or withdrawn")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            ranges = v_ranges(rec["ranges"], ecosystem)
            severity = need_int(rec["severity"], "severity", 0, 100)
            likelihood = need_int(rec["likelihood"], "likelihood", 0, 1000)
            day = need_int(rec["published_day"], "published_day", 0)
            if rec["exploited_day"] is not None:
                vfail("advisory event cannot pre-set exploited_day")
            return {"t": "advisory", "rec": {
                "advisory_id": advisory_id, "ecosystem": ecosystem,
                "package": package, "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": day,
                "exploited_day": None, "amended_day": None,
                "withdrawn_day": None}}
        if kind == "amendment":
            need_keys(raw, ("t", "advisory_id", "day"),
                      ("ranges", "severity"), name="amendment event")
            if "ranges" not in raw and "severity" not in raw:
                vfail("amendment needs ranges or severity")
            advisory_id = v_id(raw["advisory_id"], "advisory_id")
            day = v_day(raw["day"])
            record = temp.advisories.get(advisory_id)
            if record is None:
                vfail("amendment references unknown advisory")
            if record["withdrawn_day"] is not None:
                vfail("amendment of a withdrawn advisory")
            out = {"t": "amendment", "advisory_id": advisory_id, "day": day}
            if "ranges" in raw:
                out["ranges"] = v_ranges(raw["ranges"], record["ecosystem"])
            if "severity" in raw:
                out["severity"] = need_int(raw["severity"], "severity", 0, 100)
            return out
        if kind == "withdrawal":
            need_keys(raw, ("t", "advisory_id", "day"), name="withdrawal event")
            advisory_id = v_id(raw["advisory_id"], "advisory_id")
            day = v_day(raw["day"])
            record = temp.advisories.get(advisory_id)
            if record is None:
                vfail("withdrawal references unknown advisory")
            if record["withdrawn_day"] is not None:
                vfail("advisory is already withdrawn")
            return {"t": "withdrawal", "advisory_id": advisory_id, "day": day}
        if kind == "exploited":
            need_keys(raw, ("t", "advisory_id", "day", "since"),
                      name="exploited event")
            advisory_id = v_id(raw["advisory_id"], "advisory_id")
            day = v_day(raw["day"])
            since = need_int(raw["since"], "since", 0, day)
            record = temp.advisories.get(advisory_id)
            if record is None:
                vfail("exploited event references unknown advisory")
            if record["withdrawn_day"] is not None:
                vfail("exploited event on a withdrawn advisory")
            if record["exploited_day"] is not None:
                vfail("advisory already exploited in events")
            if since < record["published_day"]:
                vfail("since is before publication")
            return {"t": "exploited", "advisory_id": advisory_id,
                    "day": day, "since": since}
        if kind == "scan":
            need_keys(raw, ("t", "deployment_id", "day", "packages"),
                      name="scan event")
            deployment_id = v_id(raw["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("scan event references unknown deployment")
            day = v_day(raw["day"])
            packages_in = need_obj(raw["packages"], "packages")
            packages = {}
            for composite, version in packages_in.items():
                ecosystem, _package = split_pkg_key(composite, "scan packages")
                v_version(version, ecosystem)
                if (composite, versions.order(ecosystem, version)) \
                        not in temp.release_orders:
                    vfail("scan event names an unreleased version")
                packages[composite] = version
            return {"t": "scan", "deployment_id": deployment_id,
                    "day": day, "packages": packages}
        if kind == "change":
            need_keys(raw, ("t", "deployment_id", "day"),
                      ("criticality", "windows"), name="change event")
            deployment_id = v_id(raw["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("change event references unknown deployment")
            day = v_day(raw["day"])
            out = {"t": "change", "deployment_id": deployment_id, "day": day}
            if "criticality" in raw:
                out["criticality"] = v_criticality(raw["criticality"])
            if "windows" in raw:
                out["windows"] = v_windows(raw["windows"])
            if "criticality" not in out and "windows" not in out:
                vfail("change event without fields")
            return out
        if kind == "token":
            need_keys(raw, ("t", "caller_kind", "target", "new_token", "day"),
                      name="token event")
            caller_kind = raw["caller_kind"]
            target = raw["target"]
            if caller_kind == "role":
                if target not in ("feed", "scanner"):
                    vfail("invalid role target")
            elif caller_kind == "team":
                v_id(target, "team_id")
                if target not in temp.teams:
                    vfail("token event references unknown team")
            else:
                vfail("invalid caller_kind")
            new_token = need_nonempty_str(raw["new_token"], "new_token")
            if new_token in temp.used_tokens:
                vfail("token event reuses a used token")
            day = v_day(raw["day"])
            return {"t": "token", "caller_kind": caller_kind,
                    "target": target, "new_token": new_token, "day": day}
        if kind == "plan":
            need_keys(raw, ("t", "plan"), name="plan event")
            plan = need_obj(raw["plan"], "plan")
            need_keys(plan, ("day", "slots", "upgrades"), name="plan")
            day = v_day(plan["day"])
            slots = v_slots(plan["slots"])
            if day in temp.plan_days:
                vfail("duplicate plan day in events")
            upgrades_raw = need_list(plan["upgrades"], "upgrades")
            upgrades = []
            seen: set = set()
            for upgrade in upgrades_raw:
                need_keys(upgrade, ("deployment_id", "ecosystem", "package",
                                    "version"), name="upgrade")
                dep_id = v_id(upgrade["deployment_id"], "deployment_id")
                dep = temp.deployments.get(dep_id)
                if dep is None:
                    vfail("plan upgrade references unknown deployment")
                ecosystem = v_ecosystem(upgrade["ecosystem"])
                package = v_pkg(upgrade["package"])
                version = v_version(upgrade["version"], ecosystem)
                key = f"{ecosystem}/{package}"
                pair = (dep_id, key)
                if pair in seen:
                    vfail("duplicate upgrade in plan event")
                seen.add(pair)
                running = dep["packages"].get(key)
                if running is None:
                    vfail("plan upgrade names a package not running")
                at = versions.order(ecosystem, version)
                if at <= versions.order(ecosystem, running):
                    vfail("plan upgrade is not newer than the running version")
                if (key, at) not in temp.release_orders:
                    vfail("plan upgrade names an unreleased version")
                if (key, at) in temp.yanked_orders:
                    vfail("plan upgrade names a yanked version")
                if day % 7 not in dep["windows"]:
                    vfail("plan upgrade is outside the deployment's windows")
                if any(fz["deployment_id"] == dep_id and
                       fz["from"] <= day <= fz["until"]
                       for fz in temp.freezes):
                    vfail("plan upgrade touches a frozen deployment")
                spelling = temp._release_spelling(key, at) or version
                upgrades.append({"deployment_id": dep_id,
                                 "ecosystem": ecosystem, "package": package,
                                 "version": spelling})
            if planner.cost(upgrades) > slots:
                vfail("plan upgrades exceed slots")
            return {"t": "plan", "plan": {
                "day": day, "slots": slots, "upgrades": upgrades}}
        if kind == "yank":
            need_keys(raw, ("t", "rec"), name="yank event")
            rec = need_obj(raw["rec"], "rec")
            need_keys(rec, ("ecosystem", "package", "version", "day"),
                      name="yank")
            ecosystem = v_ecosystem(rec["ecosystem"])
            package = v_pkg(rec["package"])
            version = v_version(rec["version"], ecosystem)
            day = v_day(rec["day"])
            key = f"{ecosystem}/{package}"
            at = versions.order(ecosystem, version)
            if (key, at) not in temp.release_orders:
                vfail("yank event names an unreleased version")
            if (key, at) in temp.yanked_orders:
                vfail("duplicate yank in events")
            spelling = temp._release_spelling(key, at) or version
            return {"t": "yank", "rec": {
                "ecosystem": ecosystem, "package": package,
                "version": spelling, "day": day}}
        if kind == "freeze":
            need_keys(raw, ("t", "rec"), name="freeze event")
            rec = need_obj(raw["rec"], "rec")
            need_keys(rec, ("deployment_id", "from", "until", "day"),
                      name="freeze")
            deployment_id = v_id(rec["deployment_id"], "deployment_id")
            if deployment_id not in temp.deployments:
                vfail("freeze event references unknown deployment")
            day = need_int(rec["day"], "day", 0)
            start = need_int(rec["from"], "from", 0)
            until = need_int(rec["until"], "until", 0)
            if start < day:
                vfail("freeze from must be at least day")
            if until < start:
                vfail("freeze until must be at least from")
            return {"t": "freeze", "rec": {
                "deployment_id": deployment_id, "from": start,
                "until": until, "day": day}}
        if kind == "acceptance":
            need_keys(raw, ("t", "deployment_id", "advisory_id", "from",
                            "until"), name="acceptance event")
            deployment_id = v_id(raw["deployment_id"], "deployment_id")
            advisory_id = v_id(raw["advisory_id"], "advisory_id")
            start = v_day(raw["from"])
            until = need_int(raw["until"], "until")
            if until < start:
                vfail("acceptance until must be at least from")
            if deployment_id not in temp.deployments:
                vfail("acceptance references unknown deployment")
            if advisory_id not in temp.advisories:
                vfail("acceptance references unknown advisory")
            if not temp.engine.has_open(deployment_id, advisory_id, highest):
                vfail("acceptance names a deployment with no open exposure")
            return {"t": "acceptance", "deployment_id": deployment_id,
                    "advisory_id": advisory_id, "from": start, "until": until}
        vfail("unknown event type")

    def _validate_v4_payload(self, p: dict) -> dict:
        need_keys(p, ("basis", "events", "highest_day", "import_day",
                      "import_index", "idempotency"), name="payload")
        basis_raw = need_obj(p["basis"], "basis")
        kind = basis_raw.get("kind")
        if kind == "reset":
            need_keys(basis_raw, ("kind", "reset"), name="basis")
            reset = self._validate_reset(need_obj(basis_raw["reset"], "reset"))
            basis = {"kind": "reset", "reset": reset}
        elif kind == "import":
            need_keys(basis_raw, ("kind", "format", "floor_day", "state"),
                      name="basis")
            fmt = basis_raw["format"]
            if not isinstance(fmt, str) or fmt not in (EXPORT_FORMAT,
                                                       LEGACY_FORMAT):
                vfail("invalid basis format")
            floor_day = need_int(basis_raw["floor_day"], "floor_day", 0)
            state = self._validate_state(basis_raw["state"], state4=True)
            if floor_day != self._floor_of_state(state):
                vfail("floor_day does not match the imported state")
            basis = {"kind": "import", "format": fmt, "floor_day": floor_day,
                     "state": state}
        else:
            vfail("invalid basis kind")
        highest_day = need_int(p["highest_day"], "highest_day", 0)
        import_day = p["import_day"]
        if import_day is not None:
            import_day = need_int(import_day, "import_day", 0)
        import_index = need_int(p["import_index"], "import_index", 0)
        events_raw = need_list(p["events"], "events")
        if (import_index == 0) != (import_day is None):
            vfail("import_index and import_day disagree")
        if import_index > len(events_raw):
            vfail("import_index exceeds events")
        if import_day is not None and import_day > highest_day:
            vfail("import_day is after highest_day")
        temp = object.__new__(Service)
        temp._clear_state()
        temp._apply_basis(basis)
        highest = temp.highest_day
        basis_day = highest
        max_request = basis_day
        normalized_events = []
        prefix_done = import_index == 0
        for index, raw in enumerate(events_raw):
            normalized = self._validate_v4_event(raw, temp, highest)
            day = request_day(normalized)
            if index < import_index:
                if day > import_day or day < highest:
                    vfail("imported history event day is out of order")
            else:
                if normalized["t"] == "scan":
                    low = max(0, highest - 14)
                    if normalized["day"] < low:
                        vfail("scan event day is too low")
                    if import_day is not None and normalized["day"] < import_day:
                        vfail("scan event is before import_day")
                elif day < highest:
                    vfail("event day goes backwards")
            temp._apply_state_event(copy.deepcopy(normalized), index + 1)
            if day > highest:
                highest = day
            temp.highest_day = highest
            if day > max_request:
                max_request = day
            normalized_events.append(normalized)
            if not prefix_done and index + 1 == import_index:
                if highest != import_day:
                    vfail("imported history does not end at import_day")
                prefix_done = True
        if highest_day < basis_day or highest_day < max_request:
            vfail("highest_day is too low")
        idempotency = self._validate_idempotency(
            need_list(p["idempotency"], "idempotency"), temp.teams)
        return copy.deepcopy({
            "basis": basis, "events": normalized_events,
            "highest_day": highest_day, "import_day": import_day,
            "import_index": import_index, "idempotency": idempotency})

    # --- endpoints ---------------------------------------------------------

    def ep_tokens(self, caller: str, path: str, headers, body_bytes: bytes,
                  query_string: str = ""):
        if caller != "ops":
            self._forbid()

        def validate(obj):
            keys = set(obj.keys())
            if "role" in keys:
                need_keys(obj, ("token", "day", "role"))
                role = obj["role"]
                if role not in ("feed", "scanner"):
                    vfail("role must be feed or scanner")
                kind, target = "role", role
            elif "team_id" in keys:
                need_keys(obj, ("token", "day", "team_id"))
                kind, target = "team", v_id(obj["team_id"], "team_id")
            else:
                vfail("body must name role or team_id")
            token = need_nonempty_str(obj["token"], "token")
            day = v_day(obj["day"])
            return {"token": token, "day": day, "kind": kind, "target": target}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        kind, target, token = ctx["kind"], ctx["target"], ctx["token"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if kind == "team" and target not in self.teams:
            return self._refuse_idem(caller, path, key, canonical, 404,
                                     "not_found", "unknown team")
        if token in self.used_tokens:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "token_taken", "token has already been used")
        if kind == "role":
            resp = {"token": {"role": target, "day": day}}
        else:
            resp = {"token": {"team_id": target, "day": day}}
        event = {"t": "token", "caller_kind": kind, "target": target,
                 "new_token": token, "day": day}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_releases(self, caller: str, path: str, headers, body_bytes: bytes,
                    query_string: str = ""):
        if caller != "feed":
            self._forbid()

        def validate(obj):
            need_keys(obj, ("package", "version", "day"),
                      ("ecosystem", "requires"))
            ecosystem = v_ecosystem(obj.get("ecosystem", "plain"))
            package = v_pkg(obj["package"])
            version = v_version(obj["version"], ecosystem)
            day = v_day(obj["day"])
            requires = v_requires(obj["requires"], ecosystem, package) \
                if "requires" in obj else []
            return {"ecosystem": ecosystem, "package": package,
                    "version": version, "day": day, "requires": requires}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        ecosystem, package = ctx["ecosystem"], ctx["package"]
        version = ctx["version"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        pair = (f"{ecosystem}/{package}", versions.order(ecosystem, version))
        if pair in self.release_orders:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_released",
                                     "package version is already released")
        rec = {"ecosystem": ecosystem, "package": package,
               "version": version, "day": day,
               "requires": copy.deepcopy(ctx["requires"])}
        resp = {"release": copy.deepcopy(rec)}
        event = {"t": "release", "rec": rec}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def ep_advisories(self, caller: str, path: str, headers, body_bytes: bytes,
                      query_string: str = ""):
        if caller != "feed":
            self._forbid()

        def validate(obj):
            need_keys(obj, ("advisory_id", "package", "ranges", "severity",
                            "likelihood", "day"), ("ecosystem",))
            ecosystem = v_ecosystem(obj.get("ecosystem", "plain"))
            return {
                "advisory_id": v_id(obj["advisory_id"], "advisory_id"),
                "ecosystem": ecosystem,
                "package": v_pkg(obj["package"]),
                "ranges": v_ranges(obj["ranges"], ecosystem),
                "severity": need_int(obj["severity"], "severity", 0, 100),
                "likelihood": need_int(obj["likelihood"], "likelihood", 0, 1000),
                "day": v_day(obj["day"]),
            }

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        advisory_id = ctx["advisory_id"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if advisory_id in self.advisories:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_exists", "advisory already exists")
        rec = {
            "advisory_id": advisory_id, "ecosystem": ctx["ecosystem"],
            "package": ctx["package"],
            "ranges": ctx["ranges"], "severity": ctx["severity"],
            "likelihood": ctx["likelihood"], "published_day": day,
            "exploited_day": None, "amended_day": None, "withdrawn_day": None,
        }
        resp = {"advisory": copy.deepcopy(rec)}
        event = {"t": "advisory", "rec": rec}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def ep_yanks(self, caller: str, path: str, headers, body_bytes: bytes,
                 query_string: str = ""):
        if caller != "feed":
            self._forbid()

        def validate(obj):
            need_keys(obj, ("package", "version", "day"), ("ecosystem",))
            ecosystem = v_ecosystem(obj.get("ecosystem", "plain"))
            package = v_pkg(obj["package"])
            version = v_version(obj["version"], ecosystem)
            day = v_day(obj["day"])
            return {"ecosystem": ecosystem, "package": package,
                    "version": version, "day": day}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        ecosystem, package, version = (ctx["ecosystem"], ctx["package"],
                                       ctx["version"])
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        composite = f"{ecosystem}/{package}"
        at = versions.order(ecosystem, version)
        if (composite, at) not in self.release_orders:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "unknown_release",
                                     "yank names an unreleased package version")
        if (composite, at) in self.yanked_orders:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_yanked",
                                     "release is already yanked")
        spelling = self._release_spelling(composite, at) or version
        rec = {"ecosystem": ecosystem, "package": package,
               "version": spelling, "day": day}
        resp = {"yank": copy.deepcopy(rec)}
        event = {"t": "yank", "rec": rec}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_freezes(self, caller: str, path: str, headers, body_bytes: bytes,
                   query_string: str = ""):
        team = self._team_of(caller)
        if caller != "ops" and team is None:
            self._forbid()

        def validate(obj):
            need_keys(obj, ("deployment_id", "from", "until", "day"))
            deployment_id = v_id(obj["deployment_id"], "deployment_id")
            day = need_int(obj["day"], "day", 0)
            start = need_int(obj["from"], "from", 0)
            until = need_int(obj["until"], "until", 0)
            if start < day:
                vfail("from must be at least day")
            if until < start:
                vfail("until must be at least from")
            return {"deployment_id": deployment_id, "from": start,
                    "until": until, "day": day}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        deployment_id = ctx["deployment_id"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        dep = self.deployments.get(deployment_id)
        if dep is None or (team is not None and dep["team_id"] != team):
            return self._refuse_idem(caller, path, key, canonical, 404,
                                     "not_found", "unknown deployment")
        rec = {"deployment_id": deployment_id, "from": ctx["from"],
               "until": ctx["until"], "day": day}
        resp = {"freeze": copy.deepcopy(rec)}
        event = {"t": "freeze", "rec": rec}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def ep_get_advisory(self, caller: str, advisory_id: str,
                        query_string: str = ""):
        if caller != "ops":
            self._forbid()
        record = self.advisories.get(advisory_id)
        if record is None:
            return 404, error_body("not_found", "unknown advisory")
        if query_string:
            vfail("unknown query parameter")
        return 200, {"advisory": copy.deepcopy(record)}

    def ep_exploited(self, caller: str, advisory_id: str, path: str, headers,
                     body_bytes: bytes, query_string: str = ""):
        if caller != "feed":
            self._forbid()
        record = self.advisories.get(advisory_id)
        if record is None:
            return 404, error_body("not_found", "unknown advisory")

        def validate(obj):
            need_keys(obj, ("day",), ("since",))
            day = v_day(obj["day"])
            out = {"day": day}
            if "since" in obj:
                out["since"] = need_int(obj["since"], "since", 0, day)
            return out

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        since = ctx.get("since")
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if record["withdrawn_day"] is not None:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "withdrawn", "advisory is withdrawn")
        if record["exploited_day"] is not None:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_exploited",
                                     "advisory is already exploited")
        if since is not None and since < record["published_day"]:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "before_publication",
                                     "since is before the advisory was published")
        effective = since if since is not None else day
        updated = copy.deepcopy(record)
        updated["exploited_day"] = effective
        resp = {"advisory": updated}
        event = {"t": "exploited", "advisory_id": advisory_id, "day": day,
                 "since": effective}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_amendments(self, caller: str, advisory_id: str, path: str, headers,
                      body_bytes: bytes, query_string: str = ""):
        if caller != "feed":
            self._forbid()
        record = self.advisories.get(advisory_id)
        if record is None:
            return 404, error_body("not_found", "unknown advisory")

        def validate(obj):
            if "day" not in obj or not ({"ranges", "severity"} & set(obj)):
                vfail("an amendment needs day and ranges or severity")
            need_keys(obj, ("day",), ("ranges", "severity"))
            day = v_day(obj["day"])
            out = {"day": day}
            if "ranges" in obj:
                out["ranges"] = v_ranges(obj["ranges"], record["ecosystem"])
            if "severity" in obj:
                out["severity"] = need_int(obj["severity"], "severity", 0, 100)
            return out

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if record["withdrawn_day"] is not None:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "withdrawn", "advisory is withdrawn")
        updated = copy.deepcopy(record)
        if "ranges" in ctx:
            updated["ranges"] = copy.deepcopy(ctx["ranges"])
        if "severity" in ctx:
            updated["severity"] = ctx["severity"]
        updated["amended_day"] = day
        resp = {"advisory": updated}
        event = {"t": "amendment", "advisory_id": advisory_id, "day": day}
        if "ranges" in ctx:
            event["ranges"] = copy.deepcopy(ctx["ranges"])
        if "severity" in ctx:
            event["severity"] = ctx["severity"]
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_withdrawal(self, caller: str, advisory_id: str, path: str, headers,
                      body_bytes: bytes, query_string: str = ""):
        if caller != "feed":
            self._forbid()
        record = self.advisories.get(advisory_id)
        if record is None:
            return 404, error_body("not_found", "unknown advisory")

        def validate(obj):
            need_keys(obj, ("day",))
            return {"day": v_day(obj["day"])}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if record["withdrawn_day"] is not None:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "withdrawn", "advisory is withdrawn")
        updated = copy.deepcopy(record)
        updated["withdrawn_day"] = day
        resp = {"advisory": updated}
        event = {"t": "withdrawal", "advisory_id": advisory_id, "day": day}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_acceptances(self, caller: str, path: str, headers, body_bytes: bytes,
                       query_string: str = ""):
        team = self._team_of(caller)
        if caller != "ops" and team is None:
            self._forbid()

        def validate(obj):
            need_keys(obj, ("deployment_id", "advisory_id", "until", "day"))
            deployment_id = v_id(obj["deployment_id"], "deployment_id")
            advisory_id = v_id(obj["advisory_id"], "advisory_id")
            day = v_day(obj["day"])
            until = need_int(obj["until"], "until")
            if until < day:
                vfail("until must be at least day")
            return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                    "until": until, "day": day}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        deployment_id = ctx["deployment_id"]
        advisory_id = ctx["advisory_id"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        dep = self.deployments.get(deployment_id)
        if dep is None or (team is not None and dep["team_id"] != team):
            return self._refuse_idem(caller, path, key, canonical, 404,
                                     "not_found", "unknown deployment")
        if advisory_id not in self.advisories or not self.engine.has_open(
                deployment_id, advisory_id, self.highest_day):
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "not_exposed",
                                     "deployment has no open exposure to that advisory")
        resp = {"acceptance": {"deployment_id": deployment_id,
                               "advisory_id": advisory_id, "from": day,
                               "until": ctx["until"]}}
        event = {"t": "acceptance", "deployment_id": deployment_id,
                 "advisory_id": advisory_id, "from": day,
                 "until": ctx["until"]}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def _tops(self, packages: dict) -> dict:
        edges: dict[str, list[str]] = {}
        for key, version in packages.items():
            ecosystem = key.split("/", 1)[0]
            seen_edges = []
            for requirement in self._requires_for(key, version):
                dep = f"{ecosystem}/{requirement['package']}"
                if dep in packages:
                    seen_edges.append(dep)
            edges[key] = seen_edges
        required = {dep for found in edges.values() for dep in found}
        via: dict[str, set] = {key: set() for key in packages}
        for top in sorted(set(packages) - required):
            seen: set = set()
            stack = [top]
            while stack:
                key = stack.pop()
                if key in seen:
                    continue
                seen.add(key)
                via[key].add(top.split("/", 1)[1])
                stack.extend(edges[key])
        return {key: sorted(names) for key, names in via.items()}

    def _parse_as_of(self, raw: str) -> int:
        if not DIGITS_RE.fullmatch(raw):
            vfail("as_of must be a day")
        value = int(raw)
        if value > self.highest_day:
            vfail("as_of is after the highest accepted day")
        if self.floor_day is not None and value < self.floor_day:
            vfail("as_of is before the import floor")
        return value

    def _parse_known(self, raw: str, as_of: int) -> int:
        if not DIGITS_RE.fullmatch(raw):
            vfail("known must be a day")
        value = int(raw)
        if value < as_of:
            vfail("known is before as_of")
        if value > self.highest_day:
            vfail("known is after the highest accepted day")
        if self.import_day is not None and value < self.import_day:
            vfail("known is before the import floor")
        return value

    def _prefix_engine(self, known: int) -> Engine:
        cache_key = (self.version, known)
        cached = self._prefix_cache.get(cache_key)
        if cached is not None:
            return cached
        cut = len(self.events)
        for index, event in enumerate(self.events):
            if request_day(event) > known:
                cut = index
                break
        same = self._prefix_by_cut.get(cut)
        if same is not None:
            self._prefix_cache[cache_key] = same
            return same
        base_cut = -1
        base = None
        for candidate, engine0 in self._prefix_by_cut.items():
            if base_cut < candidate < cut:
                base_cut = candidate
                base = engine0
        engine = Engine(self.basis, self._tops_cache)
        for index in range(cut):
            engine.apply_event(self.events[index], index + 1)
        if base is not None:
            scan_deps: set[str] = set()
            adv_keys: set[str] = set()
            for event in self.events[base_cut:cut]:
                kind = event["t"]
                if kind == "scan":
                    scan_deps.add(event["deployment_id"])
                elif kind == "advisory":
                    rec = event["rec"]
                    adv_keys.add(f"{rec['ecosystem']}/{rec['package']}")
                elif kind in ("amendment", "withdrawal"):
                    key = engine.adv_key.get(event["advisory_id"])
                    if key is not None:
                        adv_keys.add(key)
            adv_deps: set[str] = set()
            for key in adv_keys:
                adv_deps.update(engine.key_deps.get(key, ()))
            old_keys = base.dep_keys
            for dep, prev in list(base.timeline_cache.items()):
                if engine.dep_keys.get(dep) != old_keys.get(dep):
                    engine.timeline_cache.pop(dep, None)
                    engine._timeline_state(dep)
                elif dep in scan_deps or dep in adv_deps:
                    engine._reuse_timeline(dep, prev, base_cut)
                else:
                    engine.timeline_cache[dep] = prev
        self._prefix_by_cut[cut] = engine
        if len(self._prefix_by_cut) > 3:
            for stale in sorted(self._prefix_by_cut)[:-3]:
                del self._prefix_by_cut[stale]
        self._prefix_cache[cache_key] = engine
        if len(self._prefix_cache) > 8:
            for stale_key in list(self._prefix_cache)[:-8]:
                del self._prefix_cache[stale_key]
        return engine

    def _scan_view_after(self, deployment_id: str, day: int, packages: dict,
                         seq: int) -> dict:
        dep = self.deployments[deployment_id]
        engine = self.engine
        candidates = []
        seed = engine.seed_scan.get(deployment_id)
        if seed is not None:
            candidates.append((seed[0], 0, seed[2]))
        for sday, sseq, spackages in engine.scan_moments.get(deployment_id, ()):
            candidates.append((sday, sseq, spackages))
        best = max(candidates, key=lambda item: (item[0], item[1])) \
            if candidates else None
        if best is None or (day, seq) > (best[0], best[1]):
            new_packages = packages
        else:
            new_packages = best[2]
        previous = dep["last_scan_day"]
        last_scan = day if previous is None else max(previous, day)
        return self._deployment_view(deployment_id, dep,
                                     packages=new_packages,
                                     last_scan_day=last_scan)

    def _deployment_view(self, dep_id: str, dep: dict, criticality=None,
                         windows=None, packages=None, last_scan_day="__keep__"):
        packages = dep["packages"] if packages is None else packages
        last_scan = dep["last_scan_day"] if last_scan_day == "__keep__" else last_scan_day
        entries = []
        for composite, version in packages.items():
            ecosystem, package = composite.split("/", 1)
            entries.append((ecosystem, package, version))
        entries.sort(key=lambda row: (row[0], row[1]))
        return {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": dep["criticality"] if criticality is None else criticality,
            "windows": list(dep["windows"] if windows is None else windows),
            "packages": [{"ecosystem": ecosystem, "package": package,
                          "version": version}
                         for ecosystem, package, version in entries],
            "last_scan_day": last_scan,
        }

    def ep_get_deployment(self, caller: str, deployment_id: str,
                          query_string: str = ""):
        team = self._team_of(caller)
        if caller != "ops" and team is None:
            self._forbid()
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return 404, error_body("not_found", "unknown deployment")
        if team is not None and dep["team_id"] != team:
            return 404, error_body("not_found", "unknown deployment")
        as_of = None
        if query_string:
            pairs = parse_qsl(query_string, keep_blank_values=True)
            params: dict[str, str] = {}
            for name, value in pairs:
                if name != "as_of":
                    vfail(f"unknown query parameter {name}")
                if name in params:
                    vfail(f"duplicate query parameter {name}")
                params[name] = value
            if "as_of" in params:
                as_of = self._parse_as_of(params["as_of"])
        engine = self.engine
        day = as_of if as_of is not None else self.highest_day
        packages, last_scan = engine.deployment_at(deployment_id, day)
        crit = engine._crit_map(day).get(deployment_id, dep["criticality"])
        wins = engine._win_map(day).get(deployment_id, dep["windows"])
        return 200, {"deployment": self._deployment_view(
            deployment_id, dep, criticality=crit, windows=wins,
            packages=packages, last_scan_day=last_scan)}

    def ep_scan(self, caller: str, deployment_id: str, path: str, headers,
                body_bytes: bytes, query_string: str = ""):
        if caller != "scanner":
            self._forbid()
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return 404, error_body("not_found", "unknown deployment")

        def validate(obj):
            need_keys(obj, ("day", "packages"))
            day = v_day(obj["day"])
            rows = need_list(obj["packages"], "packages")
            new_packages: dict[str, str] = {}
            for row in rows:
                need_keys(row, ("package", "version"), ("ecosystem",),
                          name="package")
                ecosystem = v_ecosystem(row.get("ecosystem", "plain"))
                package = v_pkg(row["package"])
                version = v_version(row["version"], ecosystem)
                composite = f"{ecosystem}/{package}"
                if composite in new_packages:
                    vfail("package listed twice")
                new_packages[composite] = version
            return {"day": day, "packages": new_packages}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        new_packages = ctx["packages"]
        if day < self.highest_day - 14 or (
                self.import_day is not None and day < self.import_day):
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "scan day is too far behind")
        for composite, version in new_packages.items():
            ecosystem = composite.split("/", 1)[0]
            if (composite, versions.order(ecosystem, version)) \
                    not in self.release_orders:
                return self._refuse_idem(caller, path, key, canonical, 409,
                                         "unknown_release",
                                         "scan names an unreleased package version")
        seq = len(self.events) + 1
        view = self._scan_view_after(deployment_id, day, new_packages, seq)
        resp = {"deployment": view}
        event = {"t": "scan", "deployment_id": deployment_id, "day": day,
                 "packages": dict(new_packages)}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_change(self, caller: str, deployment_id: str, path: str, headers,
                  body_bytes: bytes, query_string: str = ""):
        if caller != "ops":
            self._forbid()
        dep = self.deployments.get(deployment_id)
        if dep is None:
            return 404, error_body("not_found", "unknown deployment")

        def validate(obj):
            need_keys(obj, ("day",), ("criticality", "windows"))
            day = v_day(obj["day"])
            if "criticality" not in obj and "windows" not in obj:
                vfail("a change needs criticality or windows")
            out = {"day": day}
            if "criticality" in obj:
                out["criticality"] = v_criticality(obj["criticality"])
            if "windows" in obj:
                out["windows"] = v_windows(obj["windows"])
            return out

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        criticality = ctx.get("criticality")
        windows = ctx.get("windows")
        view = self._deployment_view(deployment_id, dep, criticality=criticality,
                                     windows=windows)
        resp = {"deployment": view}
        event = {"t": "change", "deployment_id": deployment_id, "day": day}
        if criticality is not None:
            event["criticality"] = criticality
        if windows is not None:
            event["windows"] = windows
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

    def ep_list_exposures(self, caller: str, query_string: str):
        team = self._team_of(caller)
        if caller != "ops" and team is None:
            self._forbid()
        pairs = parse_qsl(query_string, keep_blank_values=True)
        params: dict[str, str] = {}
        for name, value in pairs:
            if name not in ("deployment_id", "ecosystem", "limit", "after",
                            "as_of", "known"):
                vfail(f"unknown query parameter {name}")
            if name in params:
                vfail(f"duplicate query parameter {name}")
            params[name] = value
        deployment_filter = None
        if "deployment_id" in params:
            deployment_filter = v_id(params["deployment_id"], "deployment_id")
        ecosystem_filter = None
        if "ecosystem" in params:
            raw = params["ecosystem"]
            if raw not in versions.ECOSYSTEMS:
                vfail("invalid ecosystem")
            ecosystem_filter = raw
        limit = 100
        if "limit" in params:
            raw = params["limit"]
            if not DIGITS_RE.fullmatch(raw) or len(raw) > 9:
                vfail("limit must be an integer from 1 to 500")
            limit = int(raw)
            if not (1 <= limit <= 500):
                vfail("limit must be an integer from 1 to 500")
        after = None
        if "after" in params:
            raw = params["after"]
            parts = raw.split("/")
            if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or \
                    not ID_RE.fullmatch(parts[1]):
                vfail("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        as_of = None
        if "as_of" in params:
            as_of = self._parse_as_of(params["as_of"])
        known = None
        if "known" in params:
            if as_of is None:
                vfail("known requires as_of")
            known = self._parse_known(params["known"], as_of)

        if deployment_filter is not None:
            dep = self.deployments.get(deployment_filter)
            if dep is None:
                return 404, error_body("not_found", "unknown deployment")
            if team is not None and dep["team_id"] != team:
                return 404, error_body("not_found", "unknown deployment")

        if known is not None:
            engine = self._prefix_engine(known)
            day = as_of
        else:
            engine = self.engine
            day = as_of if as_of is not None else self.highest_day
        rows = []
        for row in engine.rows_at(day):
            deployment_id = row["deployment_id"]
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            dep = self.deployments.get(deployment_id)
            if dep is None:
                continue
            if team is not None and dep["team_id"] != team:
                continue
            if ecosystem_filter is not None and \
                    row["ecosystem"] != ecosystem_filter:
                continue
            rows.append(row)
        rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
        if after is not None:
            rows = [row for row in rows
                    if (row["deployment_id"], row["advisory_id"]) > after]
        has_more = len(rows) > limit
        result = [copy.deepcopy(row) for row in rows[:limit]]
        return 200, {"exposures": result, "has_more": has_more}

    def ep_plans(self, caller: str, path: str, headers, body_bytes: bytes,
                 query_string: str = ""):
        if caller != "ops":
            self._forbid()

        def validate(obj):
            need_keys(obj, ("day", "slots"))
            return {"day": v_day(obj["day"]), "slots": v_slots(obj["slots"])}

        result = self._idem_prelude(caller, path, headers, body_bytes, validate,
                                    query_string)
        if result[0] == "replay":
            return result[1], result[2]
        ctx = result[1]
        day, key, canonical = ctx["day"], ctx["key"], ctx["canonical"]
        slots = ctx["slots"]
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        if day in self.plan_days:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_planned",
                                     "a plan already exists for that day")
        exposures: dict[str, dict[str, dict]] = {}
        for row in self.engine.rows_at(day):
            if row["accepted_until"] is not None:
                continue
            exposures.setdefault(row["deployment_id"], {})[row["advisory_id"]] = {
                "ecosystem": row["ecosystem"], "package": row["package"],
                "version": row["version"], "opened_day": row["opened_day"],
                "fix_by": row["fix_by"],
            }
        deployments_arg = {
            dep_id: {"team_id": dep["team_id"],
                     "criticality": dep["criticality"],
                     "windows": list(dep["windows"]),
                     "packages": dict(dep["packages"])}
            for dep_id, dep in self.deployments.items()
        }
        upgrades = planner.build_plan(day, slots, deployments_arg,
                                      exposures, self.advisories,
                                      self.releases_by_pkg, self.yanks,
                                      self.freezes, self._requires_for)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        resp = {"plan": plan}
        event = {"t": "plan", "plan": plan}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def ep_summary(self, caller: str, query_string: str = ""):
        if caller != "ops":
            self._forbid()
        as_of = None
        known = None
        if query_string:
            pairs = parse_qsl(query_string, keep_blank_values=True)
            params: dict[str, str] = {}
            for name, value in pairs:
                if name not in ("as_of", "known"):
                    vfail(f"unknown query parameter {name}")
                if name in params:
                    vfail(f"duplicate query parameter {name}")
                params[name] = value
            if "as_of" in params:
                as_of = self._parse_as_of(params["as_of"])
            if "known" in params:
                if as_of is None:
                    vfail("known requires as_of")
                known = self._parse_known(params["known"], as_of)
        if known is not None:
            return 200, self._prefix_engine(known).summary_at(as_of)
        day = as_of if as_of is not None else self.highest_day
        return 200, self.engine.summary_at(day)
