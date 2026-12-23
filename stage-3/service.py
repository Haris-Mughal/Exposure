"""In-memory state machine and request pipeline for Exposure Stage 3."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import threading
from pathlib import Path
from urllib.parse import parse_qsl

import planner
import versions

SERVICE_KEY3 = b"exposure-stage-3-export-integrity-key-9e2c4b7a5d16"
SERVICE_KEY = b"exposure-stage-2-export-integrity-key-7d3a9c5e1b84"
LEGACY_KEY = b"exposure-stage-1-export-integrity-key-4f1c9a7e2b6d"
EXPORT_FORMAT3 = "exposure-stage-3-export"
EXPORT_FORMAT = "exposure-stage-2-export"
LEGACY_FORMAT = "exposure-stage-1-export"
EXPORT_VERSION = 1
STATE_EVENT_KINDS = ("release", "advisory", "exploited", "scan", "change",
                     "token", "plan", "yank", "freeze")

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
        self._snap_cache: dict[int, "Service"] = {}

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
        advisory_id = record["advisory_id"]
        self.advisories[advisory_id] = record
        key = self._pkg_key(record["ecosystem"], record["package"])
        self.advisories_by_pkg.setdefault(key, []).append(advisory_id)
        ecosystem = record["ecosystem"]
        for deployment_id, dep in self.deployments.items():
            version = dep["packages"].get(key)
            if version is None:
                continue
            if planner.inside(ecosystem, version, record["ranges"]):
                held = self.exposures.setdefault(deployment_id, {})
                if advisory_id not in held:
                    opened = record["published_day"]
                    held[advisory_id] = {
                        "ecosystem": ecosystem,
                        "package": record["package"],
                        "version": version,
                        "opened_day": opened,
                        "fix_by": planner.fix_by(opened, record["severity"]),
                    }

    def _apply_scan(self, deployment_id: str, day: int, packages: dict) -> None:
        dep = self.deployments[deployment_id]
        dep["packages"] = dict(packages)
        dep["last_scan_day"] = day
        self.scans.append({"deployment_id": deployment_id, "day": day,
                           "packages": dict(packages)})
        held = self.exposures.get(deployment_id, {})
        holding: dict[str, tuple[str, str, str]] = {}
        for key, version in dep["packages"].items():
            ecosystem, package = key.split("/", 1)
            for advisory_id in self.advisories_by_pkg.get(key, ()):
                adv = self.advisories[advisory_id]
                if planner.inside(ecosystem, version, adv["ranges"]):
                    holding[advisory_id] = (ecosystem, package, version)
        for advisory_id in list(held.keys()):
            if advisory_id not in holding:
                del held[advisory_id]
        for advisory_id, (ecosystem, package, version) in holding.items():
            existing = held.get(advisory_id)
            if existing is not None:
                existing["ecosystem"] = ecosystem
                existing["package"] = package
                existing["version"] = version
            else:
                adv = self.advisories[advisory_id]
                held[advisory_id] = {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                    "opened_day": day,
                    "fix_by": planner.fix_by(day, adv["severity"]),
                }
        if held:
            self.exposures[deployment_id] = held
        elif deployment_id in self.exposures:
            del self.exposures[deployment_id]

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
            self.deployments[deployment_id] = {
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": dict(row["packages"]),
                "last_scan_day": row["last_scan_day"],
            }
        for rel in state["releases"]:
            self._add_release(rel)
        self.changes = copy.deepcopy(state["changes"])
        self.advisories = copy.deepcopy(state["advisories"])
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

    def _apply_state_event(self, event: dict) -> None:
        kind = event["t"]
        if kind == "release":
            self._add_release(event["rec"])
        elif kind == "advisory":
            self._add_advisory(event["rec"])
        elif kind == "exploited":
            self.advisories[event["advisory_id"]]["exploited_day"] = event["day"]
        elif kind == "scan":
            self._apply_scan(event["deployment_id"], event["day"], event["packages"])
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
        else:
            raise RuntimeError(f"unknown event type {kind!r}")

    def _apply_event(self, event: dict) -> None:
        kind = event["t"]
        self._snap_cache = {}
        if kind == "reset":
            self._apply_basis({"kind": "reset", "reset": event["reset"]})
            return
        if kind == "import":
            payload = event["payload"]
            self._apply_basis(payload["basis"])
            for state_event in payload["events"]:
                self._apply_state_event(state_event)
                self.events.append(copy.deepcopy(state_event))
            self.highest_day = payload["highest_day"]
            self.idem = {}
            for record in payload["idempotency"]:
                self.idem[(record["caller"], record["key"])] = copy.deepcopy(record)
            return
        if kind in STATE_EVENT_KINDS:
            self._apply_state_event(event)
            normalized = {name: value for name, value in event.items()
                          if name not in ("idem", "accept_day")}
            self.events.append(copy.deepcopy(normalized))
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
            "idempotency": idempotency,
        }
        mac = hmac.new(SERVICE_KEY3, canonical_json(payload).encode("utf-8"),
                       hashlib.sha256).hexdigest()
        return {"format": EXPORT_FORMAT3, "version": EXPORT_VERSION,
                "payload": payload, "mac": mac}

    def handle_import(self, body_bytes: bytes):
        obj = parse_body_object(body_bytes)
        need_keys(obj, ("format", "version", "payload", "mac"))
        fmt = obj["format"]
        if not isinstance(fmt, str) or fmt not in (
                EXPORT_FORMAT3, EXPORT_FORMAT, LEGACY_FORMAT):
            vfail("unrecognised export format")
        if type(obj["version"]) is not int or obj["version"] != EXPORT_VERSION:
            vfail("unrecognised export version")
        mac = need_str(obj["mac"], "mac")
        payload = need_obj(obj["payload"], "payload")
        if fmt == EXPORT_FORMAT3:
            key = SERVICE_KEY3
        elif fmt == EXPORT_FORMAT:
            key = SERVICE_KEY
        else:
            key = LEGACY_KEY
        expected = hmac.new(key, canonical_json(payload).encode("utf-8"),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            vfail("export integrity check failed")
        if fmt == EXPORT_FORMAT3:
            normalized = self._validate_v3_payload(payload)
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
        basis = {"kind": "import", "format": fmt, "floor_day": floor_day,
                 "state": clean_state}
        return {"basis": basis, "events": [],
                "highest_day": state["highest_day"],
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

    def _validate_payload(self, p: dict, require_requires: bool = False) -> dict:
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
            advisories[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": ecosystem,
                "package": package, "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": published,
                "exploited_day": exploited,
            }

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

    def _validate_state(self, p: dict) -> dict:
        need_keys(p, self.STATE_KEYS, name="state")
        work = dict(p)
        work["idempotency"] = []
        state = self._validate_payload(work, require_requires=True)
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
        for raw in events_raw:
            normalized = self._validate_event(raw, temp, highest)
            temp._apply_state_event(normalized)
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
            "exploited_day": None,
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
        if record["exploited_day"] is not None:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "already_exploited",
                                     "advisory is already exploited")
        updated = copy.deepcopy(record)
        updated["exploited_day"] = day
        resp = {"advisory": updated}
        event = {"t": "exploited", "advisory_id": advisory_id, "day": day}
        return self._commit(event, 200, resp, caller, path, key, canonical, day)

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

    def _snapshot(self, day: int) -> "Service":
        cached = self._snap_cache.get(day)
        if cached is not None:
            return cached
        snap = object.__new__(Service)
        snap._clear_state()
        snap._apply_basis(self.basis)
        for event in self.events:
            if planner.event_day(event) > day:
                break
            snap._apply_state_event(event)
        snap.highest_day = day
        snap._snap_cache = {}
        self._snap_cache[day] = snap
        return snap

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
        if as_of is not None:
            snap = self._snapshot(as_of)
            return 200, {"deployment": self._deployment_view(
                deployment_id, snap.deployments[deployment_id])}
        return 200, {"deployment": self._deployment_view(deployment_id, dep)}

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
        if day < self.highest_day:
            return self._refuse_idem(caller, path, key, canonical, 409,
                                     "stale_time",
                                     "day is lower than the highest accepted day")
        for composite, version in new_packages.items():
            ecosystem = composite.split("/", 1)[0]
            if (composite, versions.order(ecosystem, version)) \
                    not in self.release_orders:
                return self._refuse_idem(caller, path, key, canonical, 409,
                                         "unknown_release",
                                         "scan names an unreleased package version")
        view = self._deployment_view(deployment_id, dep, packages=new_packages,
                                     last_scan_day=day)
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
                            "as_of"):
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

        if deployment_filter is not None:
            dep = self.deployments.get(deployment_filter)
            if dep is None:
                return 404, error_body("not_found", "unknown deployment")
            if team is not None and dep["team_id"] != team:
                return 404, error_body("not_found", "unknown deployment")

        if as_of is None:
            state = self
            day = self.highest_day
        else:
            state = self._snapshot(as_of)
            day = as_of
        tops_cache: dict[str, dict] = {}
        rows = []
        for deployment_id, held in state.exposures.items():
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            dep = state.deployments.get(deployment_id)
            if dep is None:
                continue
            if team is not None and dep["team_id"] != team:
                continue
            for advisory_id, exp in held.items():
                if ecosystem_filter is not None \
                        and exp["ecosystem"] != ecosystem_filter:
                    continue
                rows.append((deployment_id, advisory_id, exp))
        rows.sort(key=lambda row: (row[0], row[1]))
        if after is not None:
            rows = [row for row in rows if (row[0], row[1]) > after]
        has_more = len(rows) > limit
        page = rows[:limit]
        result = []
        for deployment_id, advisory_id, exp in page:
            adv = state.advisories[advisory_id]
            dep = state.deployments[deployment_id]
            tops = tops_cache.get(deployment_id)
            if tops is None:
                tops = self._tops(dep["packages"])
                tops_cache[deployment_id] = tops
            key = f"{exp['ecosystem']}/{exp['package']}"
            exploited_day = adv["exploited_day"]
            result.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "version": exp["version"],
                "via": list(tops.get(key, [])),
                "opened_day": exp["opened_day"],
                "fix_by": exp["fix_by"],
                "exploited": exploited_day is not None and exploited_day <= day,
                "overdue": day > exp["fix_by"],
            })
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
        upgrades = planner.build_plan(day, slots, self.deployments,
                                      self.exposures, self.advisories,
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
        if as_of is None:
            state = self
            day = self.highest_day
        else:
            state = self._snapshot(as_of)
            day = as_of
        open_count = overdue = exploited_open = risk = 0
        for deployment_id, held in state.exposures.items():
            dep = state.deployments.get(deployment_id)
            if dep is None:
                continue
            for advisory_id, exp in held.items():
                adv = state.advisories.get(advisory_id)
                if adv is None:
                    continue
                open_count += 1
                if day > exp["fix_by"]:
                    overdue += 1
                exceeded = adv["exploited_day"] is not None and \
                    adv["exploited_day"] <= day
                if exceeded:
                    exploited_open += 1
                risk += planner.weight(dep["criticality"], adv["severity"],
                                       adv["exploited_day"] if exceeded else None,
                                       day, exp["fix_by"])
        return 200, {"day": day, "open_exposures": open_count, "overdue": overdue,
                     "exploited_open": exploited_open, "risk": risk}
