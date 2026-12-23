"""In-memory state machine and request pipeline for Exposure Stage 2."""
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

SERVICE_KEY = b"exposure-stage-2-export-integrity-key-7d3a9c5e1b84"
LEGACY_KEY = b"exposure-stage-1-export-integrity-key-4f1c9a7e2b6d"
EXPORT_FORMAT = "exposure-stage-2-export"
LEGACY_FORMAT = "exposure-stage-1-export"
EXPORT_VERSION = 1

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
        self.releases.append({"ecosystem": ecosystem, "package": package,
                              "version": version, "day": day})
        self.release_orders.add((key, at))
        found = self.releases_by_pkg.setdefault(key, [])
        index = 0
        while index < len(found) and versions.order(ecosystem, found[index]) < at:
            index += 1
        if index == len(found) or versions.order(ecosystem, found[index]) != at:
            found.insert(index, version)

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

    def _load_export_payload(self, payload: dict) -> None:
        self._clear_state()
        self.role_tokens = dict(payload["role_tokens"])
        self.teams = dict(payload["teams"])
        self.used_tokens = set(payload["used_tokens"])
        for role, token in self.role_tokens.items():
            self.token_index[token] = role
        for team_id, token in self.teams.items():
            self.token_index[token] = "team:" + team_id
        self.highest_day = payload["highest_day"]
        for deployment_id, row in payload["deployments"].items():
            self.deployments[deployment_id] = {
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": list(row["windows"]),
                "packages": dict(row["packages"]),
                "last_scan_day": row["last_scan_day"],
            }
        for rel in payload["releases"]:
            self._add_release(rel)
        self.changes = copy.deepcopy(payload["changes"])
        self.advisories = copy.deepcopy(payload["advisories"])
        for advisory_id, adv in self.advisories.items():
            key = self._pkg_key(adv["ecosystem"], adv["package"])
            self.advisories_by_pkg.setdefault(key, []).append(advisory_id)
        self.scans = copy.deepcopy(payload["scans"])
        self.token_history = copy.deepcopy(payload["token_history"])
        for exp in payload["exposures"]:
            held = self.exposures.setdefault(exp["deployment_id"], {})
            held[exp["advisory_id"]] = {
                "ecosystem": exp["ecosystem"], "package": exp["package"],
                "version": exp["version"],
                "opened_day": exp["opened_day"], "fix_by": exp["fix_by"],
            }
        for plan in payload["plans"]:
            record = copy.deepcopy(plan)
            self.plans.append(record)
            self.plan_days.add(record["day"])
        for yank in payload.get("yanks", ()):
            self._apply_yank(yank)
        for freeze in payload.get("freezes", ()):
            self._apply_freeze(freeze)
        for record in payload["idempotency"]:
            self.idem[(record["caller"], record["key"])] = copy.deepcopy(record)

    def _apply_event(self, event: dict) -> None:
        kind = event["t"]
        if kind == "reset":
            self._load_reset(event["reset"])
        elif kind == "import":
            self._load_export_payload(event["payload"])
        elif kind == "release":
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

    def handle_reset(self, body_bytes: bytes):
        obj = parse_body_object(body_bytes)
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

        normalized = {
            "teams": teams, "deployments": deployments,
            "feed_token": feed_token, "scanner_token": scanner_token,
            "ops_token": ops_token,
        }
        event = {"t": "reset", "reset": normalized}
        self._persist(event)
        return 204, None

    def export_document(self) -> dict:
        exposures = []
        for deployment_id in sorted(self.exposures):
            held = self.exposures[deployment_id]
            for advisory_id in sorted(held):
                exp = held[advisory_id]
                exposures.append({
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "ecosystem": exp["ecosystem"],
                    "package": exp["package"], "version": exp["version"],
                    "opened_day": exp["opened_day"], "fix_by": exp["fix_by"],
                })
        idempotency = []
        for key in sorted(self.idem):
            rec = self.idem[key]
            idempotency.append({
                "caller": rec["caller"], "key": rec["key"],
                "path": rec["path"], "body": rec["body"],
                "status": rec["status"], "resp": copy.deepcopy(rec["resp"]),
            })
        payload = {
            "teams": dict(self.teams),
            "role_tokens": dict(self.role_tokens),
            "used_tokens": sorted(self.used_tokens),
            "deployments": {
                dep_id: {
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": dict(sorted(dep["packages"].items())),
                    "last_scan_day": dep["last_scan_day"],
                } for dep_id, dep in self.deployments.items()
            },
            "changes": copy.deepcopy(self.changes),
            "releases": copy.deepcopy(self.releases),
            "advisories": copy.deepcopy(self.advisories),
            "scans": copy.deepcopy(self.scans),
            "token_history": copy.deepcopy(self.token_history),
            "exposures": exposures,
            "plans": copy.deepcopy(self.plans),
            "yanks": copy.deepcopy(self.yanks),
            "freezes": copy.deepcopy(self.freezes),
            "highest_day": self.highest_day,
            "idempotency": idempotency,
        }
        mac = hmac.new(SERVICE_KEY, canonical_json(payload).encode("utf-8"),
                       hashlib.sha256).hexdigest()
        return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION,
                "payload": payload, "mac": mac}

    def handle_import(self, body_bytes: bytes):
        obj = parse_body_object(body_bytes)
        need_keys(obj, ("format", "version", "payload", "mac"))
        fmt = obj["format"]
        if not isinstance(fmt, str) or fmt not in (EXPORT_FORMAT, LEGACY_FORMAT):
            vfail("unrecognised export format")
        if type(obj["version"]) is not int or obj["version"] != EXPORT_VERSION:
            vfail("unrecognised export version")
        mac = need_str(obj["mac"], "mac")
        payload = need_obj(obj["payload"], "payload")
        if fmt == EXPORT_FORMAT:
            key, validator = SERVICE_KEY, self._validate_payload
        else:
            key, validator = LEGACY_KEY, self._validate_legacy_payload
        expected = hmac.new(key, canonical_json(payload).encode("utf-8"),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            vfail("export integrity check failed")
        normalized = validator(payload)
        event = {"t": "import", "payload": normalized}
        self._persist(event)
        return 204, None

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

    def _validate_idempotency(self, raw: list) -> list[dict]:
        idempotency: list[dict] = []
        idem_seen: set[tuple[str, str]] = set()
        for row in raw:
            need_keys(row, ("caller", "key", "path", "body", "status", "resp"),
                      name="idempotency record")
            caller = need_nonempty_str(row["caller"], "caller")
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
                             "version": version, "day": day})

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
            need_list(p["idempotency"], "idempotency"))

        return copy.deepcopy({
            "teams": teams, "role_tokens": role_tokens,
            "used_tokens": used_tokens, "deployments": deployments,
            "changes": changes, "releases": releases,
            "advisories": advisories, "scans": scans,
            "token_history": token_history, "exposures": exposures,
            "plans": plans, "yanks": [], "freezes": [],
            "highest_day": highest_day, "idempotency": idempotency,
        })

    def _validate_payload(self, p: dict) -> dict:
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
                             "version": version, "day": day})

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
            need_list(p["idempotency"], "idempotency"))

        return copy.deepcopy({
            "teams": teams, "role_tokens": role_tokens,
            "used_tokens": used_tokens, "deployments": deployments,
            "changes": changes, "releases": releases,
            "advisories": advisories, "scans": scans,
            "token_history": token_history, "exposures": exposures,
            "plans": plans, "yanks": yanks, "freezes": freezes,
            "highest_day": highest_day, "idempotency": idempotency,
        })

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
               "version": version, "day": day}
        resp = {"release": dict(rec)}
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
        if query_string:
            vfail("unknown query parameter")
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
            if name not in ("deployment_id", "ecosystem", "limit", "after"):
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

        if deployment_filter is not None:
            dep = self.deployments.get(deployment_filter)
            if dep is None:
                return 404, error_body("not_found", "unknown deployment")
            if team is not None and dep["team_id"] != team:
                return 404, error_body("not_found", "unknown deployment")

        rows = []
        for deployment_id, held in self.exposures.items():
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            dep = self.deployments.get(deployment_id)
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
            adv = self.advisories[advisory_id]
            result.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "version": exp["version"],
                "opened_day": exp["opened_day"],
                "fix_by": exp["fix_by"],
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.highest_day > exp["fix_by"],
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
                                      self.freezes)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        resp = {"plan": plan}
        event = {"t": "plan", "plan": plan}
        return self._commit(event, 201, resp, caller, path, key, canonical, day)

    def ep_summary(self, caller: str, query_string: str = ""):
        if caller != "ops":
            self._forbid()
        if query_string:
            vfail("unknown query parameter")
        day = self.highest_day
        open_count = overdue = exploited_open = risk = 0
        for deployment_id, held in self.exposures.items():
            dep = self.deployments.get(deployment_id)
            if dep is None:
                continue
            for advisory_id, exp in held.items():
                adv = self.advisories.get(advisory_id)
                if adv is None:
                    continue
                open_count += 1
                if day > exp["fix_by"]:
                    overdue += 1
                if adv["exploited_day"] is not None:
                    exploited_open += 1
                risk += planner.weight(dep["criticality"], adv["severity"],
                                       adv["exploited_day"], day, exp["fix_by"])
        return 200, {"day": day, "open_exposures": open_count, "overdue": overdue,
                     "exploited_open": exploited_open, "risk": risk}
