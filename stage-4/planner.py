"""Planning rules, slot accounting and risk arithmetic for the Exposure Stage 3 service."""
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


def inside_one(ecosystem: str, version: str, one: dict) -> bool:
    at = versions.order(ecosystem, version)
    intro = one["introduced"]
    fixed = one["fixed"]
    if intro is not None and at < versions.order(ecosystem, intro):
        return False
    if fixed is not None and at >= versions.order(ecosystem, fixed):
        return False
    return True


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


def _upgrade(deployment_id: str, key: str, version: str) -> dict:
    ecosystem, package = key.split("/", 1)
    return {"deployment_id": deployment_id, "ecosystem": ecosystem,
            "package": package, "version": version}


def _event_day(event: dict) -> int:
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


class _Planner:
    def __init__(self, day: int, slots: int, deployments: dict, advisories: dict,
                 releases_by_key: dict, yanks: list, freezes: list, requires_of):
        self.day = day
        self.slots = slots
        self.deployments = deployments
        self.advisories = advisories
        self.releases_by_key = releases_by_key
        self.requires_of = requires_of
        self.frozen = {fz["deployment_id"] for fz in freezes
                       if fz["from"] <= day <= fz["until"]}
        self.yanked: dict[str, set] = {}
        for yank in yanks:
            key = f"{yank['ecosystem']}/{yank['package']}"
            self.yanked.setdefault(key, set()).add(
                versions.order(yank["ecosystem"], yank["version"]))
        self._targets: dict[str, list[tuple]] = {}
        self._req: dict[tuple[str, tuple], list[tuple]] = {}
        self._dep_req_cache: dict[str, list[tuple]] = {}
        self._range_cache: dict[str, list[tuple]] = {}

    def range_orders(self, advisory_id: str) -> list[tuple]:
        rows = self._range_cache.get(advisory_id)
        if rows is None:
            advisory = self.advisories[advisory_id]
            ecosystem = advisory["ecosystem"]
            rows = []
            for one in advisory["ranges"]:
                intro = one["introduced"]
                fixed = one["fixed"]
                rows.append((None if intro is None else
                             versions.order(ecosystem, intro),
                             None if fixed is None else
                             versions.order(ecosystem, fixed)))
            self._range_cache[advisory_id] = rows
        return rows

    def targets(self, key: str) -> list[tuple]:
        rows = self._targets.get(key)
        if rows is None:
            ecosystem = key.split("/", 1)[0]
            gone = self.yanked.get(key, ())
            rows = []
            for version in self.releases_by_key.get(key, ()):
                at = versions.order(ecosystem, version)
                if at not in gone:
                    rows.append((at, version))
            rows.sort(key=lambda row: row[0])
            self._targets[key] = rows
        return rows

    def requires(self, key: str, version: str) -> list[tuple]:
        ecosystem = key.split("/", 1)[0]
        at = versions.order(ecosystem, version)
        cache_key = (key, at)
        rows = self._req.get(cache_key)
        if rows is None:
            rows = []
            for requirement in self.requires_of(key, version):
                rng = requirement["range"]
                intro = None if rng["introduced"] is None else \
                    versions.order(ecosystem, rng["introduced"])
                fixed = None if rng["fixed"] is None else \
                    versions.order(ecosystem, rng["fixed"])
                rows.append((f"{ecosystem}/{requirement['package']}",
                             intro, fixed))
            self._req[cache_key] = rows
        return rows

    def _dep_rows(self, deployment_id: str) -> list[tuple]:
        rows = self._dep_req_cache.get(deployment_id)
        if rows is None:
            rows = []
            packages = self.deployments[deployment_id]["packages"]
            for key, version in packages.items():
                ecosystem = key.split("/", 1)[0]
                rows.append((key, ecosystem, self.requires(key, version)))
            self._dep_req_cache[deployment_id] = rows
        return rows

    def broken_moved(self, deployment_id: str, moved: dict) -> tuple | None:
        if not moved:
            return None
        base = self.deployments[deployment_id]["packages"]
        for key, version in moved.items():
            ecosystem = key.split("/", 1)[0]
            for dep, intro, fixed in self.requires(key, version):
                there = moved.get(dep)
                if there is None:
                    there = base.get(dep)
                if there is None:
                    return key, version, dep, (intro, fixed), None
                at = versions.order(ecosystem, there)
                if (intro is not None and at < intro) or \
                        (fixed is not None and at >= fixed):
                    return key, version, dep, (intro, fixed), there
        for key, ecosystem, reqs in self._dep_rows(deployment_id):
            if key in moved:
                continue
            for dep, intro, fixed in reqs:
                if dep not in moved:
                    continue
                at = versions.order(ecosystem, moved[dep])
                if (intro is not None and at < intro) or \
                        (fixed is not None and at >= fixed):
                    return key, base[key], dep, (intro, fixed), moved[dep]
        return None

def _candidates(plan: _Planner, exposures: dict) -> list[dict]:
    day = plan.day
    weekday = day % 7
    rows = []
    closers_cache: dict[tuple, tuple] = {}
    for deployment_id, held in exposures.items():
        dep = plan.deployments.get(deployment_id)
        if dep is None or weekday not in dep["windows"] or deployment_id in plan.frozen:
            continue
        for advisory_id, exposure in held.items():
            advisory = plan.advisories.get(advisory_id)
            if advisory is None:
                continue
            ecosystem = exposure["ecosystem"]
            package = exposure["package"]
            key = f"{ecosystem}/{package}"
            running_at = versions.order(ecosystem, exposure["version"])
            cache_key = (key, running_at, advisory_id)
            closers = closers_cache.get(cache_key)
            if closers is None:
                ranges = plan.range_orders(advisory_id)
                found = []
                for at, version in plan.targets(key):
                    if at <= running_at:
                        continue
                    if not any((intro is None or at >= intro) and
                               (fixed is None or at < fixed)
                               for intro, fixed in ranges):
                        found.append((at, version))
                closers = tuple(found)
                closers_cache[cache_key] = closers
            if not closers:
                continue
            value = weight(dep["criticality"], advisory["severity"],
                           advisory["exploited_day"], day, exposure["fix_by"])
            rows.append({"deployment_id": deployment_id,
                         "advisory_id": advisory_id, "key": key,
                         "ecosystem": ecosystem, "closers": closers,
                         "running_at": running_at, "weight": value})
    rows.sort(key=lambda row: (-row["weight"], row["deployment_id"],
                               row["advisory_id"]))
    return rows


def _group(upgrade: dict):
    if upgrade["ecosystem"] == "plain":
        return None
    return (upgrade["ecosystem"], upgrade["package"],
            versions.order(upgrade["ecosystem"], upgrade["version"]))


def _closing_set(plan: _Planner, deployment_id: str, key: str,
                 closers: tuple, dep_upgrades: dict, plan_cost: int,
                 plan_groups: set, seen_groups: set | None = None) -> list[dict] | None:
    """Fewest-upgrade rule-3-valid set closing an exposure on deployment_id, or None."""
    running = plan.deployments[deployment_id]["packages"]
    if key not in running or key in dep_upgrades:
        return None
    ecosystem = key.split("/", 1)[0]
    existing_keys = set(dep_upgrades)
    base_moved = {name: upgrade["version"]
                  for name, upgrade in dep_upgrades.items()}

    def extra(chosen: dict) -> list[dict]:
        return [_upgrade(deployment_id, name, version)
                for name, version in chosen.items()]

    def delta(name: str, version: str) -> int:
        eco, pkg = name.split("/", 1)
        if eco == "plain":
            return 1
        group = (eco, pkg, versions.order(eco, version))
        if seen_groups is not None and group not in plan_groups:
            seen_groups.add(group)
        return 0 if group in plan_groups else 1

    def tie_key(chosen: dict):
        k_at = versions.order(ecosystem, chosen[key])
        rest = []
        for name, version in chosen.items():
            if name == key:
                continue
            eco, pkg = name.split("/", 1)
            rest.append((eco, pkg, versions.order(eco, version)))
        rest.sort()
        return (k_at, tuple(rest))

    frontier: list[tuple[dict, int, dict]] = []
    seen: set = set()
    for at, version in closers:
        cost_value = plan_cost + delta(key, version)
        if cost_value > plan.slots:
            continue
        chosen = {key: version}
        marker = frozenset(chosen.items())
        if marker in seen:
            continue
        seen.add(marker)
        moved = dict(base_moved)
        moved[key] = version
        frontier.append((chosen, cost_value, moved))

    while frontier:
        solutions = []
        expansions = []
        for chosen, cost_value, moved in frontier:
            problem = plan.broken_moved(deployment_id, moved)
            if problem is None:
                solutions.append(chosen)
            else:
                expansions.append((chosen, cost_value, moved, problem))
        if solutions:
            best = min(solutions, key=tie_key)
            return extra(best)
        next_frontier: list[tuple[dict, int, dict]] = []
        for chosen, cost_value, moved, problem in expansions:
            holder, _version, dep, wanted, _there = problem
            intro, fixed = wanted
            options: list[tuple[str, str]] = []
            if dep in running and dep not in chosen and dep not in existing_keys:
                dep_eco = dep.split("/", 1)[0]
                dep_at = versions.order(dep_eco, running[dep])
                for at, version in plan.targets(dep):
                    if at > dep_at and (intro is None or at >= intro) and \
                            (fixed is None or at < fixed):
                        options.append((dep, version))
            if holder in running and holder not in chosen and holder not in existing_keys:
                holder_at = versions.order(holder.split("/", 1)[0], running[holder])
                for at, version in plan.targets(holder):
                    if at > holder_at:
                        options.append((holder, version))
            for name, version in options:
                new_cost = cost_value + delta(name, version)
                if new_cost > plan.slots:
                    continue
                new_chosen = dict(chosen)
                new_chosen[name] = version
                marker = frozenset(new_chosen.items())
                if marker in seen:
                    continue
                seen.add(marker)
                new_moved = dict(moved)
                new_moved[name] = version
                next_frontier.append((new_chosen, new_cost, new_moved))
        frontier = next_frontier
    return None


def build_plan(day: int, slots: int, deployments: dict, exposures: dict,
               advisories: dict, releases_by_key: dict, yanks: list,
               freezes: list, requires_of) -> list[dict]:
    """Stage 3 starting policy with requirements and exact closing sets."""
    if slots <= 0:
        return []
    plan = _Planner(day, slots, deployments, advisories, releases_by_key,
                    yanks, freezes, requires_of)
    candidates = _candidates(plan, exposures)
    upgrades: list[dict] = []
    by_dep: dict[str, dict] = {}
    moved_by_dep: dict[str, dict] = {}
    plan_plain = 0
    plan_groups: set = set()
    plan_cost = 0
    dep_ver: dict[str, int] = {}
    closing_fail: dict[tuple, tuple] = {}

    def add(upgrade: dict) -> None:
        nonlocal plan_plain, plan_cost
        upgrades.append(upgrade)
        key = f"{upgrade['ecosystem']}/{upgrade['package']}"
        deployment_id = upgrade["deployment_id"]
        by_dep.setdefault(deployment_id, {})[key] = upgrade
        moved_by_dep.setdefault(deployment_id, {})[key] = upgrade["version"]
        dep_ver[deployment_id] = dep_ver.get(deployment_id, 0) + 1
        group = _group(upgrade)
        if group is None:
            plan_plain += 1
            plan_cost += 1
        elif group not in plan_groups:
            plan_groups.add(group)
            plan_cost += 1

    # Costs only grow as the plan gains upgrades, so a target whose cost already
    # exceeds the slots can never become affordable later in this plan request.
    dead_cost: set = set()
    # Single-upgrade rule-3 failures depend only on the upgrades already planned
    # for that deployment; remember the signature they failed under.
    broken_cache: dict[tuple, tuple] = {}
    # Candidates with no affordable, rule-3-valid single upgrade under the current
    # upgrades of their deployment; re-evaluated when that deployment changes.
    no_single: dict[tuple, tuple] = {}

    import heapq
    dep_rows: dict[str, list[int]] = {}
    for index, row in enumerate(candidates):
        dep_rows.setdefault(row["deployment_id"], []).append(index)
    dep_pos: dict[str, int] = {}
    heap: list[tuple[int, str]] = []

    def wake(deployment_id: str) -> None:
        rows = dep_rows.get(deployment_id)
        if not rows:
            return
        dep_pos[deployment_id] = 0
        heapq.heappush(heap, (rows[0], deployment_id))

    for dep_id, rows in dep_rows.items():
        dep_pos[dep_id] = 0
        heapq.heappush(heap, (rows[0], dep_id))

    while True:
        while heap:
            index, deployment_id = heapq.heappop(heap)
            row = candidates[index]
            key = row["key"]
            held = by_dep.get(deployment_id, {})
            if key in held:
                pass
            else:
                ecosystem = row["ecosystem"]
                chosen = None
                current_moved = moved_by_dep.get(deployment_id, {})
                moved_sig = tuple(sorted(current_moved.items()))
                candidate_key = (deployment_id, key)
                if no_single.get(candidate_key) != moved_sig:
                    for at, version in row["closers"]:
                        target_key = (deployment_id, key, at)
                        if target_key in dead_cost:
                            continue
                        if ecosystem == "plain":
                            trial_cost = plan_cost + 1
                        else:
                            group = (ecosystem, key.split("/", 1)[1], at)
                            trial_cost = plan_cost + (0 if group in plan_groups else 1)
                        if trial_cost > slots:
                            dead_cost.add(target_key)
                            continue
                        previous_sig = broken_cache.get(target_key)
                        if previous_sig is not None and previous_sig == moved_sig:
                            continue
                        trial_moved = dict(current_moved)
                        trial_moved[key] = version
                        if plan.broken_moved(deployment_id, trial_moved) is None:
                            chosen = _upgrade(deployment_id, key, version)
                            break
                        broken_cache[target_key] = moved_sig
                    if chosen is None:
                        no_single[candidate_key] = moved_sig
                if chosen is not None:
                    add(chosen)
                    wake(deployment_id)
                    continue
            pos = dep_pos[deployment_id] + 1
            rows = dep_rows[deployment_id]
            dep_pos[deployment_id] = pos
            if pos < len(rows):
                heapq.heappush(heap, (rows[pos], deployment_id))

        restarted = False
        for row in candidates:
            deployment_id = row["deployment_id"]
            key = row["key"]
            if key in by_dep.get(deployment_id, {}):
                continue
            ckey = (deployment_id, key, row["advisory_id"])
            dv = dep_ver.get(deployment_id, 0)
            failed = closing_fail.get(ckey)
            if failed is not None and failed[0] == dv and \
                    not (failed[1] & plan_groups):
                continue
            seen_groups: set = set()
            closing = _closing_set(plan, deployment_id, key, row["closers"],
                                   by_dep.get(deployment_id, {}),
                                   plan_cost, plan_groups, seen_groups)
            if closing:
                touched = set()
                for upgrade in closing:
                    add(upgrade)
                    touched.add(upgrade["deployment_id"])
                for dep in touched:
                    wake(dep)
                restarted = True
                break
            closing_fail[ckey] = (dv, frozenset(seen_groups))
        if restarted:
            continue
        break
    return upgrades


def event_day(event: dict) -> int:
    return _event_day(event)
