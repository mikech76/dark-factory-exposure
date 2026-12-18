#!/usr/bin/env python3
"""Exposure stage 1 HTTP service.

Implements the contract of challenges/exposure/spec/stage-1.md with the Python
standard library only. State lives in memory and every change (plus every
idempotency answer) is appended and fsynced to a journal before the response is
sent, so an abrupt kill cannot lose an answered request.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VER_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
DIGITS_RE = re.compile(r"[0-9]+")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
SNAPSHOT_KEYS = {"format", "version", "accepted_day", "teams", "roles", "token_history",
                 "deployments", "releases", "advisories", "exposures", "plans",
                 "idempotency", "checksum"}


class ApiError(Exception):
    """A refusal with the status and error code the spec names."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def err_body(code: str) -> dict:
    return {"error": {"code": code, "message": code}}


def is_int(value) -> bool:
    return type(value) is int


def is_id(value) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_package(value) -> bool:
    return isinstance(value, str) and PKG_RE.fullmatch(value) is not None


def parse_version(value):
    if not isinstance(value, str):
        return None
    found = VER_RE.fullmatch(value)
    if not found:
        return None
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def is_version(value) -> bool:
    return parse_version(value) is not None


def fix_by_day(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def inside(vtuple, ranges_parsed) -> bool:
    for introduced, fixed in ranges_parsed:
        if (introduced is None or vtuple >= introduced) and \
                (fixed is None or vtuple < fixed):
            return True
    return False


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def caller_key(caller) -> str:
    return f"{caller[0]}:{caller[1]}"


def parse_body(raw: bytes) -> dict:
    if not raw:
        raise ApiError(422, "validation_failed")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ApiError(422, "validation_failed") from None
    if not isinstance(data, dict):
        raise ApiError(422, "validation_failed")
    return data


def check_windows(value) -> list:
    if not isinstance(value, list) or not value:
        raise ApiError(422, "validation_failed")
    seen = set()
    for day in value:
        if not is_int(day) or not (0 <= day <= 6) or day in seen:
            raise ApiError(422, "validation_failed")
        seen.add(day)
    return list(value)


def check_ranges(value) -> list:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise ApiError(422, "validation_failed")
    out = []
    for row in value:
        if not isinstance(row, dict) or set(row.keys()) != {"introduced", "fixed"}:
            raise ApiError(422, "validation_failed")
        introduced, fixed = row["introduced"], row["fixed"]
        if introduced is not None and not isinstance(introduced, str):
            raise ApiError(422, "validation_failed")
        if fixed is not None and not isinstance(fixed, str):
            raise ApiError(422, "validation_failed")
        p_intro = parse_version(introduced) if introduced is not None else None
        p_fixed = parse_version(fixed) if fixed is not None else None
        if introduced is not None and p_intro is None:
            raise ApiError(422, "validation_failed")
        if fixed is not None and p_fixed is None:
            raise ApiError(422, "validation_failed")
        if p_intro is not None and p_fixed is not None and not (p_intro < p_fixed):
            raise ApiError(422, "validation_failed")
        out.append({"introduced": introduced, "fixed": fixed})
    return out


def validate_reset(data) -> dict:
    wanted = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if not isinstance(data, dict) or set(data.keys()) != wanted:
        raise ApiError(422, "validation_failed")
    if not isinstance(data["teams"], list) or not isinstance(data["deployments"], list):
        raise ApiError(422, "validation_failed")
    teams = {}
    tokens = set()
    for row in data["teams"]:
        if not isinstance(row, dict) or set(row.keys()) != {"team_id", "token"}:
            raise ApiError(422, "validation_failed")
        team_id, token = row["team_id"], row["token"]
        if not is_id(team_id) or not isinstance(token, str) or not token:
            raise ApiError(422, "validation_failed")
        if team_id in teams or token in tokens:
            raise ApiError(422, "validation_failed")
        teams[team_id] = token
        tokens.add(token)
    deployments = {}
    for row in data["deployments"]:
        wanted_dep = {"deployment_id", "team_id", "criticality", "windows"}
        if not isinstance(row, dict) or set(row.keys()) != wanted_dep:
            raise ApiError(422, "validation_failed")
        deployment_id, team_id = row["deployment_id"], row["team_id"]
        criticality = row["criticality"]
        if not is_id(deployment_id) or deployment_id in deployments:
            raise ApiError(422, "validation_failed")
        if not isinstance(team_id, str) or team_id not in teams:
            raise ApiError(422, "validation_failed")
        if not is_int(criticality) or not (1 <= criticality <= 5):
            raise ApiError(422, "validation_failed")
        windows = check_windows(row["windows"])
        deployments[deployment_id] = {"deployment_id": deployment_id, "team_id": team_id,
                                      "criticality": criticality, "windows": windows}
    roles = {}
    for role in ("feed", "scanner", "ops"):
        token = data[f"{role}_token"]
        if not isinstance(token, str) or not token or token in tokens:
            raise ApiError(422, "validation_failed")
        roles[role] = token
        tokens.add(token)
    return {"teams": teams, "roles": roles, "deployments": deployments, "tokens": tokens}


class Service:
    """All service state and request handling, serialized by one lock."""

    def __init__(self, state_dir: str):
        self.state_dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.journal_path = os.path.join(state_dir, "journal.log")
        self.lock = threading.Lock()
        self.jf = None
        self._install_fields({
            "accepted_day": 0, "teams": {}, "roles": {"feed": "", "scanner": "", "ops": ""},
            "token_index": {}, "token_history": set(), "deployments": {}, "releases": [],
            "release_set": set(), "releases_by_package": {}, "advisories": {},
            "advisories_by_package": {}, "exposures": {}, "exposures_by_deployment": {},
            "plans": {}, "idem": {},
        })
        self._load_journal()
        self.jf = open(self.journal_path, "a", encoding="utf-8", newline="\n")

    # ---- persistence ------------------------------------------------------------------

    def _install_fields(self, fields: dict) -> None:
        self.accepted_day = fields["accepted_day"]
        self.teams = fields["teams"]
        self.roles = fields["roles"]
        self.token_index = fields["token_index"]
        self.token_history = fields["token_history"]
        self.deployments = fields["deployments"]
        self.releases = fields["releases"]
        self.release_set = fields["release_set"]
        self.releases_by_package = fields["releases_by_package"]
        self.advisories = fields["advisories"]
        self.advisories_by_package = fields["advisories_by_package"]
        self.exposures = fields["exposures"]
        self.exposures_by_deployment = fields["exposures_by_deployment"]
        self.plans = fields["plans"]
        self.idem = fields["idem"]
        self.sorted_versions_cache = {}
        self.target_cache = {}

    def _fixture_fields(self, fixture: dict) -> dict:
        deployments = {}
        for deployment_id, row in fixture["deployments"].items():
            deployments[deployment_id] = {
                "deployment_id": deployment_id, "team_id": row["team_id"],
                "criticality": row["criticality"], "windows": list(row["windows"]),
                "packages": {}, "last_scan_day": None}
        token_index = {}
        for role, token in fixture["roles"].items():
            token_index[token] = ("role", role)
        for team_id, token in fixture["teams"].items():
            token_index[token] = ("team", team_id)
        return {
            "accepted_day": 0, "teams": dict(fixture["teams"]),
            "roles": dict(fixture["roles"]), "token_index": token_index,
            "token_history": set(fixture["tokens"]), "deployments": deployments,
            "releases": [], "release_set": set(), "releases_by_package": {},
            "advisories": {}, "advisories_by_package": {}, "exposures": {},
            "exposures_by_deployment": {}, "plans": {}, "idem": {},
        }

    def _append(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False) + "\n"
        self.jf.write(line)
        self.jf.flush()
        os.fsync(self.jf.fileno())

    def _rewrite_snapshot_journal(self) -> None:
        document = self.export_document()
        line = json.dumps({"op": "snapshot", "state": document}, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False) + "\n"
        if self.jf is not None:
            try:
                self.jf.close()
            except OSError:
                pass
            self.jf = None
        temp = self.journal_path + ".tmp"
        with open(temp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self.journal_path)
        try:
            dir_fd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        self.jf = open(self.journal_path, "a", encoding="utf-8", newline="\n")

    def _load_journal(self) -> None:
        if not os.path.exists(self.journal_path):
            return
        with open(self.journal_path, "rb") as handle:
            data = handle.read()
        good = 0
        for raw in data.splitlines(keepends=True):
            if not raw.endswith(b"\n"):
                break
            try:
                record = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                break
            try:
                if record.get("op") == "snapshot":
                    self._install_fields(self._parse_snapshot(record["state"]))
                elif record.get("op") == "commit":
                    mutation = record.get("mut")
                    if mutation is not None:
                        self._apply_mut(mutation)
                    entry = record.get("idem")
                    if isinstance(entry, dict):
                        self.idem[(entry["caller"], entry["key"])] = {
                            key: entry[key] for key in
                            ("caller", "key", "path", "body", "status", "response")}
                else:
                    break
            except Exception:  # corrupt tail: keep the last complete commit
                break
            good += len(raw)
        if good != len(data):
            with open(self.journal_path, "r+b") as handle:
                handle.truncate(good)

    # ---- snapshots (export / import / journal) ----------------------------------------

    def export_document(self) -> dict:
        teams = [{"team_id": team_id, "token": self.teams[team_id]}
                 for team_id in sorted(self.teams)]
        roles = {"feed": self.roles["feed"], "scanner": self.roles["scanner"],
                 "ops": self.roles["ops"]}
        deployments = []
        for deployment_id in sorted(self.deployments):
            row = self.deployments[deployment_id]
            deployments.append({
                "deployment_id": deployment_id, "team_id": row["team_id"],
                "criticality": row["criticality"], "windows": list(row["windows"]),
                "packages": [{"package": pkg, "version": ver}
                             for pkg, ver in sorted(row["packages"].items())],
                "last_scan_day": row["last_scan_day"]})
        releases = [{"package": r["package"], "version": r["version"], "day": r["day"]}
                    for r in self.releases]
        advisories = [self._advisory_view(self.advisories[aid])
                      for aid in sorted(self.advisories)]
        exposures = []
        for (deployment_id, advisory_id) in sorted(self.exposures):
            row = self.exposures[(deployment_id, advisory_id)]
            exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                              "package": row["package"], "version": row["version"],
                              "opened_day": row["opened_day"], "fix_by": row["fix_by"]})
        plans = [{"day": plan["day"], "slots": plan["slots"],
                  "upgrades": [dict(u) for u in plan["upgrades"]]}
                 for _, plan in sorted(self.plans.items())]
        idempotency = []
        for key in sorted(self.idem):
            row = self.idem[key]
            idempotency.append({"caller": row["caller"], "key": row["key"],
                                "path": row["path"], "body": row["body"],
                                "status": row["status"], "response": row["response"]})
        body = {"format": "exposure-stage1", "version": 1,
                "accepted_day": self.accepted_day, "teams": teams, "roles": roles,
                "token_history": sorted(self.token_history), "deployments": deployments,
                "releases": releases, "advisories": advisories, "exposures": exposures,
                "plans": plans, "idempotency": idempotency}
        body["checksum"] = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
        return body

    def _parse_snapshot(self, doc) -> dict:
        if not isinstance(doc, dict) or set(doc.keys()) != SNAPSHOT_KEYS:
            raise ValueError("shape")
        if doc.get("format") != "exposure-stage1" or doc.get("version") != 1:
            raise ValueError("format")
        payload = {key: value for key, value in doc.items() if key != "checksum"}
        expected = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()
        if doc.get("checksum") != expected:
            raise ValueError("checksum")
        accepted_day = doc["accepted_day"]
        if not is_int(accepted_day) or accepted_day < 0:
            raise ValueError("accepted_day")

        roles_raw = doc["roles"]
        if not isinstance(roles_raw, dict) or set(roles_raw.keys()) != {"feed", "scanner", "ops"}:
            raise ValueError("roles")
        roles = {}
        active = set()
        for role in ("feed", "scanner", "ops"):
            token = roles_raw[role]
            if not isinstance(token, str) or not token or token in active:
                raise ValueError("role token")
            roles[role] = token
            active.add(token)

        teams = {}
        if not isinstance(doc["teams"], list):
            raise ValueError("teams")
        for row in doc["teams"]:
            if not isinstance(row, dict) or set(row.keys()) != {"team_id", "token"}:
                raise ValueError("team")
            team_id, token = row["team_id"], row["token"]
            if not is_id(team_id) or team_id in teams or not isinstance(token, str) \
                    or not token or token in active:
                raise ValueError("team value")
            teams[team_id] = token
            active.add(token)

        history_raw = doc["token_history"]
        if not isinstance(history_raw, list) or \
                not all(isinstance(token, str) and token for token in history_raw):
            raise ValueError("history")
        token_history = set(history_raw)
        if not active <= token_history:
            raise ValueError("history active")
        token_index = {}
        for role, token in roles.items():
            token_index[token] = ("role", role)
        for team_id, token in teams.items():
            token_index[token] = ("team", team_id)

        deployments = {}
        if not isinstance(doc["deployments"], list):
            raise ValueError("deployments")
        for row in doc["deployments"]:
            wanted = {"deployment_id", "team_id", "criticality", "windows", "packages",
                      "last_scan_day"}
            if not isinstance(row, dict) or set(row.keys()) != wanted:
                raise ValueError("deployment")
            deployment_id, team_id = row["deployment_id"], row["team_id"]
            criticality, windows = row["criticality"], row["windows"]
            if not is_id(deployment_id) or deployment_id in deployments or team_id not in teams:
                raise ValueError("deployment ids")
            if not is_int(criticality) or not (1 <= criticality <= 5):
                raise ValueError("criticality")
            if not isinstance(windows, list) or not windows or \
                    any(not is_int(w) or not (0 <= w <= 6) for w in windows) or \
                    len(set(windows)) != len(windows):
                raise ValueError("windows")
            packages_raw = row["packages"]
            if not isinstance(packages_raw, list):
                raise ValueError("packages")
            packages = {}
            for entry in packages_raw:
                if not isinstance(entry, dict) or set(entry.keys()) != {"package", "version"}:
                    raise ValueError("package row")
                pkg, ver = entry["package"], entry["version"]
                if not is_package(pkg) or pkg in packages or not is_version(ver):
                    raise ValueError("package value")
                packages[pkg] = ver
            last_scan = row["last_scan_day"]
            if last_scan is not None and (not is_int(last_scan) or last_scan < 0):
                raise ValueError("last_scan_day")
            deployments[deployment_id] = {
                "deployment_id": deployment_id, "team_id": team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": packages, "last_scan_day": last_scan}

        releases = []
        release_set = set()
        releases_by_package = {}
        if not isinstance(doc["releases"], list):
            raise ValueError("releases")
        for row in doc["releases"]:
            if not isinstance(row, dict) or set(row.keys()) != {"package", "version", "day"}:
                raise ValueError("release")
            pkg, ver, day = row["package"], row["version"], row["day"]
            if not is_package(pkg) or not is_version(ver) or not is_int(day) or day < 0:
                raise ValueError("release value")
            if (pkg, ver) in release_set:
                raise ValueError("duplicate release")
            release_set.add((pkg, ver))
            releases_by_package.setdefault(pkg, {})[ver] = parse_version(ver)
            releases.append({"package": pkg, "version": ver, "day": day})

        advisories = {}
        advisories_by_package = {}
        if not isinstance(doc["advisories"], list):
            raise ValueError("advisories")
        advisory_keys = {"advisory_id", "package", "ranges", "severity", "likelihood",
                         "published_day", "exploited_day"}
        for row in doc["advisories"]:
            if not isinstance(row, dict) or set(row.keys()) != advisory_keys:
                raise ValueError("advisory")
            advisory_id, pkg = row["advisory_id"], row["package"]
            if not is_id(advisory_id) or advisory_id in advisories or not is_package(pkg):
                raise ValueError("advisory id")
            try:
                ranges = check_ranges(row["ranges"])
            except ApiError as exc:
                raise ValueError("ranges") from exc
            severity, likelihood = row["severity"], row["likelihood"]
            published, exploited = row["published_day"], row["exploited_day"]
            if not is_int(severity) or not (0 <= severity <= 100):
                raise ValueError("severity")
            if not is_int(likelihood) or not (0 <= likelihood <= 1000):
                raise ValueError("likelihood")
            if not is_int(published) or published < 0:
                raise ValueError("published_day")
            if exploited is not None and (not is_int(exploited) or exploited < 0):
                raise ValueError("exploited_day")
            ranges_p = [(parse_version(r["introduced"]) if r["introduced"] is not None else None,
                         parse_version(r["fixed"]) if r["fixed"] is not None else None)
                        for r in ranges]
            advisories[advisory_id] = {
                "advisory_id": advisory_id, "package": pkg, "ranges": ranges,
                "severity": severity, "likelihood": likelihood, "published_day": published,
                "exploited_day": exploited, "_ranges_p": ranges_p}
            advisories_by_package.setdefault(pkg, []).append(advisory_id)

        exposures = {}
        exposures_by_deployment = {}
        if not isinstance(doc["exposures"], list):
            raise ValueError("exposures")
        exposure_keys = {"deployment_id", "advisory_id", "package", "version",
                         "opened_day", "fix_by"}
        for row in doc["exposures"]:
            if not isinstance(row, dict) or set(row.keys()) != exposure_keys:
                raise ValueError("exposure")
            deployment_id, advisory_id = row["deployment_id"], row["advisory_id"]
            pkg, ver = row["package"], row["version"]
            opened, due = row["opened_day"], row["fix_by"]
            if deployment_id not in deployments or advisory_id not in advisories or \
                    (deployment_id, advisory_id) in exposures:
                raise ValueError("exposure ref")
            if pkg != advisories[advisory_id]["package"] or not is_version(ver) or \
                    not is_int(opened) or opened < 0 or not is_int(due) or due < 0:
                raise ValueError("exposure value")
            exposures[(deployment_id, advisory_id)] = {
                "deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": pkg, "version": ver, "opened_day": opened, "fix_by": due}
            exposures_by_deployment.setdefault(deployment_id, set()).add(advisory_id)

        plans = {}
        if not isinstance(doc["plans"], list):
            raise ValueError("plans")
        for row in doc["plans"]:
            if not isinstance(row, dict) or set(row.keys()) != {"day", "slots", "upgrades"}:
                raise ValueError("plan")
            day, slots, upgrades_raw = row["day"], row["slots"], row["upgrades"]
            if not is_int(day) or day < 0 or day in plans or not is_int(slots) or \
                    not (0 <= slots <= 1000) or not isinstance(upgrades_raw, list):
                raise ValueError("plan value")
            upgrades = []
            for upgrade in upgrades_raw:
                if not isinstance(upgrade, dict) or \
                        set(upgrade.keys()) != {"deployment_id", "package", "version"}:
                    raise ValueError("upgrade")
                if not is_id(upgrade["deployment_id"]) or not is_package(upgrade["package"]) \
                        or not is_version(upgrade["version"]):
                    raise ValueError("upgrade value")
                upgrades.append({"deployment_id": upgrade["deployment_id"],
                                 "package": upgrade["package"],
                                 "version": upgrade["version"]})
            plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

        idem = {}
        if not isinstance(doc["idempotency"], list):
            raise ValueError("idempotency")
        idem_keys = {"caller", "key", "path", "body", "status", "response"}
        for row in doc["idempotency"]:
            if not isinstance(row, dict) or set(row.keys()) != idem_keys:
                raise ValueError("idem row")
            caller, key = row["caller"], row["key"]
            path, body = row["path"], row["body"]
            status, response = row["status"], row["response"]
            if not all(isinstance(x, str) for x in (caller, key, path, body)):
                raise ValueError("idem types")
            if not is_int(status) or not isinstance(response, dict):
                raise ValueError("idem response")
            if (caller, key) in idem:
                raise ValueError("idem duplicate")
            idem[(caller, key)] = {"caller": caller, "key": key, "path": path,
                                   "body": body, "status": status, "response": response}

        return {"accepted_day": accepted_day, "teams": teams, "roles": roles,
                "token_index": token_index, "token_history": token_history,
                "deployments": deployments, "releases": releases,
                "release_set": release_set, "releases_by_package": releases_by_package,
                "advisories": advisories, "advisories_by_package": advisories_by_package,
                "exposures": exposures, "exposures_by_deployment": exposures_by_deployment,
                "plans": plans, "idem": idem}

    # ---- state transitions ------------------------------------------------------------

    def _do_release(self, package: str, version: str, day: int) -> None:
        self.releases.append({"package": package, "version": version, "day": day})
        self.release_set.add((package, version))
        self.releases_by_package.setdefault(package, {})[version] = parse_version(version)
        self.sorted_versions_cache.pop(package, None)
        self.target_cache.clear()

    def _do_advisory(self, mutation: dict, day: int) -> None:
        advisory_id = mutation["advisory_id"]
        package = mutation["package"]
        ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                  for r in mutation["ranges"]]
        severity = mutation["severity"]
        ranges_p = [(parse_version(r["introduced"]) if r["introduced"] is not None else None,
                     parse_version(r["fixed"]) if r["fixed"] is not None else None)
                    for r in ranges]
        advisory = {"advisory_id": advisory_id, "package": package, "ranges": ranges,
                    "severity": severity, "likelihood": mutation["likelihood"],
                    "published_day": day, "exploited_day": None, "_ranges_p": ranges_p}
        self.advisories[advisory_id] = advisory
        self.advisories_by_package.setdefault(package, []).append(advisory_id)
        for deployment_id, deployment in self.deployments.items():
            version = deployment["packages"].get(package)
            if version is None or (deployment_id, advisory_id) in self.exposures:
                continue
            if inside(parse_version(version), ranges_p):
                self.exposures[(deployment_id, advisory_id)] = {
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "package": package, "version": version,
                    "opened_day": day, "fix_by": fix_by_day(day, severity)}
                self.exposures_by_deployment.setdefault(deployment_id, set()).add(advisory_id)

    def _do_exploited(self, advisory_id: str, day: int) -> None:
        self.advisories[advisory_id]["exploited_day"] = day

    def _do_scan(self, deployment_id: str, day: int, packages) -> None:
        deployment = self.deployments[deployment_id]
        deployment["packages"] = {pkg: ver for pkg, ver in packages}
        deployment["last_scan_day"] = day
        self._recompute_exposures(deployment_id, day)

    def _recompute_exposures(self, deployment_id: str, day: int) -> None:
        deployment = self.deployments[deployment_id]
        matching = {}
        for package, version in deployment["packages"].items():
            for advisory_id in self.advisories_by_package.get(package, ()):
                advisory = self.advisories[advisory_id]
                if inside(parse_version(version), advisory["_ranges_p"]):
                    matching[advisory_id] = (package, version)
        held = set(self.exposures_by_deployment.get(deployment_id, set()))
        for advisory_id in list(held):
            if advisory_id not in matching:
                self.exposures.pop((deployment_id, advisory_id), None)
                held.discard(advisory_id)
        for advisory_id, (package, version) in matching.items():
            key = (deployment_id, advisory_id)
            exposure = self.exposures.get(key)
            if exposure is not None:
                exposure["version"] = version
            else:
                advisory = self.advisories[advisory_id]
                self.exposures[key] = {
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "package": package, "version": version,
                    "opened_day": day,
                    "fix_by": fix_by_day(day, advisory["severity"])}
                held.add(advisory_id)
        self.exposures_by_deployment[deployment_id] = held

    def _do_change(self, deployment_id: str, criticality, windows) -> None:
        deployment = self.deployments[deployment_id]
        if criticality is not None:
            deployment["criticality"] = criticality
        if windows is not None:
            deployment["windows"] = list(windows)

    def _do_token(self, target: str, name: str, token: str) -> None:
        if target == "role":
            old = self.roles[name]
            self.token_index.pop(old, None)
            self.roles[name] = token
            self.token_index[token] = ("role", name)
        else:
            old = self.teams[name]
            self.token_index.pop(old, None)
            self.teams[name] = token
            self.token_index[token] = ("team", name)
        self.token_history.add(token)

    def _do_plan(self, day: int, slots: int, upgrades: list) -> None:
        self.plans[day] = {
            "day": day, "slots": slots,
            "upgrades": [{"deployment_id": u["deployment_id"], "package": u["package"],
                          "version": u["version"]} for u in upgrades]}

    def _apply_mut(self, mutation: dict) -> None:
        kind = mutation["kind"]
        if kind == "release":
            self._do_release(mutation["package"], mutation["version"], mutation["day"])
        elif kind == "advisory":
            self._do_advisory(mutation, mutation["day"])
        elif kind == "exploited":
            self._do_exploited(mutation["advisory_id"], mutation["day"])
        elif kind == "scan":
            self._do_scan(mutation["deployment_id"], mutation["day"], mutation["packages"])
        elif kind == "change":
            self._do_change(mutation["deployment_id"], mutation.get("criticality"),
                            mutation.get("windows"))
        elif kind == "token":
            self._do_token(mutation["target"], mutation["name"], mutation["token"])
        elif kind == "plan":
            self._do_plan(mutation["day"], mutation["slots"], mutation["upgrades"])
        else:
            raise ValueError(f"unknown mutation {kind!r}")
        if mutation["day"] > self.accepted_day:
            self.accepted_day = mutation["day"]

    # ---- views and planning -----------------------------------------------------------

    def _advisory_view(self, advisory: dict) -> dict:
        return {"advisory_id": advisory["advisory_id"], "package": advisory["package"],
                "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                           for r in advisory["ranges"]],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"]}

    def _deployment_view(self, deployment: dict) -> dict:
        return {"deployment_id": deployment["deployment_id"],
                "team_id": deployment["team_id"],
                "criticality": deployment["criticality"],
                "windows": list(deployment["windows"]),
                "packages": [{"package": pkg, "version": ver}
                             for pkg, ver in sorted(deployment["packages"].items())],
                "last_scan_day": deployment["last_scan_day"]}

    def _exposure_view(self, exposure: dict) -> dict:
        advisory = self.advisories[exposure["advisory_id"]]
        return {"deployment_id": exposure["deployment_id"],
                "advisory_id": exposure["advisory_id"],
                "package": exposure["package"], "version": exposure["version"],
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": self.accepted_day > exposure["fix_by"]}

    def _versions_sorted(self, package: str):
        versions = self.sorted_versions_cache.get(package)
        if versions is None:
            releases = self.releases_by_package.get(package, {})
            versions = sorted((vtuple, text) for text, vtuple in releases.items())
            self.sorted_versions_cache[package] = versions
        return versions

    def _closer_target(self, advisory: dict, running_text: str):
        cache_key = (advisory["advisory_id"], running_text)
        if cache_key in self.target_cache:
            return self.target_cache[cache_key]
        running = parse_version(running_text)
        ranges_p = advisory["_ranges_p"]
        target = None
        for vtuple, text in self._versions_sorted(advisory["package"]):
            if vtuple > running and not inside(vtuple, ranges_p):
                target = text
                break
        self.target_cache[cache_key] = target
        return target

    def _weight(self, deployment_id: str, advisory: dict, exposure: dict, day: int) -> int:
        weight = self.deployments[deployment_id]["criticality"] * advisory["severity"]
        exploited_day = advisory["exploited_day"]
        if exploited_day is not None and exploited_day <= day:
            weight *= 10
        if day > exposure["fix_by"]:
            weight *= 5
        return weight

    def _build_plan(self, day: int, slots: int) -> list:
        candidates = []
        weekday = day % 7
        for (deployment_id, advisory_id), exposure in self.exposures.items():
            deployment = self.deployments[deployment_id]
            if weekday not in deployment["windows"]:
                continue
            advisory = self.advisories[advisory_id]
            target = self._closer_target(advisory, exposure["version"])
            if target is None:
                continue
            weight = self._weight(deployment_id, advisory, exposure, day)
            candidates.append((-weight, deployment_id, advisory_id,
                               exposure["package"], target))
        candidates.sort(key=lambda row: (row[0], row[1], row[2]))
        chosen = set()
        upgrades = []
        for _neg_weight, deployment_id, _advisory_id, package, target in candidates:
            if len(upgrades) >= slots:
                break
            if (deployment_id, package) in chosen:
                continue
            chosen.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": target})
        return upgrades

    # ---- request helpers --------------------------------------------------------------

    def _authenticate(self, headers):
        value = headers.get("Authorization")
        if not isinstance(value, str) or not value.startswith("Bearer "):
            raise ApiError(401, "unauthenticated")
        caller = self.token_index.get(value[7:])
        if caller is None:
            raise ApiError(401, "unauthenticated")
        return caller

    def _idem_start(self, caller, path: str, headers, data: dict):
        key = headers.get("Idempotency-Key")
        if not isinstance(key, str) or not (1 <= len(key) <= 200):
            raise ApiError(422, "validation_failed")
        scope = caller_key(caller)
        canon = canonical(data)
        entry = self.idem.get((scope, key))
        if entry is not None:
            if entry["path"] == path and entry["body"] == canon:
                return "replay", (entry["status"], entry["response"])
            raise ApiError(409, "idempotency_key_reuse")
        return "new", (scope, key, canon)

    def _commit_request(self, mutation, scope: str, key: str, path: str, canon: str,
                        status: int, response):
        if mutation is not None:
            self._apply_mut(mutation)
        entry = {"caller": scope, "key": key, "path": path, "body": canon,
                 "status": status, "response": response}
        self.idem[(scope, key)] = entry
        self._append({"op": "commit", "mut": mutation, "idem": entry})
        return status, response

    def _start(self, caller, path, headers, data, day):
        guard = self._idem_start(caller, path, headers, data)
        if guard[0] == "replay":
            return None, guard[1]
        return guard[1], None

    def _refuse_at(self, context, path: str, status: int, code: str):
        scope, key, canon = context
        return self._commit_request(None, scope, key, path, canon, status, err_body(code))

    # ---- endpoints --------------------------------------------------------------------

    def _post_tokens(self, caller, path, headers, raw):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        keys = set(data.keys())
        if not {"token", "day"} <= keys or keys - {"token", "day", "role", "team_id"}:
            raise ApiError(422, "validation_failed")
        if ("role" in data) == ("team_id" in data):
            raise ApiError(422, "validation_failed")
        token = data["token"]
        day = data["day"]
        if not isinstance(token, str) or not token or not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        if "role" in data:
            role = data["role"]
            if role not in ("feed", "scanner"):
                raise ApiError(422, "validation_failed")
            target = ("role", role)
        else:
            team_id = data["team_id"]
            if not is_id(team_id):
                raise ApiError(422, "validation_failed")
            target = ("team", team_id)
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        if target[0] == "team" and target[1] not in self.teams:
            return self._refuse_at(context, path, 404, "not_found")
        if token in self.token_history:
            return self._refuse_at(context, path, 409, "token_taken")
        mutation = {"kind": "token", "target": target[0], "name": target[1],
                    "token": token, "day": day}
        if target[0] == "role":
            response = {"token": {"role": target[1], "day": day}}
        else:
            response = {"token": {"team_id": target[1], "day": day}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _post_releases(self, caller, path, headers, raw):
        if caller != ("role", "feed"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        if set(data.keys()) != {"package", "version", "day"}:
            raise ApiError(422, "validation_failed")
        package, version, day = data["package"], data["version"], data["day"]
        if not is_package(package) or not is_version(version) or \
                not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        if (package, version) in self.release_set:
            return self._refuse_at(context, path, 409, "already_released")
        mutation = {"kind": "release", "package": package, "version": version, "day": day}
        response = {"release": {"package": package, "version": version, "day": day}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 201, response)

    def _post_advisories(self, caller, path, headers, raw):
        if caller != ("role", "feed"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        wanted = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
        if set(data.keys()) != wanted:
            raise ApiError(422, "validation_failed")
        advisory_id, package = data["advisory_id"], data["package"]
        if not is_id(advisory_id) or not is_package(package):
            raise ApiError(422, "validation_failed")
        ranges = check_ranges(data["ranges"])
        severity, likelihood, day = data["severity"], data["likelihood"], data["day"]
        if not is_int(severity) or not (0 <= severity <= 100):
            raise ApiError(422, "validation_failed")
        if not is_int(likelihood) or not (0 <= likelihood <= 1000):
            raise ApiError(422, "validation_failed")
        if not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        if advisory_id in self.advisories:
            return self._refuse_at(context, path, 409, "already_exists")
        mutation = {"kind": "advisory", "advisory_id": advisory_id, "package": package,
                    "ranges": ranges, "severity": severity, "likelihood": likelihood,
                    "day": day}
        response = {"advisory": {
            "advisory_id": advisory_id, "package": package,
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges],
            "severity": severity, "likelihood": likelihood,
            "published_day": day, "exploited_day": None}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 201, response)

    def _post_exploited(self, caller, advisory_id, path, headers, raw):
        if caller != ("role", "feed"):
            raise ApiError(403, "forbidden")
        advisory = self.advisories.get(advisory_id)
        if advisory is None:
            raise ApiError(404, "not_found")
        data = parse_body(raw)
        if set(data.keys()) != {"day"}:
            raise ApiError(422, "validation_failed")
        day = data["day"]
        if not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        if advisory["exploited_day"] is not None:
            return self._refuse_at(context, path, 409, "already_exploited")
        mutation = {"kind": "exploited", "advisory_id": advisory_id, "day": day}
        view = self._advisory_view(advisory)
        view["exploited_day"] = day
        response = {"advisory": view}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _get_advisory(self, caller, advisory_id):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        advisory = self.advisories.get(advisory_id)
        if advisory is None:
            raise ApiError(404, "not_found")
        return 200, {"advisory": self._advisory_view(advisory)}

    def _post_scans(self, caller, deployment_id, path, headers, raw):
        if caller != ("role", "scanner"):
            raise ApiError(403, "forbidden")
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise ApiError(404, "not_found")
        data = parse_body(raw)
        if set(data.keys()) != {"day", "packages"}:
            raise ApiError(422, "validation_failed")
        day = data["day"]
        if not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        packages_raw = data["packages"]
        if not isinstance(packages_raw, list):
            raise ApiError(422, "validation_failed")
        seen = set()
        packages = []
        for entry in packages_raw:
            if not isinstance(entry, dict) or set(entry.keys()) != {"package", "version"}:
                raise ApiError(422, "validation_failed")
            package, version = entry["package"], entry["version"]
            if not is_package(package) or not is_version(version) or package in seen:
                raise ApiError(422, "validation_failed")
            seen.add(package)
            packages.append({"package": package, "version": version})
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        for entry in packages:
            if (entry["package"], entry["version"]) not in self.release_set:
                return self._refuse_at(context, path, 409, "unknown_release")
        mutation = {"kind": "scan", "deployment_id": deployment_id, "day": day,
                    "packages": [[e["package"], e["version"]] for e in packages]}
        view = self._deployment_view(deployment)
        view["packages"] = sorted(packages, key=lambda e: e["package"])
        view["last_scan_day"] = day
        response = {"deployment": view}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _get_deployment(self, caller, deployment_id):
        if not (caller == ("role", "ops") or caller[0] == "team"):
            raise ApiError(403, "forbidden")
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise ApiError(404, "not_found")
        if caller[0] == "team" and deployment["team_id"] != caller[1]:
            raise ApiError(404, "not_found")
        return 200, {"deployment": self._deployment_view(deployment)}

    def _post_changes(self, caller, deployment_id, path, headers, raw):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise ApiError(404, "not_found")
        data = parse_body(raw)
        keys = set(data.keys())
        if "day" not in keys or not keys <= {"day", "criticality", "windows"} or len(keys) < 2:
            raise ApiError(422, "validation_failed")
        day = data["day"]
        if not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        criticality = None
        windows = None
        if "criticality" in data:
            criticality = data["criticality"]
            if not is_int(criticality) or not (1 <= criticality <= 5):
                raise ApiError(422, "validation_failed")
        if "windows" in data:
            windows = check_windows(data["windows"])
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        mutation = {"kind": "change", "deployment_id": deployment_id, "day": day}
        if criticality is not None:
            mutation["criticality"] = criticality
        if windows is not None:
            mutation["windows"] = windows
        view = self._deployment_view(deployment)
        if criticality is not None:
            view["criticality"] = criticality
        if windows is not None:
            view["windows"] = list(windows)
        response = {"deployment": view}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _get_exposures(self, caller, query):
        if not (caller == ("role", "ops") or caller[0] == "team"):
            raise ApiError(403, "forbidden")
        params = {}
        for key, value in query:
            if key not in params:
                params[key] = value
        limit = 100
        if "limit" in params:
            raw_limit = params["limit"]
            if not isinstance(raw_limit, str) or DIGITS_RE.fullmatch(raw_limit) is None:
                raise ApiError(422, "validation_failed")
            limit = int(raw_limit)
            if not (1 <= limit <= 500):
                raise ApiError(422, "validation_failed")
        after = None
        if "after" in params:
            raw_after = params["after"]
            if not isinstance(raw_after, str) or raw_after.count("/") != 1:
                raise ApiError(422, "validation_failed")
            left, right = raw_after.split("/")
            if not is_id(left) or not is_id(right):
                raise ApiError(422, "validation_failed")
            after = (left, right)
        deployment_filter = None
        if "deployment_id" in params:
            deployment_filter = params["deployment_id"]
            if not is_id(deployment_filter):
                raise ApiError(422, "validation_failed")
            deployment = self.deployments.get(deployment_filter)
            if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        rows = []
        for (deployment_id, advisory_id), exposure in self.exposures.items():
            if caller[0] == "team":
                deployment = self.deployments.get(deployment_id)
                if deployment is None or deployment["team_id"] != caller[1]:
                    continue
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            if after is not None and not ((deployment_id, advisory_id) > after):
                continue
            rows.append((deployment_id, advisory_id, exposure))
        rows.sort(key=lambda row: (row[0], row[1]))
        page = rows[:limit]
        has_more = len(rows) > limit
        return 200, {"exposures": [self._exposure_view(row[2]) for row in page],
                     "has_more": has_more}

    def _post_plans(self, caller, path, headers, raw):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        if set(data.keys()) != {"day", "slots"}:
            raise ApiError(422, "validation_failed")
        day, slots = data["day"], data["slots"]
        if not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        if not is_int(slots) or not (0 <= slots <= 1000):
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        if day in self.plans:
            return self._refuse_at(context, path, 409, "already_planned")
        upgrades = self._build_plan(day, slots)
        mutation = {"kind": "plan", "day": day, "slots": slots, "upgrades": upgrades}
        response = {"plan": {"day": day, "slots": slots,
                             "upgrades": [dict(u) for u in upgrades]}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 201, response)

    def _get_summary(self, caller):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        day = self.accepted_day
        overdue = 0
        exploited = 0
        risk = 0
        for exposure in self.exposures.values():
            advisory = self.advisories[exposure["advisory_id"]]
            deployment = self.deployments[exposure["deployment_id"]]
            if day > exposure["fix_by"]:
                overdue += 1
            is_exploited = advisory["exploited_day"] is not None
            if is_exploited:
                exploited += 1
            weight = deployment["criticality"] * advisory["severity"]
            if is_exploited and advisory["exploited_day"] <= day:
                weight *= 10
            if day > exposure["fix_by"]:
                weight *= 5
            risk += weight
        return 200, {"day": day, "open_exposures": len(self.exposures),
                     "overdue": overdue, "exploited_open": exploited, "risk": risk}

    # ---- plumbing ---------------------------------------------------------------------

    def _handle_reset(self, raw):
        data = parse_body(raw)
        fixture = validate_reset(data)
        self._install_fields(self._fixture_fields(fixture))
        self._rewrite_snapshot_journal()
        return 204, None

    def _handle_import(self, raw):
        data = parse_body(raw)
        try:
            fields = self._parse_snapshot(data)
        except Exception:  # any document that is not one we produced
            raise ApiError(422, "validation_failed") from None
        self._install_fields(fields)
        self._rewrite_snapshot_journal()
        return 204, None

    @staticmethod
    def _match_route(method: str, segments: list):
        if method == "POST" and segments == ["tokens"]:
            return "tokens"
        if method == "POST" and segments == ["releases"]:
            return "releases"
        if method == "POST" and segments == ["advisories"]:
            return "advisories"
        if len(segments) == 2 and segments[0] == "advisories" and method == "GET":
            return "advisory"
        if len(segments) == 3 and segments[0] == "advisories" and \
                segments[2] == "exploited" and method == "POST":
            return "exploited"
        if len(segments) == 3 and segments[0] == "deployments" and \
                segments[2] == "scans" and method == "POST":
            return "scans"
        if len(segments) == 2 and segments[0] == "deployments" and method == "GET":
            return "deployment"
        if len(segments) == 3 and segments[0] == "deployments" and \
                segments[2] == "changes" and method == "POST":
            return "changes"
        if method == "GET" and segments == ["exposures"]:
            return "exposures"
        if method == "POST" and segments == ["plans"]:
            return "plans"
        if method == "GET" and segments == ["summary"]:
            return "summary"
        return None

    def _process(self, method: str, path: str, query, headers, raw: bytes):
        segments = [unquote(part) for part in path.strip("/").split("/")] if path != "/" else []
        if method == "GET" and segments == ["health"]:
            return 200, {"status": "ok"}
        if segments and segments[0] == "_test":
            if method == "POST" and segments == ["_test", "reset"]:
                return self._handle_reset(raw)
            if method == "GET" and segments == ["_test", "export"]:
                return 200, self.export_document()
            if method == "POST" and segments == ["_test", "import"]:
                return self._handle_import(raw)
            raise ApiError(404, "not_found")
        route = self._match_route(method, segments)
        if route is None:
            raise ApiError(404, "not_found")
        caller = self._authenticate(headers)
        if route == "tokens":
            return self._post_tokens(caller, path, headers, raw)
        if route == "releases":
            return self._post_releases(caller, path, headers, raw)
        if route == "advisories":
            return self._post_advisories(caller, path, headers, raw)
        if route == "advisory":
            return self._get_advisory(caller, segments[1])
        if route == "exploited":
            return self._post_exploited(caller, segments[1], path, headers, raw)
        if route == "scans":
            return self._post_scans(caller, segments[1], path, headers, raw)
        if route == "deployment":
            return self._get_deployment(caller, segments[1])
        if route == "changes":
            return self._post_changes(caller, segments[1], path, headers, raw)
        if route == "exposures":
            return self._get_exposures(caller, query)
        if route == "plans":
            return self._post_plans(caller, path, headers, raw)
        if route == "summary":
            return self._get_summary(caller)
        raise ApiError(404, "not_found")

    def process(self, method: str, path: str, query, headers, raw: bytes):
        with self.lock:
            try:
                return self._process(method, path, query, headers, raw)
            except ApiError as exc:
                return exc.status, err_body(exc.code)
            except Exception:  # last resort: never crash a worker thread silently
                traceback.print_exc()
                return 500, err_body("internal_error")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    service: Service

    def log_message(self, *args):
        pass

    def _read_body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            count = int(length)
        except ValueError:
            return b""
        if count <= 0:
            return b""
        return self.rfile.read(count)

    def _send(self, status: int, body) -> None:
        payload = b"" if body is None else json.dumps(
            body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _route(self, method: str) -> None:
        split = urlsplit(self.path)
        path = split.path or "/"
        if len(path) > 1 and path.endswith("/"):
            path = path[:-1]
        query = parse_qsl(split.query, keep_blank_values=True)
        raw = self._read_body()
        status, body = self.service.process(method, path, query, self.headers, raw)
        self._send(status, body)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PATCH(self):
        self._route("PATCH")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    state_dir = os.environ.get("EXPOSURE_STATE_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "state")
    Handler.service = Service(state_dir)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
