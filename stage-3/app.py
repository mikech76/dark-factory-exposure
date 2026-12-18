#!/usr/bin/env python3
"""Exposure stage 3 HTTP service.

Implements the contract of challenges/exposure/spec/stage-1.md, stage-2.md and
stage-3.md with the Python standard library only. State lives in memory and every
change (plus every idempotency answer) is appended and fsynced to a journal before
the response is sent, so an abrupt kill cannot lose an answered request. The
history needed to read the fleet as of an earlier day is kept alongside the
current state and preserved by export/import.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DIGITS_RE = re.compile(r"[0-9]+")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
LONGEST_VERSION = 64

# Version grammars of the four ecosystems (spec stage 2, Versions).
_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"({_N})\.({_N})\.({_N})")
_NUM_RE = re.compile(_N)
_WREN_RE = re.compile(rf"({_N})\.({_N})\.({_N})"
                      r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                      r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON_RE = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                       rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE_RE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)


def _plain(text: str):
    found = _PLAIN_RE.fullmatch(text)
    if not found:
        raise ValueError(text)
    return tuple(int(n) for n in found.groups())


def _wren(text: str):
    found = _WREN_RE.fullmatch(text)
    if not found:
        raise ValueError(text)
    core = tuple(int(n) for n in found.groups()[:3])
    pre = found.group(4)
    if pre is None:
        return core, 1, ()
    ids = []
    for identifier in pre.split("."):
        if identifier.isdigit():
            if _NUM_RE.fullmatch(identifier) is None:
                raise ValueError(text)
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str):
    found = _HERON_RE.fullmatch(text)
    if not found:
        raise ValueError(text)
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char: str) -> int:
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
            if letters or digits]
    return (*runs, _END)


def _crane(text: str):
    found = _CRANE_RE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(text)
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=65536)
def _order_cached(ecosystem: str, text: str):
    if ecosystem not in _ORDERS or len(text) > LONGEST_VERSION or not text.isascii():
        return None
    try:
        return _ORDERS[ecosystem](text)
    except (ValueError, TypeError):
        return None


def version_order(ecosystem: str, text) -> tuple | None:
    """The comparable form of `text` in `ecosystem`, or None when it is not a version."""
    if not isinstance(text, str) or ecosystem not in _ORDERS:
        return None
    return _order_cached(ecosystem, text)


def is_version(ecosystem: str, text) -> bool:
    return version_order(ecosystem, text) is not None


SNAPSHOT_KEYS_V1 = {"format", "version", "accepted_day", "teams", "roles", "token_history",
                    "deployments", "releases", "advisories", "exposures", "plans",
                    "idempotency", "checksum"}
SNAPSHOT_KEYS_V2 = {"format", "version", "accepted_day", "teams", "roles", "token_history",
                    "deployments", "releases", "advisories", "exposures", "plans", "yanks",
                    "freezes", "idempotency", "checksum"}
SNAPSHOT_KEYS_V3 = {"format", "version", "accepted_day", "as_of_floor", "teams", "roles",
                    "token_history", "deployments", "releases", "advisories", "exposures",
                    "plans", "yanks", "freezes", "idempotency", "history", "checksum"}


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


def fix_by_day(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def inside(order, ranges_parsed) -> bool:
    for introduced, fixed in ranges_parsed:
        if (introduced is None or order >= introduced) and \
                (fixed is None or order < fixed):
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


def check_ranges(value, ecosystem: str) -> list:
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
        p_intro = version_order(ecosystem, introduced) if introduced is not None else None
        p_fixed = version_order(ecosystem, fixed) if fixed is not None else None
        if introduced is not None and p_intro is None:
            raise ApiError(422, "validation_failed")
        if fixed is not None and p_fixed is None:
            raise ApiError(422, "validation_failed")
        if p_intro is not None and p_fixed is not None and not (p_intro < p_fixed):
            raise ApiError(422, "validation_failed")
        out.append({"introduced": introduced, "fixed": fixed})
    return out


def parse_ranges(ranges: list, ecosystem: str) -> list:
    return [(version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None,
             version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None)
            for r in ranges]


def check_requires(value, ecosystem: str, own_package: str) -> list:
    """Validate a release's `requires` list (stage 3, Requirements)."""
    if not isinstance(value, list) or len(value) > 10:
        raise ApiError(422, "validation_failed")
    out = []
    seen = set()
    for row in value:
        if not isinstance(row, dict) or set(row.keys()) != {"package", "range"}:
            raise ApiError(422, "validation_failed")
        package, rng = row["package"], row["range"]
        if not is_package(package) or package == own_package or package in seen:
            raise ApiError(422, "validation_failed")
        if not isinstance(rng, dict) or set(rng.keys()) != {"introduced", "fixed"}:
            raise ApiError(422, "validation_failed")
        introduced, fixed = rng["introduced"], rng["fixed"]
        if introduced is not None and not isinstance(introduced, str):
            raise ApiError(422, "validation_failed")
        if fixed is not None and not isinstance(fixed, str):
            raise ApiError(422, "validation_failed")
        p_intro = version_order(ecosystem, introduced) if introduced is not None else None
        p_fixed = version_order(ecosystem, fixed) if fixed is not None else None
        if introduced is not None and p_intro is None:
            raise ApiError(422, "validation_failed")
        if fixed is not None and p_fixed is None:
            raise ApiError(422, "validation_failed")
        if p_intro is not None and p_fixed is not None and not (p_intro < p_fixed):
            raise ApiError(422, "validation_failed")
        seen.add(package)
        out.append({"package": package,
                    "range": {"introduced": introduced, "fixed": fixed}})
    return out


def parse_requires(requires: list, ecosystem: str) -> list:
    return [(r["package"],
             version_order(ecosystem, r["range"]["introduced"])
             if r["range"]["introduced"] is not None else None,
             version_order(ecosystem, r["range"]["fixed"])
             if r["range"]["fixed"] is not None else None)
            for r in requires]


def clone_requires(requires: list) -> list:
    return [{"package": r["package"],
             "range": {"introduced": r["range"]["introduced"],
                       "fixed": r["range"]["fixed"]}} for r in requires]


def range_holds(order, introduced, fixed) -> bool:
    return (introduced is None or order >= introduced) and \
        (fixed is None or order < fixed)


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


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #111; }
  h1 { font-size: 1.3rem; }
  .bar { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: 1rem; }
  input, select, button { font: inherit; padding: .25rem .5rem; }
  #summary { display: flex; flex-wrap: wrap; gap: 1.25rem; margin-bottom: 1rem; }
  #summary .field { display: flex; flex-direction: column; }
  #summary .label { font-size: .75rem; color: #555; }
  [data-testid="dashboard-error"] { color: #b00020; margin: .75rem 0; font-weight: 600; }
  .exposure { display: flex; flex-wrap: wrap; gap: 1rem; padding: .3rem 0;
              border-bottom: 1px solid #e3e3e3; }
  .exposure .eco-pkg { font-weight: 600; min-width: 12rem; }
  .state-exploited { color: #b00020; font-weight: 700; }
  .state-overdue { color: #a15c00; font-weight: 600; }
  .state-open { color: #1a5a1a; }
</style>
</head>
<body>
<h1>Exposure</h1>
<div class="bar">
  <label for="dashboard-token">Ops token</label>
  <input id="dashboard-token" data-testid="dashboard-token" type="text" autocomplete="off">
  <button id="dashboard-open" data-testid="dashboard-open" type="button">Open</button>
  <button id="dashboard-refresh" data-testid="dashboard-refresh" type="button">Refresh</button>
  <label for="exposures-ecosystem">Ecosystem</label>
  <select id="exposures-ecosystem" data-testid="exposures-ecosystem">
    <option value="">every ecosystem</option>
    <option value="plain">plain</option>
    <option value="wren">wren</option>
    <option value="heron">heron</option>
    <option value="crane">crane</option>
  </select>
</div>
<div id="dashboard-error" data-testid="dashboard-error" hidden></div>
<div id="summary" hidden></div>
<div id="exposures" data-testid="exposures"></div>
<script>
(function () {
  'use strict';
  var tokenInput = document.getElementById('dashboard-token');
  var ecoSelect = document.getElementById('exposures-ecosystem');
  var errorBox = document.getElementById('dashboard-error');
  var summaryBox = document.getElementById('summary');
  var rowsBox = document.getElementById('exposures');
  var SUMMARY_FIELDS = [
    ['summary-day', 'day'],
    ['summary-open-exposures', 'open_exposures'],
    ['summary-overdue', 'overdue'],
    ['summary-exploited-open', 'exploited_open'],
    ['summary-risk', 'risk']
  ];

  function make(tag, testid, text) {
    var node = document.createElement(tag);
    if (testid) { node.setAttribute('data-testid', testid); }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }

  function clearFleet() {
    summaryBox.textContent = '';
    summaryBox.hidden = true;
    rowsBox.textContent = '';
  }

  function showError(message) {
    clearFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    errorBox.textContent = '';
    errorBox.hidden = true;
  }

  function renderSummary(summary) {
    summaryBox.textContent = '';
    SUMMARY_FIELDS.forEach(function (pair) {
      var item = make('div', null, null);
      item.className = 'field';
      item.appendChild(make('span', pair[0], String(summary[pair[1]])));
      summaryBox.appendChild(item);
    });
    summaryBox.hidden = false;
  }

  function stateOf(exposure) {
    if (exposure.exploited) { return 'exploited'; }
    if (exposure.overdue) { return 'overdue'; }
    return 'open';
  }

  function renderRows(exposures) {
    rowsBox.textContent = '';
    exposures.forEach(function (exposure) {
      var id = 'exposure-' + exposure.deployment_id + '/' + exposure.advisory_id;
      var row = make('div', id, null);
      row.className = 'exposure';
      row.appendChild(make('span', id + '-package', exposure.ecosystem + ' ' + exposure.package));
      row.appendChild(make('span', id + '-version', String(exposure.version)));
      row.appendChild(make('span', id + '-due', String(exposure.fix_by)));
      var state = stateOf(exposure);
      var stateNode = make('span', id + '-state', state);
      stateNode.className = 'state-' + state;
      row.appendChild(stateNode);
      rowsBox.appendChild(row);
    });
  }

  function load() {
    var token = tokenInput.value;
    var ecosystem = ecoSelect.value;
    var headers = { 'Authorization': 'Bearer ' + token };
    var query = ecosystem === ''
      ? '?limit=50'
      : '?limit=50&ecosystem=' + encodeURIComponent(ecosystem);
    return Promise.all([
      fetch('/summary', { headers: headers }),
      fetch('/exposures' + query, { headers: headers })
    ]).then(function (responses) {
      var summaryResponse = responses[0];
      var exposuresResponse = responses[1];
      if (!summaryResponse.ok || !exposuresResponse.ok) {
        throw new Error('The service refused the request (HTTP ' +
          summaryResponse.status + ').');
      }
      return Promise.all([summaryResponse.json(), exposuresResponse.json()]);
    }).then(function (bodies) {
      clearError();
      renderSummary(bodies[0]);
      renderRows(Array.isArray(bodies[1].exposures) ? bodies[1].exposures : []);
    }).catch(function (error) {
      showError(error && error.message ? error.message : 'Could not read the fleet.');
    });
  }

  document.getElementById('dashboard-open').addEventListener('click', load);
  document.getElementById('dashboard-refresh').addEventListener('click', load);
  ecoSelect.addEventListener('change', function () {
    if (!summaryBox.hidden) { load(); }
  });
})();
</script>
</body>
</html>
"""


class HtmlBody(str):
    """An HTML response body, sent as text/html."""


class Service:
    """All service state and request handling, serialized by one lock."""

    def __init__(self, state_dir: str):
        self.state_dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.journal_path = os.path.join(state_dir, "journal.log")
        self.lock = threading.Lock()
        self.jf = None
        self._install_fields({
            "accepted_day": 0, "as_of_floor": 0, "teams": {},
            "roles": {"feed": "", "scanner": "", "ops": ""},
            "token_index": {}, "token_history": set(), "deployments": {}, "releases": [],
            "release_set": set(), "releases_by_package": {}, "release_requires": {},
            "advisories": {}, "advisories_by_package": {}, "exposures": {},
            "exposures_by_deployment": {}, "exposure_segments": {},
            "deployment_configs": {}, "deployment_scans": {}, "plans": {}, "idem": {},
            "yanks": [], "yanked": set(), "freezes": {},
        })
        self._load_journal()
        self.jf = open(self.journal_path, "a", encoding="utf-8", newline="\n")

    # ---- persistence ------------------------------------------------------------------

    def _install_fields(self, fields: dict) -> None:
        self.accepted_day = fields["accepted_day"]
        self.as_of_floor = fields["as_of_floor"]
        self.teams = fields["teams"]
        self.roles = fields["roles"]
        self.token_index = fields["token_index"]
        self.token_history = fields["token_history"]
        self.deployments = fields["deployments"]
        self.releases = fields["releases"]
        self.release_set = fields["release_set"]
        self.releases_by_package = fields["releases_by_package"]
        self.release_requires = fields["release_requires"]
        self.advisories = fields["advisories"]
        self.advisories_by_package = fields["advisories_by_package"]
        self.exposures = fields["exposures"]
        self.exposures_by_deployment = fields["exposures_by_deployment"]
        self.exposure_segments = fields["exposure_segments"]
        self.deployment_configs = fields["deployment_configs"]
        self.deployment_scans = fields["deployment_scans"]
        self.plans = fields["plans"]
        self.idem = fields["idem"]
        self.yanks = fields["yanks"]
        self.yanked = fields["yanked"]
        self.freezes = fields["freezes"]
        self.sorted_versions_cache = {}
        self.target_cache = {}
        self.via_cache = {}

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
            "accepted_day": 0, "as_of_floor": 0, "teams": dict(fixture["teams"]),
            "roles": dict(fixture["roles"]), "token_index": token_index,
            "token_history": set(fixture["tokens"]), "deployments": deployments,
            "releases": [], "release_set": set(), "releases_by_package": {},
            "release_requires": {}, "advisories": {}, "advisories_by_package": {},
            "exposures": {}, "exposures_by_deployment": {},
            "exposure_segments": {},
            "deployment_configs": {
                deployment_id: [(0, row["criticality"], list(row["windows"]))]
                for deployment_id, row in deployments.items()},
            "deployment_scans": {deployment_id: [] for deployment_id in deployments},
            "plans": {}, "idem": {}, "yanks": [], "yanked": set(), "freezes": {},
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
                "packages": [{"ecosystem": eco, "package": pkg, "version": ver}
                             for (eco, pkg), ver in sorted(row["packages"].items())],
                "last_scan_day": row["last_scan_day"]})
        releases = [{"ecosystem": r["ecosystem"], "package": r["package"],
                     "version": r["version"], "day": r["day"],
                     "requires": clone_requires(r.get("requires", []))}
                    for r in self.releases]
        advisories = [self._advisory_view(self.advisories[aid])
                      for aid in sorted(self.advisories)]
        exposures = []
        for (deployment_id, advisory_id) in sorted(self.exposures):
            row = self.exposures[(deployment_id, advisory_id)]
            exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                              "ecosystem": row["ecosystem"], "package": row["package"],
                              "version": row["version"], "opened_day": row["opened_day"],
                              "fix_by": row["fix_by"]})
        plans = [{"day": plan["day"], "slots": plan["slots"],
                  "upgrades": [dict(u) for u in plan["upgrades"]]}
                 for _, plan in sorted(self.plans.items())]
        yanks = [{"ecosystem": y["ecosystem"], "package": y["package"],
                  "version": y["version"], "day": y["day"]} for y in self.yanks]
        freezes = []
        for deployment_id in sorted(self.freezes):
            for row in self.freezes[deployment_id]:
                freezes.append({"deployment_id": deployment_id, "from": row["from"],
                                "until": row["until"], "day": row["day"]})
        idempotency = []
        for key in sorted(self.idem):
            row = self.idem[key]
            idempotency.append({"caller": row["caller"], "key": row["key"],
                                "path": row["path"], "body": row["body"],
                                "status": row["status"], "response": row["response"]})
        configs = {}
        scans = {}
        for deployment_id in sorted(self.deployments):
            configs[deployment_id] = [
                [day, crit, list(windows)]
                for day, crit, windows in self.deployment_configs.get(deployment_id, [])]
            scans[deployment_id] = [
                [day, [[eco, pkg, ver] for (eco, pkg), ver in sorted(packages.items())]]
                for day, packages in self.deployment_scans.get(deployment_id, [])]
        histories = []
        for (deployment_id, advisory_id) in sorted(self.exposure_segments):
            segments = []
            for seg in self.exposure_segments[(deployment_id, advisory_id)]:
                segments.append({
                    "opened_day": seg["opened_day"], "fix_by": seg["fix_by"],
                    "ecosystem": seg["ecosystem"], "package": seg["package"],
                    "closed_day": seg["closed_day"],
                    "versions": [[day, ver] for day, ver in seg["versions"]]})
            histories.append({"deployment_id": deployment_id,
                              "advisory_id": advisory_id, "segments": segments})
        body = {"format": "exposure-stage3", "version": 3,
                "accepted_day": self.accepted_day, "as_of_floor": self.as_of_floor,
                "teams": teams, "roles": roles,
                "token_history": sorted(self.token_history), "deployments": deployments,
                "releases": releases, "advisories": advisories, "exposures": exposures,
                "plans": plans, "yanks": yanks, "freezes": freezes,
                "idempotency": idempotency,
                "history": {"configs": configs, "scans": scans,
                            "exposures": histories}}
        body["checksum"] = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
        return body

    def _parse_snapshot(self, doc) -> dict:
        if not isinstance(doc, dict):
            raise ValueError("shape")
        if doc.get("format") == "exposure-stage1":
            return self._parse_snapshot_v1(doc)
        if doc.get("format") == "exposure-stage2":
            return self._parse_snapshot_v2(doc)
        if doc.get("format") == "exposure-stage3":
            return self._parse_snapshot_v3(doc)
        raise ValueError("format")

    def _parse_auth_common(self, doc, keys_ok: bool):
        if not keys_ok:
            raise ValueError("keys")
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
        return accepted_day, teams, roles, token_index, token_history

    @staticmethod
    def _parse_idem(doc) -> dict:
        idem = {}
        if not isinstance(doc, list):
            raise ValueError("idempotency")
        idem_keys = {"caller", "key", "path", "body", "status", "response"}
        for row in doc:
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
        return idem

    @staticmethod
    def _parse_plan_rows(doc, ecosystems: bool) -> dict:
        plans = {}
        if not isinstance(doc, list):
            raise ValueError("plans")
        upgrade_keys = ({"deployment_id", "ecosystem", "package", "version"} if ecosystems
                        else {"deployment_id", "package", "version"})
        for row in doc:
            if not isinstance(row, dict) or set(row.keys()) != {"day", "slots", "upgrades"}:
                raise ValueError("plan")
            day, slots, upgrades_raw = row["day"], row["slots"], row["upgrades"]
            if not is_int(day) or day < 0 or day in plans or not is_int(slots) or \
                    not (0 <= slots <= 1000) or not isinstance(upgrades_raw, list):
                raise ValueError("plan value")
            upgrades = []
            for upgrade in upgrades_raw:
                if not isinstance(upgrade, dict) or set(upgrade.keys()) != upgrade_keys:
                    raise ValueError("upgrade")
                eco = upgrade.get("ecosystem", "plain")
                if ecosystems and eco not in ECOSYSTEMS:
                    raise ValueError("upgrade ecosystem")
                if not is_id(upgrade["deployment_id"]) or not is_package(upgrade["package"]) \
                        or not is_version(eco, upgrade["version"]):
                    raise ValueError("upgrade value")
                upgrades.append({"deployment_id": upgrade["deployment_id"],
                                 "ecosystem": eco, "package": upgrade["package"],
                                 "version": upgrade["version"]})
            plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}
        return plans

    @staticmethod
    def _parse_exposure_rows(doc, deployments: dict, advisories: dict, ecosystems: bool) -> dict:
        exposures = {}
        if not isinstance(doc, list):
            raise ValueError("exposures")
        exposure_keys = ({"deployment_id", "advisory_id", "ecosystem", "package", "version",
                          "opened_day", "fix_by"} if ecosystems else
                         {"deployment_id", "advisory_id", "package", "version",
                          "opened_day", "fix_by"})
        for row in doc:
            if not isinstance(row, dict) or set(row.keys()) != exposure_keys:
                raise ValueError("exposure")
            deployment_id, advisory_id = row["deployment_id"], row["advisory_id"]
            eco = row.get("ecosystem", "plain")
            pkg, ver = row["package"], row["version"]
            opened, due = row["opened_day"], row["fix_by"]
            if deployment_id not in deployments or advisory_id not in advisories or \
                    (deployment_id, advisory_id) in exposures:
                raise ValueError("exposure ref")
            if ecosystems and eco not in ECOSYSTEMS:
                raise ValueError("exposure ecosystem")
            if eco != advisories[advisory_id]["ecosystem"] or \
                    pkg != advisories[advisory_id]["package"] or \
                    not is_version(eco, ver) or not is_int(opened) or opened < 0 or \
                    not is_int(due) or due < 0:
                raise ValueError("exposure value")
            exposures[(deployment_id, advisory_id)] = {
                "deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": eco, "package": pkg, "version": ver,
                "opened_day": opened, "fix_by": due}
        return exposures

    def _parse_advisory_rows(self, doc, ecosystems: bool) -> dict:
        advisories = {}
        if not isinstance(doc, list):
            raise ValueError("advisories")
        advisory_keys = ({"advisory_id", "ecosystem", "package", "ranges", "severity",
                          "likelihood", "published_day", "exploited_day"} if ecosystems else
                         {"advisory_id", "package", "ranges", "severity", "likelihood",
                          "published_day", "exploited_day"})
        for row in doc:
            if not isinstance(row, dict) or set(row.keys()) != advisory_keys:
                raise ValueError("advisory")
            advisory_id, pkg = row["advisory_id"], row["package"]
            eco = row.get("ecosystem", "plain")
            if not is_id(advisory_id) or advisory_id in advisories or not is_package(pkg):
                raise ValueError("advisory id")
            if ecosystems and eco not in ECOSYSTEMS:
                raise ValueError("advisory ecosystem")
            try:
                ranges = check_ranges(row["ranges"], eco)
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
            advisories[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": eco, "package": pkg,
                "ranges": ranges, "severity": severity, "likelihood": likelihood,
                "published_day": published, "exploited_day": exploited,
                "_ranges_p": parse_ranges(ranges, eco)}
        return advisories

    def _index_advisories(self, advisories: dict) -> dict:
        by_package = {}
        for advisory_id in sorted(advisories):
            advisory = advisories[advisory_id]
            key = (advisory["ecosystem"], advisory["package"])
            by_package.setdefault(key, []).append(advisory_id)
        return by_package

    @staticmethod
    def _index_exposures(exposures: dict) -> dict:
        by_deployment = {}
        for deployment_id, advisory_id in exposures:
            by_deployment.setdefault(deployment_id, set()).add(advisory_id)
        return by_deployment

    def _parse_snapshot_v1(self, doc) -> dict:
        if set(doc.keys()) != SNAPSHOT_KEYS_V1 or doc.get("version") != 1:
            raise ValueError("shape")
        accepted_day, teams, roles, token_index, token_history = self._parse_auth_common(
            doc, True)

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
                key = ("plain", pkg)
                if not is_package(pkg) or key in packages or not is_version("plain", ver):
                    raise ValueError("package value")
                packages[key] = ver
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
        release_requires = {}
        if not isinstance(doc["releases"], list):
            raise ValueError("releases")
        for row in doc["releases"]:
            if not isinstance(row, dict) or set(row.keys()) != {"package", "version", "day"}:
                raise ValueError("release")
            pkg, ver, day = row["package"], row["version"], row["day"]
            order = version_order("plain", ver)
            if not is_package(pkg) or order is None or not is_int(day) or day < 0:
                raise ValueError("release value")
            if ("plain", pkg, order) in release_set:
                raise ValueError("duplicate release")
            release_set.add(("plain", pkg, order))
            releases_by_package.setdefault(("plain", pkg), {})[order] = ver
            release_requires[("plain", pkg, order)] = ()
            releases.append({"ecosystem": "plain", "package": pkg, "version": ver,
                             "day": day, "requires": []})

        advisories = self._parse_advisory_rows(doc["advisories"], False)
        exposures = self._parse_exposure_rows(doc["exposures"], deployments, advisories, False)
        plans = self._parse_plan_rows(doc["plans"], False)
        idem = self._parse_idem(doc["idempotency"])
        histories = self._baseline_history(doc, accepted_day, deployments, exposures)

        return {"accepted_day": accepted_day, "as_of_floor": histories[0],
                "teams": teams, "roles": roles,
                "token_index": token_index, "token_history": token_history,
                "deployments": deployments, "releases": releases,
                "release_set": release_set, "releases_by_package": releases_by_package,
                "release_requires": release_requires,
                "advisories": advisories,
                "advisories_by_package": self._index_advisories(advisories),
                "exposures": exposures,
                "exposures_by_deployment": self._index_exposures(exposures),
                "exposure_segments": histories[1],
                "deployment_configs": histories[2],
                "deployment_scans": histories[3],
                "plans": plans, "idem": idem, "yanks": [], "yanked": set(), "freezes": {}}

    def _parse_snapshot_v2(self, doc) -> dict:
        if set(doc.keys()) != SNAPSHOT_KEYS_V2 or doc.get("version") != 2:
            raise ValueError("shape")
        accepted_day, teams, roles, token_index, token_history = self._parse_auth_common(
            doc, True)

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
                if not isinstance(entry, dict) or \
                        set(entry.keys()) != {"ecosystem", "package", "version"}:
                    raise ValueError("package row")
                eco, pkg, ver = entry["ecosystem"], entry["package"], entry["version"]
                key = (eco, pkg)
                if eco not in ECOSYSTEMS or not is_package(pkg) or key in packages or \
                        not is_version(eco, ver):
                    raise ValueError("package value")
                packages[key] = ver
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
        release_requires = {}
        if not isinstance(doc["releases"], list):
            raise ValueError("releases")
        for row in doc["releases"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"ecosystem", "package", "version", "day"}:
                raise ValueError("release")
            eco, pkg, ver, day = (row["ecosystem"], row["package"], row["version"], row["day"])
            order = version_order(eco, ver)
            if eco not in ECOSYSTEMS or not is_package(pkg) or order is None or \
                    not is_int(day) or day < 0:
                raise ValueError("release value")
            if (eco, pkg, order) in release_set:
                raise ValueError("duplicate release")
            release_set.add((eco, pkg, order))
            releases_by_package.setdefault((eco, pkg), {})[order] = ver
            release_requires[(eco, pkg, order)] = ()
            releases.append({"ecosystem": eco, "package": pkg, "version": ver,
                             "day": day, "requires": []})

        advisories = self._parse_advisory_rows(doc["advisories"], True)
        exposures = self._parse_exposure_rows(doc["exposures"], deployments, advisories, True)
        plans = self._parse_plan_rows(doc["plans"], True)
        idem = self._parse_idem(doc["idempotency"])

        yanks = []
        yanked = set()
        if not isinstance(doc["yanks"], list):
            raise ValueError("yanks")
        for row in doc["yanks"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"ecosystem", "package", "version", "day"}:
                raise ValueError("yank")
            eco, pkg, ver, day = (row["ecosystem"], row["package"], row["version"], row["day"])
            order = version_order(eco, ver)
            if eco not in ECOSYSTEMS or not is_package(pkg) or order is None or \
                    not is_int(day) or day < 0:
                raise ValueError("yank value")
            yanks.append({"ecosystem": eco, "package": pkg, "version": ver, "day": day})
            yanked.add((eco, pkg, order))

        freezes = {}
        if not isinstance(doc["freezes"], list):
            raise ValueError("freezes")
        for row in doc["freezes"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"deployment_id", "from", "until", "day"}:
                raise ValueError("freeze")
            deployment_id = row["deployment_id"]
            start, until, day = row["from"], row["until"], row["day"]
            if deployment_id not in deployments or not is_int(start) or not is_int(until) or \
                    not is_int(day) or day < 0 or start < day or until < start:
                raise ValueError("freeze value")
            freezes.setdefault(deployment_id, []).append(
                {"from": start, "until": until, "day": day})
        histories = self._baseline_history(doc, accepted_day, deployments, exposures)

        return {"accepted_day": accepted_day, "as_of_floor": histories[0],
                "teams": teams, "roles": roles,
                "token_index": token_index, "token_history": token_history,
                "deployments": deployments, "releases": releases,
                "release_set": release_set, "releases_by_package": releases_by_package,
                "release_requires": release_requires,
                "advisories": advisories,
                "advisories_by_package": self._index_advisories(advisories),
                "exposures": exposures,
                "exposures_by_deployment": self._index_exposures(exposures),
                "exposure_segments": histories[1],
                "deployment_configs": histories[2],
                "deployment_scans": histories[3],
                "plans": plans, "idem": idem, "yanks": yanks, "yanked": yanked,
                "freezes": freezes}

    @staticmethod
    def _baseline_history(doc, accepted_day, deployments, exposures):
        highest = accepted_day

        def bump(value):
            nonlocal highest
            if is_int(value) and value > highest:
                highest = value

        for row in doc.get("releases", ()):
            bump(row.get("day"))
        for row in doc.get("advisories", ()):
            bump(row.get("published_day"))
            bump(row.get("exploited_day"))
        for row in doc.get("exposures", ()):
            bump(row.get("opened_day"))
        for row in doc.get("plans", ()):
            bump(row.get("day"))
        for row in doc.get("yanks", ()):
            bump(row.get("day"))
        for row in doc.get("freezes", ()):
            bump(row.get("day"))
        for row in doc.get("deployments", ()):
            bump(row.get("last_scan_day"))
        floor = max(accepted_day, highest)
        segments = {}
        for (deployment_id, advisory_id), row in exposures.items():
            segments[(deployment_id, advisory_id)] = [{
                "opened_day": row["opened_day"], "fix_by": row["fix_by"],
                "ecosystem": row["ecosystem"], "package": row["package"],
                "closed_day": None,
                "versions": [[row["opened_day"], row["version"]]]}]
        configs = {}
        scans = {}
        for deployment_id, row in deployments.items():
            configs[deployment_id] = [(floor, row["criticality"], list(row["windows"]))]
            if row["last_scan_day"] is not None:
                scans[deployment_id] = [(row["last_scan_day"], dict(row["packages"]))]
            else:
                scans[deployment_id] = []
        return floor, segments, configs, scans

    def _parse_snapshot_v3(self, doc) -> dict:
        if set(doc.keys()) != SNAPSHOT_KEYS_V3 or doc.get("version") != 3:
            raise ValueError("shape")
        accepted_day, teams, roles, token_index, token_history = self._parse_auth_common(
            doc, True)
        as_of_floor = doc["as_of_floor"]
        if not is_int(as_of_floor) or as_of_floor < 0 or as_of_floor > accepted_day:
            raise ValueError("as_of_floor")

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
                if not isinstance(entry, dict) or \
                        set(entry.keys()) != {"ecosystem", "package", "version"}:
                    raise ValueError("package row")
                eco, pkg, ver = entry["ecosystem"], entry["package"], entry["version"]
                key = (eco, pkg)
                if eco not in ECOSYSTEMS or not is_package(pkg) or key in packages or \
                        not is_version(eco, ver):
                    raise ValueError("package value")
                packages[key] = ver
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
        release_requires = {}
        if not isinstance(doc["releases"], list):
            raise ValueError("releases")
        for row in doc["releases"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"ecosystem", "package", "version", "day", "requires"}:
                raise ValueError("release")
            eco, pkg, ver, day = (row["ecosystem"], row["package"], row["version"], row["day"])
            order = version_order(eco, ver)
            if eco not in ECOSYSTEMS or not is_package(pkg) or order is None or \
                    not is_int(day) or day < 0:
                raise ValueError("release value")
            if (eco, pkg, order) in release_set:
                raise ValueError("duplicate release")
            try:
                requires = check_requires(row["requires"], eco, pkg)
            except ApiError as exc:
                raise ValueError("requires") from exc
            release_set.add((eco, pkg, order))
            releases_by_package.setdefault((eco, pkg), {})[order] = ver
            release_requires[(eco, pkg, order)] = parse_requires(requires, eco)
            releases.append({"ecosystem": eco, "package": pkg, "version": ver,
                             "day": day, "requires": requires})

        advisories = self._parse_advisory_rows(doc["advisories"], True)
        exposures = self._parse_exposure_rows(doc["exposures"], deployments, advisories, True)
        plans = self._parse_plan_rows(doc["plans"], True)
        idem = self._parse_idem(doc["idempotency"])

        yanks = []
        yanked = set()
        if not isinstance(doc["yanks"], list):
            raise ValueError("yanks")
        for row in doc["yanks"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"ecosystem", "package", "version", "day"}:
                raise ValueError("yank")
            eco, pkg, ver, day = (row["ecosystem"], row["package"], row["version"], row["day"])
            order = version_order(eco, ver)
            if eco not in ECOSYSTEMS or not is_package(pkg) or order is None or \
                    not is_int(day) or day < 0:
                raise ValueError("yank value")
            yanks.append({"ecosystem": eco, "package": pkg, "version": ver, "day": day})
            yanked.add((eco, pkg, order))

        freezes = {}
        if not isinstance(doc["freezes"], list):
            raise ValueError("freezes")
        for row in doc["freezes"]:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"deployment_id", "from", "until", "day"}:
                raise ValueError("freeze")
            deployment_id = row["deployment_id"]
            start, until, day = row["from"], row["until"], row["day"]
            if deployment_id not in deployments or not is_int(start) or not is_int(until) or \
                    not is_int(day) or day < 0 or start < day or until < start:
                raise ValueError("freeze value")
            freezes.setdefault(deployment_id, []).append(
                {"from": start, "until": until, "day": day})

        history = doc["history"]
        if not isinstance(history, dict) or \
                set(history.keys()) != {"configs", "scans", "exposures"}:
            raise ValueError("history")
        configs_raw, scans_raw, hist_raw = (
            history["configs"], history["scans"], history["exposures"])
        if not isinstance(configs_raw, dict) or set(configs_raw.keys()) != set(deployments):
            raise ValueError("configs")
        if not isinstance(scans_raw, dict) or set(scans_raw.keys()) != set(deployments):
            raise ValueError("scans")
        deployment_configs = {}
        for deployment_id, rows in configs_raw.items():
            if not isinstance(rows, list) or not rows:
                raise ValueError("config rows")
            parsed = []
            last_day = -1
            for entry in rows:
                if not isinstance(entry, list) or len(entry) != 3:
                    raise ValueError("config entry")
                day, crit, windows = entry
                if not is_int(day) or day < 0 or day < last_day:
                    raise ValueError("config day")
                if not is_int(crit) or not (1 <= crit <= 5):
                    raise ValueError("config crit")
                if not isinstance(windows, list) or not windows or \
                        any(not is_int(w) or not (0 <= w <= 6) for w in windows) or \
                        len(set(windows)) != len(windows):
                    raise ValueError("config windows")
                parsed.append((day, crit, list(windows)))
                last_day = day
            deployment_configs[deployment_id] = parsed
        deployment_scans = {}
        for deployment_id, rows in scans_raw.items():
            if not isinstance(rows, list):
                raise ValueError("scan rows")
            parsed = []
            last_day = -1
            for entry in rows:
                if not isinstance(entry, list) or len(entry) != 2:
                    raise ValueError("scan entry")
                day, packages_raw = entry
                if not is_int(day) or day < 0 or day < last_day or \
                        not isinstance(packages_raw, list):
                    raise ValueError("scan day")
                packages = {}
                for item in packages_raw:
                    if not isinstance(item, list) or len(item) != 3:
                        raise ValueError("scan package")
                    eco, pkg, ver = item
                    if eco not in ECOSYSTEMS or not is_package(pkg) or \
                            (eco, pkg) in packages or not is_version(eco, ver):
                        raise ValueError("scan package value")
                    packages[(eco, pkg)] = ver
                parsed.append((day, packages))
                last_day = day
            deployment_scans[deployment_id] = parsed
        if not isinstance(hist_raw, list):
            raise ValueError("exposure history")
        exposure_segments = {}
        for row in hist_raw:
            if not isinstance(row, dict) or \
                    set(row.keys()) != {"deployment_id", "advisory_id", "segments"}:
                raise ValueError("exposure history row")
            deployment_id, advisory_id = row["deployment_id"], row["advisory_id"]
            if deployment_id not in deployments or advisory_id not in advisories or \
                    (deployment_id, advisory_id) in exposure_segments:
                raise ValueError("exposure history ref")
            advisory = advisories[advisory_id]
            segments_raw = row["segments"]
            if not isinstance(segments_raw, list) or not segments_raw:
                raise ValueError("segments")
            segments = []
            for seg in segments_raw:
                if not isinstance(seg, dict) or set(seg.keys()) != {
                        "opened_day", "fix_by", "ecosystem", "package",
                        "closed_day", "versions"}:
                    raise ValueError("segment")
                opened, due = seg["opened_day"], seg["fix_by"]
                eco, pkg = seg["ecosystem"], seg["package"]
                closed, versions_raw = seg["closed_day"], seg["versions"]
                if not is_int(opened) or opened < 0 or not is_int(due) or due < 0:
                    raise ValueError("segment days")
                if eco != advisory["ecosystem"] or pkg != advisory["package"]:
                    raise ValueError("segment package")
                if closed is not None and (not is_int(closed) or closed < opened):
                    raise ValueError("segment closed")
                if not isinstance(versions_raw, list) or not versions_raw:
                    raise ValueError("segment versions")
                versions = []
                last_day = -1
                for entry in versions_raw:
                    if not isinstance(entry, list) or len(entry) != 2:
                        raise ValueError("segment version")
                    day, ver = entry
                    if not is_int(day) or day < 0 or day < last_day or \
                            not is_version(eco, ver):
                        raise ValueError("segment version value")
                    versions.append((day, ver))
                    last_day = day
                segments.append({"opened_day": opened, "fix_by": due,
                                 "ecosystem": eco, "package": pkg,
                                 "closed_day": closed,
                                 "versions": versions})
            exposure_segments[(deployment_id, advisory_id)] = segments

        return {"accepted_day": accepted_day, "as_of_floor": as_of_floor,
                "teams": teams, "roles": roles, "token_index": token_index,
                "token_history": token_history, "deployments": deployments,
                "releases": releases, "release_set": release_set,
                "releases_by_package": releases_by_package,
                "release_requires": release_requires,
                "advisories": advisories,
                "advisories_by_package": self._index_advisories(advisories),
                "exposures": exposures,
                "exposures_by_deployment": self._index_exposures(exposures),
                "exposure_segments": exposure_segments,
                "deployment_configs": deployment_configs,
                "deployment_scans": deployment_scans,
                "plans": plans, "idem": idem, "yanks": yanks, "yanked": yanked,
                "freezes": freezes}

    # ---- state transitions ------------------------------------------------------------

    def _do_release(self, ecosystem: str, package: str, version: str, day: int,
                    requires=None) -> None:
        order = version_order(ecosystem, version)
        requires = requires or []
        self.releases.append({"ecosystem": ecosystem, "package": package,
                              "version": version, "day": day,
                              "requires": clone_requires(requires)})
        self.release_set.add((ecosystem, package, order))
        self.releases_by_package.setdefault((ecosystem, package), {})[order] = version
        self.release_requires[(ecosystem, package, order)] = parse_requires(
            requires, ecosystem)
        self.sorted_versions_cache.pop((ecosystem, package), None)
        self.target_cache.clear()

    @staticmethod
    def _open_segment(segment_map: dict, key, ecosystem: str, package: str,
                      version: str, day: int, fix_by: int) -> None:
        segment_map.setdefault(key, []).append({
            "opened_day": day, "fix_by": fix_by, "ecosystem": ecosystem,
            "package": package, "closed_day": None,
            "versions": [(day, version)]})

    @staticmethod
    def _current_segment(segment_map: dict, key):
        for segment in reversed(segment_map.get(key, ())):
            if segment["closed_day"] is None:
                return segment
        return None

    def _close_segment(self, key, day: int) -> None:
        segment = self._current_segment(self.exposure_segments, key)
        if segment is not None:
            segment["closed_day"] = day

    def _touch_segment(self, key, day: int, ecosystem: str, package: str,
                       version: str) -> None:
        segment = self._current_segment(self.exposure_segments, key)
        if segment is None:
            return
        segment["ecosystem"] = ecosystem
        segment["package"] = package
        if not segment["versions"] or segment["versions"][-1][1] != version:
            segment["versions"].append((day, version))

    def _do_yank(self, ecosystem: str, package: str, version: str, day: int) -> None:
        order = version_order(ecosystem, version)
        self.yanks.append({"ecosystem": ecosystem, "package": package,
                           "version": version, "day": day})
        self.yanked.add((ecosystem, package, order))
        self.target_cache.clear()

    def _do_freeze(self, deployment_id: str, start: int, until: int, day: int) -> None:
        self.freezes.setdefault(deployment_id, []).append(
            {"from": start, "until": until, "day": day})

    def _do_advisory(self, mutation: dict, day: int) -> None:
        advisory_id = mutation["advisory_id"]
        eco, package = mutation["ecosystem"], mutation["package"]
        ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                  for r in mutation["ranges"]]
        ranges_p = parse_ranges(ranges, eco)
        advisory = {"advisory_id": advisory_id, "ecosystem": eco, "package": package,
                    "ranges": ranges, "severity": mutation["severity"],
                    "likelihood": mutation["likelihood"], "published_day": day,
                    "exploited_day": None, "_ranges_p": ranges_p}
        self.advisories[advisory_id] = advisory
        self.advisories_by_package.setdefault((eco, package), []).append(advisory_id)
        for deployment_id, deployment in self.deployments.items():
            version = deployment["packages"].get((eco, package))
            if version is None or (deployment_id, advisory_id) in self.exposures:
                continue
            if inside(version_order(eco, version), ranges_p):
                due = fix_by_day(day, advisory["severity"])
                self.exposures[(deployment_id, advisory_id)] = {
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": eco, "package": package, "version": version,
                    "opened_day": day, "fix_by": due}
                self.exposures_by_deployment.setdefault(deployment_id, set()).add(advisory_id)
                self._open_segment(self.exposure_segments,
                                   (deployment_id, advisory_id),
                                   eco, package, version, day, due)

    def _do_exploited(self, advisory_id: str, day: int) -> None:
        self.advisories[advisory_id]["exploited_day"] = day

    def _do_scan(self, deployment_id: str, day: int, packages) -> None:
        deployment = self.deployments[deployment_id]
        new_packages = {(entry[0], entry[1]): entry[2] for entry in packages}
        deployment["packages"] = new_packages
        deployment["last_scan_day"] = day
        self.deployment_scans.setdefault(deployment_id, []).append(
            (day, dict(new_packages)))
        self._recompute_exposures(deployment_id, day)

    def _recompute_exposures(self, deployment_id: str, day: int) -> None:
        deployment = self.deployments[deployment_id]
        matching = {}
        for (eco, package), version in deployment["packages"].items():
            for advisory_id in self.advisories_by_package.get((eco, package), ()):
                advisory = self.advisories[advisory_id]
                order = version_order(eco, version)
                if order is not None and inside(order, advisory["_ranges_p"]):
                    matching[advisory_id] = (eco, package, version)
        held = set(self.exposures_by_deployment.get(deployment_id, set()))
        for advisory_id in list(held):
            if advisory_id not in matching:
                key = (deployment_id, advisory_id)
                self.exposures.pop(key, None)
                self._close_segment(key, day)
                held.discard(advisory_id)
        for advisory_id, (eco, package, version) in matching.items():
            key = (deployment_id, advisory_id)
            exposure = self.exposures.get(key)
            if exposure is not None:
                exposure["version"] = version
                exposure["ecosystem"] = eco
                exposure["package"] = package
                self._touch_segment(key, day, eco, package, version)
            else:
                advisory = self.advisories[advisory_id]
                due = fix_by_day(day, advisory["severity"])
                self.exposures[key] = {
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": eco, "package": package, "version": version,
                    "opened_day": day, "fix_by": due}
                held.add(advisory_id)
                self._open_segment(self.exposure_segments, key,
                                   eco, package, version, day, due)
        self.exposures_by_deployment[deployment_id] = held

    def _do_change(self, deployment_id: str, criticality, windows, day: int) -> None:
        deployment = self.deployments[deployment_id]
        if criticality is not None:
            deployment["criticality"] = criticality
        if windows is not None:
            deployment["windows"] = list(windows)
        self.deployment_configs.setdefault(deployment_id, []).append(
            (day, deployment["criticality"], list(deployment["windows"])))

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
            "upgrades": [{"deployment_id": u["deployment_id"],
                          "ecosystem": u["ecosystem"], "package": u["package"],
                          "version": u["version"]} for u in upgrades]}

    def _apply_mut(self, mutation: dict) -> None:
        kind = mutation["kind"]
        if kind == "release":
            self._do_release(mutation["ecosystem"], mutation["package"],
                             mutation["version"], mutation["day"],
                             mutation.get("requires", []))
        elif kind == "yank":
            self._do_yank(mutation["ecosystem"], mutation["package"],
                          mutation["version"], mutation["day"])
        elif kind == "freeze":
            self._do_freeze(mutation["deployment_id"], mutation["from"],
                            mutation["until"], mutation["day"])
        elif kind == "advisory":
            self._do_advisory(mutation, mutation["day"])
        elif kind == "exploited":
            self._do_exploited(mutation["advisory_id"], mutation["day"])
        elif kind == "scan":
            self._do_scan(mutation["deployment_id"], mutation["day"], mutation["packages"])
        elif kind == "change":
            self._do_change(mutation["deployment_id"], mutation.get("criticality"),
                            mutation.get("windows"), mutation["day"])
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
        return {"advisory_id": advisory["advisory_id"],
                "ecosystem": advisory["ecosystem"], "package": advisory["package"],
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
                "packages": [{"ecosystem": eco, "package": pkg, "version": ver}
                             for (eco, pkg), ver in sorted(deployment["packages"].items())],
                "last_scan_day": deployment["last_scan_day"]}

    def _deployment_view_at(self, deployment: dict, as_of: int) -> dict:
        deployment_id = deployment["deployment_id"]
        criticality, windows = self._config_at(deployment_id, as_of)
        packages, last_scan = self._scan_at(deployment_id, as_of)
        return {"deployment_id": deployment_id,
                "team_id": deployment["team_id"],
                "criticality": criticality,
                "windows": windows,
                "packages": [{"ecosystem": eco, "package": pkg, "version": ver}
                             for (eco, pkg), ver in sorted(packages.items())],
                "last_scan_day": last_scan}

    def _exposure_view(self, exposure: dict, as_of=None, via_map=None,
                       packages=None) -> dict:
        advisory = self.advisories[exposure["advisory_id"]]
        if as_of is None:
            exploited = advisory["exploited_day"] is not None
            overdue = self.accepted_day > exposure["fix_by"]
        else:
            exploited = advisory["exploited_day"] is not None and \
                advisory["exploited_day"] <= as_of
            overdue = as_of > exposure["fix_by"]
        if via_map is None:
            if packages is None:
                packages = self.deployments[exposure["deployment_id"]]["packages"]
            via_map = self._via_map(packages)
        return {"deployment_id": exposure["deployment_id"],
                "advisory_id": exposure["advisory_id"],
                "ecosystem": exposure["ecosystem"], "package": exposure["package"],
                "version": exposure["version"],
                "via": list(via_map.get((exposure["ecosystem"],
                                         exposure["package"]), [])),
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": exploited, "overdue": overdue}

    def _config_at(self, deployment_id: str, day: int):
        for entry in reversed(self.deployment_configs.get(deployment_id, ())):
            if entry[0] <= day:
                return entry[1], list(entry[2])
        deployment = self.deployments[deployment_id]
        return deployment["criticality"], list(deployment["windows"])

    def _scan_at(self, deployment_id: str, day: int):
        for entry in reversed(self.deployment_scans.get(deployment_id, ())):
            if entry[0] <= day:
                return entry[1], entry[0]
        return {}, None

    def _exposures_at(self, as_of: int) -> list:
        rows = []
        for key, segments in self.exposure_segments.items():
            deployment_id, advisory_id = key
            if advisory_id not in self.advisories:
                continue
            for segment in segments:
                opened_day = segment["opened_day"]
                closed_day = segment["closed_day"]
                if opened_day > as_of or \
                        (closed_day is not None and closed_day <= as_of):
                    continue
                version = None
                for day, ver in reversed(segment["versions"]):
                    if day <= as_of:
                        version = ver
                        break
                if version is None:
                    continue
                rows.append({"deployment_id": deployment_id,
                             "advisory_id": advisory_id,
                             "ecosystem": segment["ecosystem"],
                             "package": segment["package"],
                             "version": version,
                             "opened_day": opened_day,
                             "fix_by": segment["fix_by"]})
        return rows

    def _compute_tops(self, packages: dict) -> dict:
        edges = {}
        for (eco, package), version in packages.items():
            order = version_order(eco, version)
            reqs = self.release_requires.get((eco, package, order), ())
            edges[(eco, package)] = [(eco, target) for target, _intro, _fixed in reqs
                                     if (eco, target) in packages]
        required = set()
        for targets in edges.values():
            required.update(targets)
        via = {key: [] for key in packages}
        for top in sorted(set(packages.keys()) - required):
            name = top[1]
            seen = set()
            stack = [top]
            while stack:
                key = stack.pop()
                if key in seen:
                    continue
                seen.add(key)
                via.setdefault(key, []).append(name)
                stack.extend(edges.get(key, ()))
        for key in via:
            via[key] = sorted(via[key])
        return via

    def _via_map(self, packages: dict) -> dict:
        fingerprint = tuple(sorted(packages.items()))
        cached = self.via_cache.get(fingerprint)
        if cached is None:
            cached = self._compute_tops(packages)
            if len(self.via_cache) > 2000:
                self.via_cache.clear()
            self.via_cache[fingerprint] = cached
        return cached

    def _sorted_releases(self, key):
        versions = self.sorted_versions_cache.get(key)
        if versions is None:
            released = self.releases_by_package.get(key, {})
            versions = sorted((order, text) for order, text in released.items())
            self.sorted_versions_cache[key] = versions
        return versions

    def _closing_targets(self, key, running_text: str, advisory: dict) -> list:
        cache_key = (key, running_text, advisory["advisory_id"])
        cached = self.target_cache.get(cache_key)
        if cached is not None:
            return cached
        eco = key[0]
        running = version_order(eco, running_text)
        targets = []
        if running is not None:
            ranges_p = advisory["_ranges_p"]
            for order, text in self._sorted_releases(key):
                if order <= running:
                    continue
                if (eco, key[1], order) in self.yanked:
                    continue
                if inside(order, ranges_p):
                    continue
                targets.append((text, order))
        self.target_cache[cache_key] = targets
        return targets

    def _weight(self, deployment_id: str, advisory: dict, exposure: dict, day: int) -> int:
        weight = self.deployments[deployment_id]["criticality"] * advisory["severity"]
        exploited_day = advisory["exploited_day"]
        if exploited_day is not None and exploited_day <= day:
            weight *= 10
        if day > exposure["fix_by"]:
            weight *= 5
        return weight

    def _frozen_on(self, deployment_id: str, day: int) -> bool:
        return any(row["from"] <= day <= row["until"]
                   for row in self.freezes.get(deployment_id, ()))

    def _requirements_hold(self, deployment_id: str, eco: str, upgrades: dict) -> bool:
        final = {}
        for (package_eco, package), version in self.deployments[
                deployment_id]["packages"].items():
            if package_eco == eco:
                final[package] = version_order(eco, version)
        final.update(upgrades)
        for package in upgrades:
            for target, introduced, fixed in self.release_requires.get(
                    (eco, package, final[package]), ()):
                target_order = final.get(target)
                if target_order is None or \
                        not range_holds(target_order, introduced, fixed):
                    return False
        upgraded = set(upgrades)
        for other, other_order in final.items():
            for target, introduced, fixed in self.release_requires.get(
                    (eco, other, other_order), ()):
                if target in upgraded:
                    target_order = final.get(target)
                    if target_order is None or \
                            not range_holds(target_order, introduced, fixed):
                        return False
        return True

    def _build_plan(self, day: int, slots: int) -> list:
        weekday = day % 7
        candidates = []
        for (deployment_id, advisory_id), exposure in self.exposures.items():
            deployment = self.deployments[deployment_id]
            if weekday not in deployment["windows"] or self._frozen_on(deployment_id, day):
                continue
            advisory = self.advisories[advisory_id]
            key = (advisory["ecosystem"], advisory["package"])
            targets = self._closing_targets(key, exposure["version"], advisory)
            if not targets:
                continue
            weight = self._weight(deployment_id, advisory, exposure, day)
            candidates.append((-weight, deployment_id, advisory_id, key, targets))
        candidates.sort(key=lambda row: (row[0], row[1], row[2]))

        state = {"by_dep": {}, "groups": set(), "plain_count": 0, "upgrades": []}

        def slots_used():
            return state["plain_count"] + len(state["groups"])

        def slot_cost(eco, package, order):
            if eco == "plain":
                return 1
            return 0 if (eco, package, order) in state["groups"] else 1

        def add_upgrade(deployment_id, eco, package, text, order):
            state["by_dep"].setdefault(deployment_id, {})[(eco, package)] = (text, order)
            state["upgrades"].append({"deployment_id": deployment_id, "ecosystem": eco,
                                      "package": package, "version": text})
            if eco == "plain":
                state["plain_count"] += 1
            else:
                state["groups"].add((eco, package, order))

        def can_add_single(deployment_id, eco, package, order):
            dep_plan = state["by_dep"].get(deployment_id, {})
            if (eco, package) in dep_plan:
                return False
            if slots_used() + slot_cost(eco, package, order) > slots:
                return False
            combined = {pkg: porder for (e, pkg), (_text, porder) in dep_plan.items()
                        if e == eco}
            combined[package] = order
            return self._requirements_hold(deployment_id, eco, combined)

        def walk():
            added = False
            for _neg_weight, deployment_id, _advisory_id, key, targets in candidates:
                eco, package = key
                if (eco, package) in state["by_dep"].get(deployment_id, {}):
                    continue
                for text, order in targets:
                    if can_add_single(deployment_id, eco, package, order):
                        add_upgrade(deployment_id, eco, package, text, order)
                        added = True
                        break
            return added

        def find_bundle(deployment_id, key, targets):
            eco, target_package = key
            deployment = self.deployments[deployment_id]
            dep_plan = state["by_dep"].get(deployment_id, {})
            run = {}
            for (entry_eco, package), version in deployment["packages"].items():
                if entry_eco == eco:
                    run[package] = version_order(eco, version)
            if target_package not in run or (eco, target_package) in dep_plan:
                return None
            fixed = {pkg: pair for (e, pkg), pair in dep_plan.items() if e == eco}
            remaining = slots - slots_used()
            if remaining < 0:
                return None
            if not any(slot_cost(eco, target_package, order) <= remaining
                       for _text, order in targets):
                return None
            domain_cache = {}

            def domain(package):
                cached = domain_cache.get(package)
                if cached is not None:
                    return cached
                current = run.get(package)
                if current is None:
                    out = []
                elif package == target_package:
                    out = list(targets)
                else:
                    out = [(text, order)
                           for order, text in self._sorted_releases((eco, package))
                           if order > current and (eco, package, order) not in self.yanked]
                domain_cache[package] = out
                return out

            def added_cost(chosen):
                cost = 0
                for package, (_text, order) in chosen.items():
                    if package in fixed:
                        continue
                    cost += slot_cost(eco, package, order)
                return cost

            def evaluate(chosen):
                final = {package: (chosen[package][1] if package in chosen
                                   else run[package]) for package in run}
                forced = set()
                for package in chosen:
                    for target, introduced, fixed_order in self.release_requires.get(
                            (eco, package, chosen[package][1]), ()):
                        if target not in run:
                            return None
                        if not range_holds(final[target], introduced, fixed_order):
                            if target in chosen:
                                return None
                            forced.add(target)
                for other in run:
                    other_order = final[other]
                    for target, introduced, fixed_order in self.release_requires.get(
                            (eco, other, other_order), ()):
                        if target in chosen and \
                                not range_holds(final[target], introduced, fixed_order):
                            if other in chosen:
                                return None
                            forced.add(other)
                return forced

            max_new = len(run) - len(fixed)

            def try_limit(limit):
                seen = set()

                def dfs(chosen):
                    state_key = frozenset((package, chosen[package][1])
                                          for package in chosen)
                    if state_key in seen:
                        return None
                    seen.add(state_key)
                    if added_cost(chosen) > remaining:
                        return None
                    forced = evaluate(chosen)
                    if forced is None:
                        return None
                    if not forced:
                        return chosen
                    if len(chosen) - len(fixed) + len(forced) > limit:
                        return None
                    best = None
                    best_size = None
                    for package in forced:
                        choices = domain(package)
                        if not choices:
                            return None
                        if best is None or len(choices) < best_size or \
                                (len(choices) == best_size and package < best):
                            best = package
                            best_size = len(choices)
                    for text, order in domain(best):
                        next_chosen = dict(chosen)
                        next_chosen[best] = (text, order)
                        if added_cost(next_chosen) > remaining:
                            continue
                        result = dfs(next_chosen)
                        if result is not None:
                            return result
                    return None

                for text, order in targets:
                    if slot_cost(eco, target_package, order) > remaining:
                        continue
                    chosen = dict(fixed)
                    chosen[target_package] = (text, order)
                    result = dfs(chosen)
                    if result is not None:
                        return result
                return None

            for limit in range(1, max_new + 1):
                found = try_limit(limit)
                if found is not None:
                    return [(package, found[package][0], found[package][1])
                            for package in sorted(found) if package not in fixed]
            return None

        while True:
            if walk():
                continue
            found = False
            for _neg_weight, deployment_id, _advisory_id, key, targets in candidates:
                eco, package = key
                if (eco, package) in state["by_dep"].get(deployment_id, {}):
                    continue
                bundle = find_bundle(deployment_id, key, targets)
                if bundle:
                    for bundle_package, text, order in bundle:
                        add_upgrade(deployment_id, eco, bundle_package, text, order)
                    found = True
                    break
            if not found:
                break
        return state["upgrades"]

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
        keys = set(data.keys())
        if not {"package", "version", "day"} <= keys or \
                keys - {"package", "version", "day", "ecosystem", "requires"}:
            raise ApiError(422, "validation_failed")
        ecosystem = data.get("ecosystem", "plain")
        package, version, day = data["package"], data["version"], data["day"]
        if ecosystem not in ECOSYSTEMS or not is_package(package) or \
                not is_version(ecosystem, version) or not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        requires = check_requires(data.get("requires", []), ecosystem, package)
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        order = version_order(ecosystem, version)
        if (ecosystem, package, order) in self.release_set:
            return self._refuse_at(context, path, 409, "already_released")
        mutation = {"kind": "release", "ecosystem": ecosystem, "package": package,
                    "version": version, "day": day, "requires": requires}
        response = {"release": {"ecosystem": ecosystem, "package": package,
                                "version": version, "day": day,
                                "requires": clone_requires(requires)}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 201, response)

    def _post_advisories(self, caller, path, headers, raw):
        if caller != ("role", "feed"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        wanted = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
        keys = set(data.keys())
        if not wanted <= keys or keys - wanted - {"ecosystem"}:
            raise ApiError(422, "validation_failed")
        ecosystem = data.get("ecosystem", "plain")
        advisory_id, package = data["advisory_id"], data["package"]
        if ecosystem not in ECOSYSTEMS or not is_id(advisory_id) or not is_package(package):
            raise ApiError(422, "validation_failed")
        ranges = check_ranges(data["ranges"], ecosystem)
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
        mutation = {"kind": "advisory", "advisory_id": advisory_id,
                    "ecosystem": ecosystem, "package": package,
                    "ranges": ranges, "severity": severity, "likelihood": likelihood,
                    "day": day}
        response = {"advisory": {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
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
            if not isinstance(entry, dict) or \
                    not {"package", "version"} <= set(entry.keys()) or \
                    set(entry.keys()) - {"package", "version", "ecosystem"}:
                raise ApiError(422, "validation_failed")
            ecosystem = entry.get("ecosystem", "plain")
            package, version = entry["package"], entry["version"]
            key = (ecosystem, package)
            if ecosystem not in ECOSYSTEMS or not is_package(package) or \
                    not is_version(ecosystem, version) or key in seen:
                raise ApiError(422, "validation_failed")
            seen.add(key)
            packages.append({"ecosystem": ecosystem, "package": package, "version": version})
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        for entry in packages:
            if (entry["ecosystem"], entry["package"],
                    version_order(entry["ecosystem"], entry["version"])) not in self.release_set:
                return self._refuse_at(context, path, 409, "unknown_release")
        mutation = {"kind": "scan", "deployment_id": deployment_id, "day": day,
                    "packages": [[e["ecosystem"], e["package"], e["version"]]
                                 for e in packages]}
        view = self._deployment_view(deployment)
        view["packages"] = sorted(
            [{"ecosystem": e["ecosystem"], "package": e["package"], "version": e["version"]}
             for e in packages],
            key=lambda e: (e["ecosystem"], e["package"]))
        view["last_scan_day"] = day
        response = {"deployment": view}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _query_as_of(self, params: dict):
        if "as_of" not in params:
            return None
        raw = params["as_of"]
        if not isinstance(raw, str) or DIGITS_RE.fullmatch(raw) is None:
            raise ApiError(422, "validation_failed")
        value = int(raw)
        if value < self.as_of_floor or value > self.accepted_day:
            raise ApiError(422, "validation_failed")
        return value

    def _get_deployment(self, caller, deployment_id, query):
        if not (caller == ("role", "ops") or caller[0] == "team"):
            raise ApiError(403, "forbidden")
        deployment = self.deployments.get(deployment_id)
        if deployment is None:
            raise ApiError(404, "not_found")
        if caller[0] == "team" and deployment["team_id"] != caller[1]:
            raise ApiError(404, "not_found")
        params = {}
        for key, value in query:
            if key not in params:
                params[key] = value
        as_of = self._query_as_of(params)
        if as_of is None:
            return 200, {"deployment": self._deployment_view(deployment)}
        return 200, {"deployment": self._deployment_view_at(deployment, as_of)}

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
        as_of = self._query_as_of(params)
        ecosystem_filter = None
        if "ecosystem" in params:
            ecosystem_filter = params["ecosystem"]
            if ecosystem_filter not in ECOSYSTEMS:
                raise ApiError(422, "validation_failed")
        deployment_filter = None
        if "deployment_id" in params:
            deployment_filter = params["deployment_id"]
            if not is_id(deployment_filter):
                raise ApiError(422, "validation_failed")
            deployment = self.deployments.get(deployment_filter)
            if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        if as_of is None:
            source = [(key[0], key[1], exposure)
                      for key, exposure in self.exposures.items()]
        else:
            source = [(row["deployment_id"], row["advisory_id"], row)
                      for row in self._exposures_at(as_of)]
        rows = []
        for deployment_id, advisory_id, exposure in source:
            if caller[0] == "team":
                deployment = self.deployments.get(deployment_id)
                if deployment is None or deployment["team_id"] != caller[1]:
                    continue
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            if ecosystem_filter is not None and exposure["ecosystem"] != ecosystem_filter:
                continue
            if after is not None and not ((deployment_id, advisory_id) > after):
                continue
            rows.append((deployment_id, advisory_id, exposure))
        rows.sort(key=lambda row: (row[0], row[1]))
        page = rows[:limit]
        has_more = len(rows) > limit
        via_by_deployment = {}
        views = []
        for deployment_id, _advisory_id, exposure in page:
            via_map = via_by_deployment.get(deployment_id)
            if via_map is None:
                if as_of is None:
                    packages = self.deployments[deployment_id]["packages"]
                else:
                    packages, _last = self._scan_at(deployment_id, as_of)
                via_map = self._via_map(packages)
                via_by_deployment[deployment_id] = via_map
            views.append(self._exposure_view(exposure, as_of=as_of, via_map=via_map))
        return 200, {"exposures": views, "has_more": has_more}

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

    def _post_yanks(self, caller, path, headers, raw):
        if caller != ("role", "feed"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        keys = set(data.keys())
        if not {"package", "version", "day"} <= keys or \
                keys - {"package", "version", "day", "ecosystem"}:
            raise ApiError(422, "validation_failed")
        ecosystem = data.get("ecosystem", "plain")
        package, version, day = data["package"], data["version"], data["day"]
        if ecosystem not in ECOSYSTEMS or not is_package(package) or \
                not is_version(ecosystem, version) or not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        order = version_order(ecosystem, version)
        key3 = (ecosystem, package, order)
        if key3 not in self.release_set:
            return self._refuse_at(context, path, 409, "unknown_release")
        if key3 in self.yanked:
            return self._refuse_at(context, path, 409, "already_yanked")
        released_text = self.releases_by_package[(ecosystem, package)][order]
        mutation = {"kind": "yank", "ecosystem": ecosystem, "package": package,
                    "version": released_text, "day": day}
        response = {"yank": {"ecosystem": ecosystem, "package": package,
                             "version": released_text, "day": day}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 200, response)

    def _post_freezes(self, caller, path, headers, raw):
        if not (caller == ("role", "ops") or caller[0] == "team"):
            raise ApiError(403, "forbidden")
        data = parse_body(raw)
        if set(data.keys()) != {"deployment_id", "from", "until", "day"}:
            raise ApiError(422, "validation_failed")
        deployment_id = data["deployment_id"]
        start, until, day = data["from"], data["until"], data["day"]
        if not is_id(deployment_id) or not is_int(start) or not is_int(until) or \
                not is_int(day) or day < 0:
            raise ApiError(422, "validation_failed")
        if start < day or until < start:
            raise ApiError(422, "validation_failed")
        context, replay = self._start(caller, path, headers, data, day)
        if replay is not None:
            return replay
        if day < self.accepted_day:
            return self._refuse_at(context, path, 409, "stale_time")
        deployment = self.deployments.get(deployment_id)
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            return self._refuse_at(context, path, 404, "not_found")
        mutation = {"kind": "freeze", "deployment_id": deployment_id,
                    "from": start, "until": until, "day": day}
        response = {"freeze": {"deployment_id": deployment_id, "from": start,
                               "until": until, "day": day}}
        scope, key, canon = context
        return self._commit_request(mutation, scope, key, path, canon, 201, response)

    def _get_summary(self, caller, query):
        if caller != ("role", "ops"):
            raise ApiError(403, "forbidden")
        params = {}
        for key, value in query:
            if key not in params:
                params[key] = value
        as_of = self._query_as_of(params)
        if as_of is None:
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
        day = as_of
        rows = self._exposures_at(day)
        overdue = 0
        exploited = 0
        risk = 0
        criticalities = {}
        for exposure in rows:
            advisory = self.advisories[exposure["advisory_id"]]
            deployment_id = exposure["deployment_id"]
            criticality = criticalities.get(deployment_id)
            if criticality is None:
                criticality = self._config_at(deployment_id, day)[0]
                criticalities[deployment_id] = criticality
            is_overdue = day > exposure["fix_by"]
            if is_overdue:
                overdue += 1
            is_exploited = advisory["exploited_day"] is not None and \
                advisory["exploited_day"] <= day
            if is_exploited:
                exploited += 1
            weight = criticality * advisory["severity"]
            if is_exploited:
                weight *= 10
            if is_overdue:
                weight *= 5
            risk += weight
        return 200, {"day": day, "open_exposures": len(rows),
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
        if method == "POST" and segments == ["yanks"]:
            return "yanks"
        if method == "POST" and segments == ["freezes"]:
            return "freezes"
        return None

    def _process(self, method: str, path: str, query, headers, raw: bytes):
        segments = [unquote(part) for part in path.strip("/").split("/")] if path != "/" else []
        if method == "GET" and segments == ["health"]:
            return 200, {"status": "ok"}
        if method == "GET" and segments == ["dashboard"]:
            return 200, HtmlBody(DASHBOARD_HTML)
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
            return self._get_deployment(caller, segments[1], query)
        if route == "changes":
            return self._post_changes(caller, segments[1], path, headers, raw)
        if route == "exposures":
            return self._get_exposures(caller, query)
        if route == "plans":
            return self._post_plans(caller, path, headers, raw)
        if route == "summary":
            return self._get_summary(caller, query)
        if route == "yanks":
            return self._post_yanks(caller, path, headers, raw)
        if route == "freezes":
            return self._post_freezes(caller, path, headers, raw)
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
        if isinstance(body, HtmlBody):
            payload = body.encode("utf-8")
            content_type = "text/html; charset=utf-8"
        elif body is None:
            payload = b""
            content_type = ""
        else:
            payload = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", content_type)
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
    print(f"exposure stage-3 listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
