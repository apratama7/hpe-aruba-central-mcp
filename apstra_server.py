"""
Apstra MCP Server
=================

MCP server for Juniper Apstra (HPE Juniper Networking Apstra) data center fabrics, built on the Apstra REST API
(endpoints as used by Juniper's official SDK, aos-sdk-api).

- Read  : blueprints, deploy / staging state, build errors, anomalies, staged diff, graph queries (QE),
          Time Voyager revisions, and a generic GET for other read endpoints.
- Write : Apstra's own change model, with guardrails on top:
            stage   -> changes go to the STAGED blueprint (nothing reaches the network)
            deploy  -> commit the staged version to the fabric, then compare anomalies with the baseline
            revert  -> discard uncommitted staged changes
            rollback-> stage an older revision (Time Voyager); deploy it afterwards
          Each of these is a plan that a person approves outside the chat (guardrails.py), and the server
          checks that the blueprint has not changed since the plan was built.
- Guard : writes need APSTRA_WRITE_ENABLED=1, a pinned blueprint (APSTRA_ALLOWED_BLUEPRINTS), an approval the
          model cannot give itself, and unchanged staging / deployed versions at apply time.
- Mode  : APSTRA_MOCK=1 for testing without an Apstra server (in-memory blueprint).

Environment variables:
  APSTRA_URL                 e.g. https://apstra.example.local
  APSTRA_USERNAME / APSTRA_PASSWORD
  APSTRA_VERIFY_SSL          "1" (default) verifies the server certificate; "0" for a lab with a self-signed cert
  APSTRA_CA_BUNDLE           optional PEM file with the CA that signed the Apstra certificate
  APSTRA_MOCK                optional, "1" for mock mode
  APSTRA_WRITE_ENABLED       optional, "1" enables apstra_apply (default: off, read-only)
  APSTRA_ALLOWED_BLUEPRINTS  blueprint id(s) this server may change (comma-separated); required to write
  APSTRA_APPROVAL_MODE       auto (default) | elicit | file | chat  (chat = lab/demo only)
  APSTRA_STATE_DIR           optional, default ~/.apstra-mcp (plans for approve.py, approvals, audit log)
  APSTRA_PLAN_TTL_MINUTES    optional, default 60
  APSTRA_DEPLOY_TIMEOUT      optional, seconds to wait for a deploy, default 300
  APSTRA_POSTCHECK_SECONDS   optional, seconds to wait before the anomaly check after a deploy, default 30
"""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlparse

import anyio
import httpx

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import Context
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

import guardrails

URL = os.environ.get("APSTRA_URL", "").strip().rstrip("/")
USERNAME = os.environ.get("APSTRA_USERNAME", "")
PASSWORD = os.environ.get("APSTRA_PASSWORD", "")
VERIFY_SSL = os.environ.get("APSTRA_VERIFY_SSL", "1").strip().lower() not in ("0", "false", "no", "off")
CA_BUNDLE = os.environ.get("APSTRA_CA_BUNDLE", "").strip()
MOCK = os.environ.get("APSTRA_MOCK", "").lower() in ("1", "true", "yes")
WRITE_ENABLED = os.environ.get("APSTRA_WRITE_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")
ALLOWED_BLUEPRINTS = {b.strip() for b in os.environ.get("APSTRA_ALLOWED_BLUEPRINTS", "").split(",") if b.strip()}
STATE_DIR = Path(os.environ.get("APSTRA_STATE_DIR", Path.home() / ".apstra-mcp"))
PLAN_TTL = int(os.environ.get("APSTRA_PLAN_TTL_MINUTES", "60")) * 60
DEPLOY_TIMEOUT = int(os.environ.get("APSTRA_DEPLOY_TIMEOUT", "300"))
POSTCHECK_SECONDS = int(os.environ.get("APSTRA_POSTCHECK_SECONDS", "30"))
MAX_OUTPUT = 60_000  # characters of JSON returned to the model per call
ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
SECRET_KEY_RE = re.compile(r"pass|secret|token|psk|private.?key|^key$", re.I)
# Blueprint sub-paths a stage plan may not call: they are separate, approved operations or not changes at all.
STAGE_DENY = {"deploy", "revert", "rollback", "lock-blueprint", "unlock-blueprint", "qe", "ql-readonly",
              "ql", "cypher", "commit-check"}
# Path prefixes the generic GET may read.
GET_ALLOWED = ("/api/blueprints", "/api/design/", "/api/resources/", "/api/systems", "/api/version",
               "/api/property-sets", "/api/telemetry-service-registry", "/api/device-profiles")

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)
PLAN_TOOL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)
WRITE_TOOL = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)


def log(msg: str) -> None:
    # stdout carries the MCP protocol (stdio), so logs go to stderr.
    print(f"[apstra-mcp] {msg}", file=sys.stderr, flush=True)


def redact(obj: Any, key: str = "") -> Any:
    """Hide secret values in output sent to the chat and in the audit log."""
    if isinstance(obj, dict):
        return {k: redact(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    if key and SECRET_KEY_RE.search(key) and isinstance(obj, str) and obj:
        return f"<redacted, {len(obj)} chars>"
    return obj


GUARD = guardrails.Guard(product="Apstra", state_dir=STATE_DIR, plan_prefix="A",
                         mode=guardrails.approval_mode(os.environ.get("APSTRA_APPROVAL_MODE"), log),
                         plan_ttl=PLAN_TTL, redact=redact, log=log)

mcp = FastMCP(
    "apstra",
    instructions=(
        "Access to Juniper Apstra data center fabrics. Start with apstra_whoami and apstra_list_blueprints, then "
        "apstra_blueprint_status for the staging / deployed state of a blueprint. Read objects with "
        "apstra_api_get and apstra_graph_query before changing them, to learn their JSON. "
        "CHANGES follow Apstra's own model and are always plans first: apstra_stage_plan (edits the STAGED "
        "blueprint only), apstra_deploy_plan (commit to the fabric), apstra_revert_plan (discard staged "
        "changes), apstra_rollback_plan (stage an older revision with Time Voyager). Show each plan to the user, "
        "then call apstra_apply. The server asks the user to approve the plan OUTSIDE the chat (approval prompt "
        "or approve.py) and re-checks the blueprint; NOT_APPROVED, STALE or a refusal is final for that call: "
        "report it and never work around it. After a deploy, report the anomaly comparison; if new anomalies "
        "appeared, offer a rollback plan to the previous revision. Never show passwords or secrets."
    ),
)


class ApstraError(Exception):
    pass


def seg(value: Any) -> str:
    return quote(str(value), safe="")


def _ssl_verify() -> Any:
    if CA_BUNDLE:
        return ssl.create_default_context(cafile=CA_BUNDLE)
    if not VERIFY_SSL:
        return False
    try:
        import truststore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return True


class ApstraClient:
    def __init__(self) -> None:
        self._token: str | None = None
        self._http = httpx.Client(timeout=httpx.Timeout(60.0, connect=10.0), verify=_ssl_verify())

    def _login(self) -> None:
        missing = [n for n, v in (("APSTRA_URL", URL), ("APSTRA_USERNAME", USERNAME),
                                   ("APSTRA_PASSWORD", PASSWORD)) if not v]
        if missing:
            raise ApstraError("Environment variables not set: " + ", ".join(missing)
                              + ". Set them in the MCP client config, or use APSTRA_MOCK=1 for testing.")
        r = self._http.post(URL + "/api/aaa/login", json={"username": USERNAME, "password": PASSWORD})
        if r.status_code not in (200, 201):
            raise ApstraError(f"Login to Apstra failed ({r.status_code}): {r.text[:200]}")
        self._token = r.json()["token"]
        log("Logged in to Apstra")

    def request(self, method: str, path: str, params: dict | None = None, body: Any = None) -> Any:
        if not self._token:
            self._login()
        r = None
        for attempt in (1, 2):
            r = self._http.request(method, URL + path, params=params or None,
                                   json=body if body is not None else None,
                                   headers={"AuthToken": self._token or "", "Accept": "application/json"})
            if r.status_code == 401 and attempt == 1:
                self._login()
                continue
            break
        assert r is not None
        if r.status_code >= 400:
            raise ApstraError(f"{method} {path} -> {r.status_code}: {r.text[:600]}")
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {"text": r.text[:4000]}


# --- Mock Apstra (APSTRA_MOCK=1): one in-memory blueprint with staging, deploy, anomalies and revisions ---


class MockApstra:
    BP = "bp-mock-dc1"

    def __init__(self) -> None:
        self.lock = threading.Lock()
        vn = {"id": "vn-100", "label": "VN-WEB", "vn_type": "vxlan", "vn_id": "10100"}
        self.staged: dict[str, dict] = {"vn-100": vn}
        self.deployed: dict[str, dict] = {"vn-100": dict(vn)}
        self.staging_version = 7
        self.deployed_version = 7
        self.anomalies: list[dict] = []
        self.revisions: list[dict] = [{"revision_id": "5", "version": 5, "description": "initial"},
                                      {"revision_id": "7", "version": 7, "description": "VN-WEB"}]
        self.snapshots: dict[str, dict] = {"5": {}, "7": {"vn-100": dict(vn)}}
        self.counter = 200

    def _changed(self) -> None:
        self.staging_version += 1

    def request(self, method: str, path: str, params: dict | None = None, body: Any = None) -> Any:
        with self.lock:
            return self._request(method, path.rstrip("/"), body)

    def _request(self, method: str, path: str, body: Any) -> Any:
        if path == "/api/version":
            return {"version": "6.1.0-mock", "major": "6", "minor": "1"}
        if path == "/api/blueprints" and method == "GET":
            return {"items": [{"id": self.BP, "label": "dc1", "design": "two_stage_l3clos", "status": "deployed"}]}
        prefix = f"/api/blueprints/{self.BP}"
        if not path.startswith(prefix):
            raise ApstraError(f"{method} {path} -> 404: blueprint not found")
        rel = path[len(prefix):].lstrip("/")
        if rel == "diff-status":
            return {"status": "succeeded", "staging_version": self.staging_version,
                    "deployed_version": self.deployed_version}
        if rel == "deploy" and method == "GET":
            return {"state": "success", "version": self.deployed_version}
        if rel == "deploy" and method == "PUT":
            if body.get("version") != self.staging_version:
                raise ApstraError(f"PUT {path} -> 422: version mismatch")
            self.deployed = json.loads(json.dumps(self.staged))
            self.deployed_version = self.staging_version
            rid = str(self.deployed_version)
            self.revisions.append({"revision_id": rid, "version": self.deployed_version,
                                   "description": body.get("description", "")})
            self.snapshots[rid] = json.loads(json.dumps(self.deployed))
            if "__mock_anomaly__" in str(body.get("description", "")):
                self.anomalies.append({"id": "an-1", "anomaly_type": "bgp", "severity": "critical",
                                       "identity": {"system_id": "leaf1", "destination_ip": "10.0.0.1"}})
            return {}
        if rel == "errors":
            bad = [v for v in self.staged.values() if v.get("__mock_build_error__")]
            return {"nodes": {v["id"]: ["mock build error"] for v in bad}, "relationships": {},
                    "errors_count": len(bad), "warnings_count": 0}
        if rel == "anomalies":
            return {"items": list(self.anomalies), "count": len(self.anomalies)}
        if rel == "diff":
            added = [k for k in self.staged if k not in self.deployed]
            removed = [k for k in self.deployed if k not in self.staged]
            changed = [k for k in self.staged if k in self.deployed and self.staged[k] != self.deployed[k]]
            return {"added": added, "removed": removed, "changed": changed}
        if rel == "revert" and method == "POST":
            self.staged = json.loads(json.dumps(self.deployed))
            self.staging_version = self.deployed_version
            return {}
        if rel == "revisions":
            return {"items": list(self.revisions)}
        if rel == "rollback" and method == "POST":
            rid = str(body.get("revision_id"))
            if rid not in self.snapshots:
                raise ApstraError(f"POST {path} -> 404: revision {rid} not found")
            self.staged = json.loads(json.dumps(self.snapshots[rid]))
            self._changed()
            self.anomalies = []
            return {}
        if rel == "qe" and method == "POST":
            return {"items": [{"vn": v} for v in self.staged.values()], "count": len(self.staged)}
        if rel == "virtual-networks":
            if method == "GET":
                return {"virtual_networks": dict(self.staged)}
            if method == "POST":
                if isinstance(body, dict) and body.get("__mock_fail__"):
                    raise ApstraError(f"POST {path} -> 422: mock failure")
                self.counter += 1
                vid = f"vn-{self.counter}"
                self.staged[vid] = {"id": vid, **(body or {})}
                self._changed()
                return {"id": vid}
        m = re.fullmatch(r"virtual-networks/([^/]+)", rel)
        if m:
            vid = m.group(1)
            if vid not in self.staged:
                raise ApstraError(f"{method} {path} -> 404: not found")
            if method == "GET":
                return dict(self.staged[vid])
            if method in ("PUT", "PATCH"):
                self.staged[vid] = ({"id": vid, **body} if method == "PUT" else {**self.staged[vid], **body})
                self._changed()
                return {}
            if method == "DELETE":
                self.staged.pop(vid)
                self._changed()
                return {}
        if method == "GET" and rel == "":
            return {"id": self.BP, "label": "dc1", "version": self.staging_version}
        raise ApstraError(f"{method} {path} -> 404: not available in mock mode")


_client: Any = None
_client_lock = threading.Lock()


def client() -> Any:
    global _client
    with _client_lock:
        if _client is None:
            _client = MockApstra() if MOCK else ApstraClient()
        return _client


def api(method: str, path: str, params: dict | None = None, body: Any = None) -> Any:
    return client().request(method, path, params, body)


def _out(obj: Any) -> str:
    text = json.dumps(redact(obj), ensure_ascii=False, default=str)
    if len(text) > MAX_OUTPUT:
        return json.dumps({"truncated": True, "chars": len(text),
                           "hint": "Narrow the request (filters, a graph query, or one object).",
                           "partial": text[:MAX_OUTPUT]}, ensure_ascii=False)
    return text


def _err(e: Exception) -> str:
    return json.dumps({"error": str(e)}, ensure_ascii=False)


# --- blueprint helpers -------------------------------------------------------------------------------------


def _blueprints() -> list[dict]:
    data = api("GET", "/api/blueprints")
    return data.get("items", []) if isinstance(data, dict) else []


def _resolve_bp(blueprint: str) -> dict:
    """Blueprint by id or label."""
    b = (blueprint or "").strip()
    if not b:
        raise ApstraError("blueprint is required (id or label; see apstra_list_blueprints)")
    items = _blueprints()
    for it in items:
        if it.get("id") == b:
            return it
    hits = [it for it in items if it.get("label") == b]
    if len(hits) == 1:
        return hits[0]
    raise ApstraError(f"Blueprint {b!r} not found" + (" (label is not unique)" if hits else "")
                      + f". Known: {[(i.get('label'), i.get('id')) for i in items][:20]}")


def _bp_path(bp_id: str, rel: str = "") -> str:
    if not ID_RE.match(bp_id or ""):
        raise ApstraError(f"invalid blueprint id: {bp_id!r}")
    rel = (rel or "").strip()
    full_prefix = f"/api/blueprints/{bp_id}"
    if rel.startswith("/api/blueprints/") or rel.startswith("api/blueprints/"):
        rel = "/" + rel.lstrip("/")
        if not (rel == full_prefix or rel.startswith(full_prefix + "/")):
            raise ApstraError("the path belongs to another blueprint")
        rel = rel[len(full_prefix):]
    rel = rel.strip("/")
    if ".." in rel or "://" in rel or "?" in rel or "#" in rel or "\\" in rel:
        raise ApstraError(f"invalid path: {rel!r}")
    return f"{full_prefix}/{rel}" if rel else full_prefix


def _versions(bp_id: str) -> dict:
    """Staging and deployed version of a blueprint (equal = no uncommitted staged changes)."""
    ds = api("GET", _bp_path(bp_id, "diff-status")) or {}
    staging = ds.get("staging_version")
    deployed = ds.get("deployed_version")
    if staging is None:
        try:
            ql = api("POST", _bp_path(bp_id, "ql-readonly"), body={"query": "{version}"})
            staging = ((ql or {}).get("data") or {}).get("version")
        except ApstraError:
            staging = None
    if deployed is None:
        try:
            deployed = (api("GET", _bp_path(bp_id, "deploy")) or {}).get("version")
        except ApstraError:
            deployed = None
    return {"staging": staging, "deployed": deployed, "diff_status": ds.get("status"),
            "clean": staging is not None and deployed is not None and staging == deployed}


def _errors(bp_id: str) -> dict:
    e = api("GET", _bp_path(bp_id, "errors")) or {}
    count = e.get("errors_count")
    if count is None:
        count = sum(len(v) for k, v in e.items() if k not in ("version", "warnings_count") and isinstance(v, (dict, list)))
    return {"errors_count": count, "warnings_count": e.get("warnings_count", 0),
            "detail": {k: v for k, v in e.items() if k not in ("version", "errors_count", "warnings_count") and v}}


def _anomaly_key(a: dict) -> str:
    if a.get("id"):
        return str(a["id"])
    return guardrails.state_hash({k: a.get(k) for k in ("anomaly_type", "identity", "role", "type")})


def _anomalies(bp_id: str) -> list[dict]:
    data = api("GET", _bp_path(bp_id, "anomalies")) or {}
    return data.get("items", []) if isinstance(data, dict) else []


def _check_write_target(bp_id: str) -> None:
    """Refuse to write unless the blueprint is a pinned one."""
    if MOCK and not ALLOWED_BLUEPRINTS:
        return
    if not ALLOWED_BLUEPRINTS:
        raise ApstraError("No blueprint is pinned, so writing is refused. Set APSTRA_ALLOWED_BLUEPRINTS to the "
                          "blueprint id(s) this server may change (see apstra_list_blueprints), or run "
                          "setup.sh apstra --live again, then restart Claude.")
    if bp_id not in ALLOWED_BLUEPRINTS:
        raise ApstraError(f"Blueprint {bp_id} is not in APSTRA_ALLOWED_BLUEPRINTS "
                          f"({', '.join(sorted(ALLOWED_BLUEPRINTS))}). Writing is refused.")


def _target(bp: dict) -> str:
    host = "mock" if MOCK else (urlparse(URL).hostname or URL)
    return f"Apstra {host} / blueprint '{bp.get('label')}' ({bp.get('id')})"


def _pin_note(bp_id: str) -> list[str]:
    try:
        _check_write_target(bp_id)
        return []
    except ApstraError as e:
        return [f"{e} Apply will be refused."]


# --- read tools --------------------------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def apstra_whoami() -> str:
    """Which Apstra server this MCP server talks to: URL, Apstra version, user, pinned blueprints, write mode and
    approval mode. Call it before any change."""
    try:
        version = api("GET", "/api/version")
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)
    return _out({"url": "mock" if MOCK else URL, "apstra_version": version, "user": "mock" if MOCK else USERNAME,
                 "verify_ssl": VERIFY_SSL or bool(CA_BUNDLE), "pinned_blueprints": sorted(ALLOWED_BLUEPRINTS),
                 "write_mode": WRITE_ENABLED, "approval_mode": GUARD.mode})


@mcp.tool(annotations=READ_ONLY)
def apstra_list_blueprints() -> str:
    """All blueprints: id, label, design, status, and whether this server may change it (pinned)."""
    try:
        items = _blueprints()
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)
    return _out({"count": len(items), "items": [
        {k: it.get(k) for k in ("id", "label", "design", "status", "deployment_status", "anomaly_counts")
         if it.get(k) is not None} | {"writable": it.get("id") in ALLOWED_BLUEPRINTS or (MOCK and not ALLOWED_BLUEPRINTS)}
        for it in items]})


@mcp.tool(annotations=READ_ONLY)
def apstra_blueprint_status(blueprint: str) -> str:
    """Change state of one blueprint: staging vs deployed version (equal = nothing uncommitted), deploy state,
    build errors and the number of anomalies. Read this before planning a change.

    Args:
        blueprint: blueprint id or label.
    """
    try:
        bp = _resolve_bp(blueprint)
        bid = bp["id"]
        v = _versions(bid)
        try:
            deploy = api("GET", _bp_path(bid, "deploy"))
        except ApstraError as e:
            deploy = {"error": str(e)[:200]}
        an = _anomalies(bid)
        return _out({"blueprint": {"id": bid, "label": bp.get("label")}, "staging_version": v["staging"],
                     "deployed_version": v["deployed"], "uncommitted_changes": not v["clean"],
                     "deploy": deploy, "build_errors": _errors(bid), "anomalies": len(an),
                     "writable": not _pin_note(bid)})
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_get_anomalies(blueprint: str, limit: int = 50) -> str:
    """Active anomalies of a blueprint (BGP, cabling, config deviation, interface, route, ...)."""
    try:
        bid = _resolve_bp(blueprint)["id"]
        items = _anomalies(bid)
        return _out({"count": len(items), "items": items[: max(1, min(limit, 500))]})
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_staged_diff(blueprint: str) -> str:
    """What is staged but not deployed yet (diff between the staged and the deployed blueprint)."""
    try:
        bid = _resolve_bp(blueprint)["id"]
        return _out({"versions": _versions(bid), "diff": api("GET", _bp_path(bid, "diff"))})
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_graph_query(blueprint: str, query: str, graph: Literal["staging", "operation", "deployed"] = "staging") -> str:
    """Run an Apstra graph query (QE, read-only) on a blueprint.

    Example: "match(node('system', name='sw', role=is_in(['leaf'])))" or
    "match(node('virtual_network', name='vn').out('instantiated_by').node('vn_instance', name='vi'))".
    graph: 'staging' (with uncommitted changes), 'deployed', or 'operation'.
    """
    try:
        bid = _resolve_bp(blueprint)["id"]
        return _out(api("POST", _bp_path(bid, "qe"), params={"type": graph}, body={"query": query}))
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_api_get(path: str, params: dict[str, str] | None = None) -> str:
    """Generic read-only GET for Apstra endpoints without a dedicated tool.

    Allowed prefixes: /api/blueprints, /api/design/, /api/resources/, /api/systems, /api/version,
    /api/property-sets, /api/telemetry-service-registry, /api/device-profiles.
    Examples: /api/blueprints/<id>/virtual-networks, /api/blueprints/<id>/security-zones,
    /api/blueprints/<id>/nodes/<node_id>/config-rendering (rendered device config),
    /api/blueprints/<id>/revisions, /api/design/templates, /api/resources/asn-pools.
    """
    p = "/" + (path or "").strip().lstrip("/")
    if ".." in p or "://" in p or not p.startswith(GET_ALLOWED) or p.startswith("/api/aaa"):
        return _err(ApstraError(f"Path not allowed. Allowed prefixes: {list(GET_ALLOWED)}"))
    try:
        return _out(api("GET", p, params or {}))
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_list_revisions(blueprint: str) -> str:
    """Time Voyager revisions of a blueprint (the committed versions it can be rolled back to)."""
    try:
        bid = _resolve_bp(blueprint)["id"]
        data = api("GET", _bp_path(bid, "revisions"))
        return _out(data.get("items", data) if isinstance(data, dict) else data)
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def apstra_plans() -> str:
    """Change plans still waiting for approval and not expired."""
    return _out({"write_mode": WRITE_ENABLED, "approval": GUARD.mode,
                 "plans": GUARD.pending(write_enabled=WRITE_ENABLED, apply_tool="apstra_apply")})


@mcp.tool(annotations=READ_ONLY)
def apstra_audit(limit: int = 20) -> str:
    """Latest entries of the local write audit log (applies, refusals, deploys, reverts). Secrets are hidden."""
    return _out({"audit_log": str(GUARD.audit_log), "entries": GUARD.audit_tail(limit)})


# --- plan tools --------------------------------------------------------------------------------------------


def _plan_out(plan_id: str) -> str:
    return _out(GUARD.view(plan_id, write_enabled=WRITE_ENABLED, apply_tool="apstra_apply"))


@mcp.tool(annotations=PLAN_TOOL)
def apstra_stage_plan(blueprint: str, operations: list[dict], title: str = "Staged changes",
                      allow_dirty_staging: bool = False) -> str:
    """Plan changes to the STAGED blueprint (nothing reaches the network). Writes nothing yet.

    Each operation: {"method": "POST|PUT|PATCH|DELETE", "path": "virtual-networks" (relative to the
    blueprint, or a full /api/blueprints/<id>/... path), "body": {...}, "description": "..."}.
    Read an existing object first (apstra_api_get / apstra_graph_query) to learn its JSON.
    The blueprint must have no uncommitted changes (so a failure can be undone with a revert); set
    allow_dirty_staging=True to stage on top of other people's changes (then a failure is NOT reverted).
    Deploying is a separate plan: apstra_deploy_plan.
    """
    try:
        bp = _resolve_bp(blueprint)
        bid = bp["id"]
        if not operations:
            raise ApstraError("operations is empty")
        if len(operations) > 200:
            raise ApstraError("at most 200 operations per stage plan")
        v = _versions(bid)
        if not v["clean"] and not allow_dirty_staging:
            raise ApstraError(
                f"The blueprint has uncommitted staged changes (staging v{v['staging']}, deployed v{v['deployed']}). "
                "Review them with apstra_staged_diff and deploy or revert them first, or set "
                "allow_dirty_staging=True (a failure is then not reverted automatically).")
        steps: list[dict] = []
        for i, op in enumerate(operations, 1):
            method = str(op.get("method", "")).upper()
            if method not in ("POST", "PUT", "PATCH", "DELETE"):
                raise ApstraError(f"operation {i}: method must be POST, PUT, PATCH or DELETE")
            path = _bp_path(bid, str(op.get("path", "")))
            rel = path[len(f"/api/blueprints/{bid}"):].strip("/")
            if not rel or rel.split("/")[0] in STAGE_DENY:
                raise ApstraError(f"operation {i}: '{rel or '/'}' is not allowed in a stage plan "
                                  "(use apstra_deploy_plan / apstra_revert_plan / apstra_rollback_plan)")
            body = op.get("body")
            if method in ("POST", "PUT", "PATCH") and body is None:
                raise ApstraError(f"operation {i}: body is required for {method}")
            step = {"description": op.get("description") or f"{method} {rel}", "method": method, "path": path,
                    "body": body}
            if method in ("PUT", "PATCH", "DELETE"):
                try:
                    current = api("GET", path)
                except ApstraError as e:
                    raise ApstraError(f"operation {i}: cannot read {rel} before changing it: {e}")
                step["pre"] = {"path": path, "hash": guardrails.state_hash(current)}
                if method == "DELETE":
                    step["backup"] = current
                elif isinstance(body, dict) and isinstance(current, dict):
                    step["diff"] = [f"~ {k}: {json.dumps(redact(current.get(k), k), default=str)[:120]} -> "
                                    f"{json.dumps(redact(v2, k), default=str)[:120]}"
                                    for k, v2 in body.items() if current.get(k) != v2] or ["(no field changes)"]
            steps.append(step)
        notes = ["These changes go to the STAGED blueprint only; the fabric changes only after apstra_deploy_plan "
                 "and a second approval.",
                 ("If a step fails, the staged blueprint is reverted to the deployed version (it had no other "
                  "uncommitted changes).") if v["clean"] else
                 "The blueprint already had uncommitted changes: a failing step is NOT reverted automatically."]
        notes += _pin_note(bid)
        pid = GUARD.save(title, steps, notes, _target(bp), kind="stage", blueprint=bid,
                         versions={"staging": v["staging"], "deployed": v["deployed"]}, clean=v["clean"])
        return _plan_out(pid)
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=PLAN_TOOL)
def apstra_deploy_plan(blueprint: str, description: str) -> str:
    """Plan a deploy (commit) of the staged blueprint to the fabric. Writes nothing yet.

    Refused when there is nothing to deploy or the blueprint has build errors. The plan records the current
    anomalies as a baseline; after the deploy they are compared and new ones are reported.

    Args:
        blueprint: blueprint id or label.
        description: revision description (shown in Time Voyager), e.g. 'CR-123 add VN-APP'.
    """
    try:
        bp = _resolve_bp(blueprint)
        bid = bp["id"]
        if not (description or "").strip():
            raise ApstraError("description is required: it identifies the revision in Time Voyager")
        v = _versions(bid)
        if v["clean"]:
            raise ApstraError(f"Nothing to deploy: staging v{v['staging']} is already deployed.")
        errs = _errors(bid)
        if errs["errors_count"]:
            raise ApstraError(f"The staged blueprint has {errs['errors_count']} build error(s); Apstra will not "
                              f"deploy it. Fix them first: {json.dumps(errs['detail'], default=str)[:800]}")
        baseline = _anomalies(bid)
        try:
            diff = api("GET", _bp_path(bid, "diff"))
        except ApstraError:
            diff = None
        steps = [{"description": f"Deploy staging v{v['staging']} (deployed now: v{v['deployed']}): {description}",
                  "method": "PUT", "path": _bp_path(bid, "deploy"),
                  "body": {"version": v["staging"], "description": description}}]
        notes = [f"Staged changes: {json.dumps(diff, default=str)[:1500]}" if diff is not None else
                 "Review the staged changes with apstra_staged_diff before approving.",
                 f"{len(baseline)} anomalies now; they are compared with the anomalies "
                 f"{POSTCHECK_SECONDS} s after the deploy.",
                 "If the result is not as expected, a rollback is a new plan: apstra_rollback_plan."]
        notes += _pin_note(bid)
        pid = GUARD.save(f"Deploy '{bp.get('label')}': {description}", steps, notes, _target(bp), kind="deploy",
                         blueprint=bid, versions={"staging": v["staging"], "deployed": v["deployed"]},
                         baseline=sorted(_anomaly_key(a) for a in baseline))
        return _plan_out(pid)
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=PLAN_TOOL)
def apstra_revert_plan(blueprint: str) -> str:
    """Plan discarding ALL uncommitted staged changes of a blueprint (back to the deployed version)."""
    try:
        bp = _resolve_bp(blueprint)
        bid = bp["id"]
        v = _versions(bid)
        if v["clean"]:
            raise ApstraError("Nothing to revert: the blueprint has no uncommitted changes.")
        try:
            diff = api("GET", _bp_path(bid, "diff"))
        except ApstraError:
            diff = None
        steps = [{"description": f"Revert staging v{v['staging']} to the deployed v{v['deployed']}",
                  "method": "POST", "path": _bp_path(bid, "revert"), "body": None}]
        notes = ["Every uncommitted change is discarded, including changes made by other people.",
                 f"Staged changes: {json.dumps(diff, default=str)[:1500]}" if diff is not None else
                 "Review the staged changes with apstra_staged_diff before approving."] + _pin_note(bid)
        pid = GUARD.save(f"Revert staged changes of '{bp.get('label')}'", steps, notes, _target(bp), kind="revert",
                         blueprint=bid, versions={"staging": v["staging"], "deployed": v["deployed"]})
        return _plan_out(pid)
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=PLAN_TOOL)
def apstra_rollback_plan(blueprint: str, revision_id: str) -> str:
    """Plan a Time Voyager rollback: STAGE an older revision of the blueprint. Writes nothing yet.

    This only stages the old revision; deploying it is a second plan (apstra_deploy_plan). Apstra does not
    support every rollback (e.g. after an Apstra upgrade, a NOS version change or accepted manual device
    config changes); it reports that when the rollback is applied.
    """
    try:
        bp = _resolve_bp(blueprint)
        bid = bp["id"]
        v = _versions(bid)
        if not v["clean"]:
            raise ApstraError("The blueprint has uncommitted staged changes; deploy or revert them first.")
        revs = api("GET", _bp_path(bid, "revisions"))
        revs = revs.get("items", []) if isinstance(revs, dict) else (revs or [])
        rev = next((r for r in revs if str(r.get("revision_id")) == str(revision_id)), None)
        if rev is None:
            raise ApstraError(f"Revision {revision_id} not found. Available: "
                              f"{[(r.get('revision_id'), r.get('description')) for r in revs][-10:]}")
        steps = [{"description": f"Stage revision {revision_id} ({rev.get('description') or 'no description'})",
                  "method": "POST", "path": _bp_path(bid, "rollback"), "body": {"revision_id": str(revision_id)}}]
        notes = ["This STAGES the old revision. Then build apstra_deploy_plan to push it to the fabric "
                 "(second approval)."] + _pin_note(bid)
        pid = GUARD.save(f"Roll back '{bp.get('label')}' to revision {revision_id}", steps, notes, _target(bp),
                         kind="rollback", blueprint=bid, versions={"staging": v["staging"], "deployed": v["deployed"]})
        return _plan_out(pid)
    except (ApstraError, httpx.HTTPError) as e:
        return _err(e)


# --- apply -------------------------------------------------------------------------------------------------


def _check_preconditions(plan: dict) -> list[str]:
    bid = plan["blueprint"]
    problems = []
    v = _versions(bid)
    want = plan["versions"]
    if v["staging"] != want["staging"]:
        problems.append(f"the staged blueprint changed meanwhile (v{want['staging']} -> v{v['staging']})")
    if v["deployed"] != want["deployed"]:
        problems.append(f"a deploy happened meanwhile (deployed v{want['deployed']} -> v{v['deployed']})")
    if plan["kind"] == "stage" and not problems:
        for s in plan["steps"]:
            pre = s.get("pre")
            if pre:
                try:
                    now = api("GET", pre["path"])
                except ApstraError:
                    now = None
                if now is None or guardrails.state_hash(now) != pre["hash"]:
                    problems.append(f"{s['description']}: the object changed or was removed meanwhile")
    if plan["kind"] == "deploy" and not problems:
        errs = _errors(bid)
        if errs["errors_count"]:
            problems.append(f"the staged blueprint now has {errs['errors_count']} build error(s)")
    return problems


_runs: dict[str, dict] = {}


def _execute(plan: dict, run: dict) -> dict:
    bid = plan["blueprint"]
    results: list[dict] = run["results"]
    if plan["kind"] == "stage":
        for i, s in enumerate(plan["steps"]):
            run["current"] = f"{i + 1}/{len(plan['steps'])}: {s['description']}"
            try:
                resp = api(s["method"], s["path"], body=s.get("body"))
                results.append({"no": i + 1, "step": s["description"], "status": "OK", "response": resp or None})
            except (ApstraError, httpx.HTTPError) as e:
                results.append({"no": i + 1, "step": s["description"], "status": "FAILED", "error": str(e)[:600]})
                if plan["clean"]:
                    try:
                        api("POST", _bp_path(bid, "revert"))
                        rollback = "the staged blueprint was reverted to the deployed version"
                    except (ApstraError, httpx.HTTPError) as re_:
                        rollback = f"REVERT FAILED, check the staged blueprint: {str(re_)[:300]}"
                else:
                    rollback = "not reverted (the blueprint had other uncommitted changes): check apstra_staged_diff"
                return {"result": "FAILED", "results": results, "rollback": rollback}
        v = _versions(bid)
        errs = _errors(bid)
        return {"result": "OK", "results": results, "staging_version": v["staging"],
                "deployed_version": v["deployed"], "build_errors": errs["errors_count"],
                "next": "Staged only. Review with apstra_staged_diff, then build apstra_deploy_plan to push it."}
    s = plan["steps"][0]
    run["current"] = s["description"]
    try:
        resp = api(s["method"], s["path"], body=s.get("body"))
    except (ApstraError, httpx.HTTPError) as e:
        results.append({"no": 1, "step": s["description"], "status": "FAILED", "error": str(e)[:600]})
        return {"result": "FAILED", "results": results}
    results.append({"no": 1, "step": s["description"], "status": "OK", "response": resp or None})
    if plan["kind"] != "deploy":
        v = _versions(bid)
        return {"result": "OK", "results": results, "staging_version": v["staging"], "deployed_version": v["deployed"],
                "next": ("Staged. Build apstra_deploy_plan to push the old revision to the fabric."
                         if plan["kind"] == "rollback" else "The staged blueprint matches the deployed one again.")}
    target = plan["versions"]["staging"]
    deadline = time.time() + DEPLOY_TIMEOUT
    state = None
    while time.time() < deadline:
        run["current"] = "waiting for the deploy to finish"
        d = api("GET", _bp_path(bid, "deploy")) or {}
        state = d.get("state")
        if d.get("version") == target and state in ("success", "succeeded"):
            break
        if state in ("failure", "failed", "error"):
            return {"result": "FAILED", "results": results, "deploy": d}
        time.sleep(3)
    else:
        return {"result": "TIMEOUT", "results": results,
                "note": f"The deploy did not report success within {DEPLOY_TIMEOUT} s; check apstra_blueprint_status."}
    run["current"] = f"waiting {POSTCHECK_SECONDS} s before the anomaly check"
    time.sleep(POSTCHECK_SECONDS)
    after = _anomalies(bid)
    base = set(plan["baseline"])
    new = [a for a in after if _anomaly_key(a) not in base]
    cleared = len(base - {_anomaly_key(a) for a in after})
    out = {"result": "OK", "results": results, "deployed_version": target,
           "anomalies": {"before": len(base), "after": len(after), "new": len(new), "cleared": cleared,
                         "new_items": new[:20]}}
    if new:
        try:
            revs = api("GET", _bp_path(bid, "revisions"))
            revs = revs.get("items", []) if isinstance(revs, dict) else (revs or [])
            prev = [r for r in revs if str(r.get("revision_id")) != str(target)]
            out["rollback_candidate"] = prev[-1] if prev else None
        except ApstraError:
            pass
        out["next"] = ("New anomalies appeared after the deploy. Show them to the user and offer "
                       "apstra_rollback_plan to the previous revision (rollback_candidate).")
    return out


def _run_safely(plan: dict, run: dict) -> None:
    try:
        outcome = _execute(plan, run)
    except Exception as e:  # never leave a run in RUNNING state
        outcome = {"result": "ERROR", "error": str(e)[:600], "results": run["results"]}
    outcome = {"plan_id": plan["id"], "kind": plan["kind"], "approved_by": run["approved_by"], **outcome}
    GUARD.audit({"plan_id": plan["id"], "title": plan["title"], "target": plan["target"], "kind": plan["kind"],
                 "approved_by": run["approved_by"], "result": outcome.get("result"), "steps": plan["steps"],
                 "outcome": outcome})
    run.update(state="DONE", current=None, outcome=outcome)


@mcp.tool(annotations=WRITE_TOOL)
async def apstra_apply(plan_id: str, ctx: Context) -> str:
    """WRITES to Apstra: executes a stage, deploy, revert or rollback plan after the user approves it outside the chat.

    Call it only when the user wants to go ahead with that plan_id. Before anything is written the server checks,
    in order: write mode is on, the blueprint is a pinned one, the user approved this exact plan (approval prompt
    or approve.py; your own confirmation does not count), and the blueprint's staging and deployed versions are
    unchanged since the plan was built. NOT_APPROVED, STALE or an error is final for this call: report it.
    A deploy waits for Apstra to finish and then compares anomalies; if it takes long the answer is RUNNING:
    poll apstra_apply_status.
    """
    if not WRITE_ENABLED:
        return _err(ApstraError("Write mode is off (the default). Set APSTRA_WRITE_ENABLED=1 in the MCP server env "
                                "(claude_desktop_config.json, or run setup.sh apstra --live), then restart Claude."))
    try:
        plan = GUARD.take(plan_id)
    except ValueError as e:
        return _err(e)
    try:
        try:
            await anyio.to_thread.run_sync(_check_write_target, plan["blueprint"])
        except ApstraError as e:
            GUARD.audit({"plan_id": plan_id, "title": plan["title"], "result": "REFUSED", "reason": str(e)[:300]})
            return _err(e)
        approved, how = await GUARD.approve(ctx, plan)
        if not approved:
            return json.dumps({"plan_id": plan_id, "result": "NOT_APPROVED", "reason": how}, ensure_ascii=False)
        try:
            problems = await anyio.to_thread.run_sync(_check_preconditions, plan)
        except (ApstraError, httpx.HTTPError) as e:
            return _err(ApstraError(f"Could not re-check the blueprint, nothing was written: {e}"))
        if problems:
            GUARD.expire(plan)
            GUARD.audit({"plan_id": plan_id, "title": plan["title"], "target": plan["target"], "result": "STALE",
                         "approved_by": how, "problems": problems})
            return json.dumps({"plan_id": plan_id, "result": "STALE", "problems": problems,
                               "next": "The blueprint changed since this plan was built; nothing was written. "
                                       "Build a new plan, show it to the user and get a new approval."},
                              ensure_ascii=False)
        if not GUARD.mark_applied(plan):
            return _err(ApstraError("This plan has already been applied"))
        run = {"state": "RUNNING", "results": [], "current": None, "outcome": None, "approved_by": how}
        _runs[plan_id] = run
        threading.Thread(target=_run_safely, args=(plan, run), daemon=True).start()
        for _ in range(90):  # wait up to ~45 s for a quick answer
            if run["state"] != "RUNNING":
                return _out(run["outcome"])
            await anyio.sleep(0.5)
        return _out({"plan_id": plan_id, "result": "RUNNING", "current": run["current"],
                     "next": f"Poll apstra_apply_status(plan_id='{plan_id}') every 15-30 s until it is done."})
    finally:
        GUARD.release(plan)


@mcp.tool(annotations=READ_ONLY)
def apstra_apply_status(plan_id: str) -> str:
    """Progress of an apply: RUNNING (current step) or the final result."""
    run = _runs.get(plan_id)
    if not run:
        return _err(ApstraError("No apply found for this plan_id in this server session"))
    if run["state"] == "RUNNING":
        return _out({"plan_id": plan_id, "result": "RUNNING", "current": run["current"],
                     "done": sum(1 for r in run["results"] if r["status"] == "OK")})
    return _out(run["outcome"])


def main() -> None:
    if "--check" in sys.argv:  # used by setup.sh / setup.ps1: connection test + blueprint list
        try:
            print(json.dumps({"version": api("GET", "/api/version"),
                              "blueprints": [{"id": b.get("id"), "label": b.get("label")} for b in _blueprints()]}))
        except (ApstraError, httpx.HTTPError) as e:
            print(json.dumps({"error": str(e)[:400]}))
            sys.exit(1)
        return
    if MOCK:
        log("Running in MOCK mode (in-memory blueprint, not connected to Apstra)")
    elif not (URL and USERNAME and PASSWORD):
        log("WARNING: APSTRA_URL / APSTRA_USERNAME / APSTRA_PASSWORD are not all set")
    else:
        log(f"Connecting to {URL}" + ("" if VERIFY_SSL or CA_BUNDLE else " (certificate NOT verified)"))
    mcp.run(transport="streamable-http" if "--http" in sys.argv else "stdio")


if __name__ == "__main__":
    main()
