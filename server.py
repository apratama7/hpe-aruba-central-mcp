"""
Aruba Central MCP Server
========================

MCP server for HPE Aruba Networking Central (New Central / GreenLake), built on the Central REST API
(see developer.arubanetworks.com/new-central).

- Auth  : OAuth2 client_credentials against HPE GreenLake SSO
          (tokens last 2 hours; cached and refreshed automatically)
- Scope : read-only monitoring (GET). Configuration changes (profile CRUD + assignments) only go through
          plan -> human approval outside the chat -> central_config_apply. Write mode is OFF by default.
- Guard : writes need CENTRAL_WRITE_ENABLED=1, a pinned workspace (CENTRAL_EXPECTED_WORKSPACE), an approval
          the model cannot give itself (MCP elicitation prompt or approve.py), and a state check at apply time.
- Mode  : CENTRAL_MOCK=1 for testing without access to Central (dummy data).

Environment variables:
  CENTRAL_BASE_URL       e.g. https://in1.api.central.arubanetworks.com (your region's API gateway)
  CENTRAL_CLIENT_ID      from GreenLake > Manage Workspace > Personal API clients
  CENTRAL_CLIENT_SECRET
  CENTRAL_TOKEN_URL      optional, default https://sso.common.cloud.hpe.com/as/token.oauth2
  CENTRAL_MOCK           optional, "1" for mock mode
  CENTRAL_WRITE_ENABLED  optional, "1" enables central_config_apply (default: off, read-only)
  CENTRAL_EXPECTED_WORKSPACE  GreenLake workspace id(s) this server may write to (comma-separated); required to write
  CENTRAL_APPROVAL_MODE  auto (default) | elicit | file | chat  (chat = lab/demo only, see README)
  CENTRAL_WORKSPACE_CLAIM  optional, token claim that holds the workspace id (default: autodetect)
  CENTRAL_HUB_URL / CENTRAL_HUB_TOKEN / CENTRAL_HUB_CA_BUNDLE  optional, for the central_hub_* tools
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time
from contextlib import closing
from typing import Any, Literal

import httpx

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import Context
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import Context
import anyio
from pydantic import BaseModel, Field

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = os.environ.get("CENTRAL_BASE_URL", "").rstrip("/")
CLIENT_ID = os.environ.get("CENTRAL_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("CENTRAL_CLIENT_SECRET", "")
TOKEN_URL = os.environ.get(
    "CENTRAL_TOKEN_URL", "https://sso.common.cloud.hpe.com/as/token.oauth2"
)
MOCK = os.environ.get("CENTRAL_MOCK", "").lower() in ("1", "true", "yes")

# API prefixes the generic tool may read (GET only).
ALLOWED_PREFIXES = (
    "network-monitoring/",
    "network-notifications/",
    "network-troubleshooting/v1/events",
    "network-troubleshooting/v1/event-filters",
    "network-troubleshooting/v1/event-extra-attributes",
)

MAX_LIMIT = 500
TIMEOUT = httpx.Timeout(30.0, connect=10.0)

mcp = FastMCP(
    "aruba-central",
    instructions=(
        "Access to HPE Aruba Networking Central (New Central): read-only monitoring, plus configuration "
        "changes through a plan -> user approval -> apply flow. "
        "Start with central_list_sites to get a site_id, then use the other tools for devices, clients, "
        "alerts and events. Every list supports pagination with the 'next' value of the previous response. "
        "For real-time troubleshooting: check central_stream_status, then central_stream_summary for an "
        "overview and central_troubleshoot for one device or client (REST state + Streaming API timeline). "
        "When analysing, correlate the timeline: config change (audit trail) -> symptom (client failures, "
        "port flaps) -> alert. "
        "CONFIGURATION (write mode): read first with central_config_scopes / central_config_list / "
        "central_config_get / central_config_assignments. To change something, build a plan with "
        "central_wlan_plan_create, central_mpsk_plan_create or central_config_plan (nothing is written yet), "
        "show the steps and diff to the user clearly, and call central_config_apply ONLY after the user "
        "explicitly approved that plan_id. Start any configuration work with central_whoami to confirm the "
        "workspace. central_config_apply then asks the user to approve the plan OUTSIDE the chat (an approval "
        "prompt, or approve.py in a terminal) and re-checks Central; a NOT_APPROVED, STALE or refused result is "
        "final for that call: report it to the user and never try to work around it. Never show passphrases or secrets unless the user asks for them. "
        "Every switch (access/aggregation/core), AP and gateway profile is reachable: central_config_catalog maps "
        "a feature (VLAN, STP, LAG, OSPF, BGP, VSX, VSF, DHCP, AAA, UBT, ...) to its profile type; learn the JSON "
        "from an existing profile with central_config_list/get; use 'device:<serial>' scopes for per-device values. "
        "To push a design document (LLD), map every item to operations and build ONE plan with "
        "central_config_plan_batch, show it, and apply only after approval. "
        "Central Hub (optional): central_hub_findings / central_hub_plans / central_hub_summary read the "
        "proactive findings and fix plans of a Central Hub server."
    ),
)


def log(msg: str) -> None:
    # stdout carries the MCP protocol (stdio), so logs go to stderr.
    print(f"[aruba-central-mcp] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Central API client
# ---------------------------------------------------------------------------


class CentralError(Exception):
    pass


def ssl_context() -> Any:
    """Trust store for TLS.

    Order:
    1. CENTRAL_CA_BUNDLE (PEM file) when set, e.g. a corporate proxy root CA.
    2. truststore: the OS trust store (macOS Keychain / Windows cert store), so SSL-inspection
       root CAs (Zscaler etc.) installed by IT are trusted too.
    3. Fallback: httpx's bundled certifi.
    """
    import ssl

    bundle = os.environ.get("CENTRAL_CA_BUNDLE")
    if bundle:
        return ssl.create_default_context(cafile=bundle)
    try:
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return True


class CentralClient:
    def __init__(self) -> None:
        self._token: str | None = None
        self._token_exp: float = 0.0
        self._http = httpx.Client(timeout=TIMEOUT, verify=ssl_context())

    def _check_config(self) -> None:
        if BASE_URL and not BASE_URL.split("//")[-1].split("/")[0].endswith(
            (".api.central.arubanetworks.com", ".api.central.arubanetworks.com.cn")
        ):
            log(
                f"WARNING: CENTRAL_BASE_URL '{BASE_URL}' is not a New Central API gateway "
                "(e.g. https://in1.api.central.arubanetworks.com). UI or Classic Central URLs will not work."
            )
        missing = [
            name
            for name, val in (
                ("CENTRAL_BASE_URL", BASE_URL),
                ("CENTRAL_CLIENT_ID", CLIENT_ID),
                ("CENTRAL_CLIENT_SECRET", CLIENT_SECRET),
            )
            if not val
        ]
        if missing:
            raise CentralError(
                "Environment variables not set: " + ", ".join(missing)
                + ". Set them in the MCP client config, or use CENTRAL_MOCK=1 for testing."
            )

    def _get_token(self, force: bool = False) -> str:
        # Refresh 5 minutes before expiry. GreenLake issues no refresh token,
        # so a new token is always requested with client_credentials.
        if not force and self._token and time.time() < self._token_exp - 300:
            return self._token
        self._check_config()
        resp = self._http.post(
            TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if resp.status_code != 200:
            raise CentralError(
                f"Could not get a token ({resp.status_code}). Check the client ID/secret "
                f"and that the credentials were created for the Central instance (not Classic). "
                f"Detail: {resp.text[:300]}"
            )
        body = resp.json()
        self._token = body["access_token"]
        self._token_exp = time.time() + int(body.get("expires_in", 7199))
        log("New access token obtained")
        return self._token

    def token_claims(self) -> dict:
        """Claims of the access token, decoded but not verified: only used to tell which workspace this is."""
        token = self._get_token()
        try:
            part = token.split(".")[1]
            part += "=" * (-len(part) % 4)
            claims = json.loads(base64.urlsafe_b64decode(part))
            return claims if isinstance(claims, dict) else {}
        except (IndexError, ValueError):
            return {}

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self.request("GET", path, params)

    def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        body: Any = None,
        files: dict[str, Any] | None = None,
    ) -> Any:
        """HTTP call to Central. Read tools use GET; other methods ONLY come from write mode.
        files = multipart upload (used for the Named MPSK CSV import)."""
        path = path.lstrip("/")
        clean = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        url = f"{BASE_URL}/{path}"
        headers_extra = {"Content-Type": "application/json"} if body is not None else {}

        for attempt in range(3):
            token = self._get_token(force=attempt > 0 and self._last_status == 401)
            resp = self._http.request(
                method,
                url,
                params=clean,
                json=body if files is None else None,
                files=files,
                headers={"Authorization": f"Bearer {token}",
                         "Accept": "*/*" if method == "DELETE" else "application/json", **headers_extra},
            )
            self._last_status = resp.status_code
            if resp.status_code in (200, 201, 202, 204):
                if not resp.content:
                    return {}
                try:
                    return resp.json()
                except ValueError:
                    return {"raw": resp.text[:2000]}
            if resp.status_code == 401 and attempt == 0:
                log("401 Unauthorized, refreshing the token and retrying")
                continue
            if resp.status_code == 429 and attempt < 2:
                try:
                    wait = int(resp.headers.get("Retry-After", "2"))
                except ValueError:  # Retry-After may also be an HTTP date
                    wait = 2
                log(f"429 rate limited, waiting {wait}s")
                time.sleep(min(wait, 10))
                continue
            break

        hints = {
            400: "Invalid parameter or filter.",
            401: "Invalid token.",
            403: "The API client's role has no access to this resource, or the feature needs another license.",
            404: "Resource not found (check the serial number / site_id / path).",
            429: "API rate limit reached. Query less often.",
        }
        raise CentralError(
            f"Central API {resp.status_code} for {method} /{path}. "
            f"{hints.get(resp.status_code, '')} Detail: {resp.text[:400]}"
        )

    _last_status: int = 0


# ---------------------------------------------------------------------------
# Mock data (CENTRAL_MOCK=1)
# ---------------------------------------------------------------------------

MOCK_SITES = [
    {"siteId": "1001", "siteName": "HQ-Jakarta", "health": {"good": 92, "fair": 6, "poor": 2},
     "devices": {"total": 412, "online": 409}, "clients": {"total": 3120}},
    {"siteId": "1002", "siteName": "DC-Cikarang", "health": {"good": 98, "fair": 2, "poor": 0},
     "devices": {"total": 288, "online": 288}, "clients": {"total": 640}},
    {"siteId": "1003", "siteName": "Branch-Surabaya", "health": {"good": 71, "fair": 18, "poor": 11},
     "devices": {"total": 300, "online": 293}, "clients": {"total": 1475}},
]
MOCK_DEVICES = [
    {"deviceName": "AP-HQ-L5-01", "model": "AP-635", "serialNumber": "CNXXAP0001", "status": "ONLINE",
     "deviceType": "ACCESS_POINT", "siteId": "1001", "softwareVersion": "10.7.1.0", "ipv4": "10.10.5.11"},
    {"deviceName": "AP-SBY-L2-07", "model": "AP-515", "serialNumber": "CNXXAP0107", "status": "OFFLINE",
     "deviceType": "ACCESS_POINT", "siteId": "1003", "softwareVersion": "10.6.0.2", "ipv4": "10.30.2.27"},
    {"deviceName": "SW-HQ-CORE-01", "model": "CX-8325", "serialNumber": "SGXXSW0001", "status": "ONLINE",
     "deviceType": "SWITCH", "siteId": "1001", "softwareVersion": "10.13.1010", "ipv4": "10.10.0.1"},
    {"deviceName": "SW-SBY-ACC-03", "model": "CX-6200F", "serialNumber": "SGXXSW0303", "status": "ONLINE",
     "deviceType": "SWITCH", "siteId": "1003", "softwareVersion": "10.12.1000", "ipv4": "10.30.0.13"},
    {"deviceName": "GW-SBY-01", "model": "A9004", "serialNumber": "TWXXGW0001", "status": "ONLINE",
     "deviceType": "GATEWAY", "siteId": "1003", "softwareVersion": "10.6.0.3", "ipv4": "10.30.0.1"},
]
MOCK_ALERTS = [
    {"id": "a-1", "name": "AP Disconnected", "severity": "Critical", "status": "Active",
     "category": "System", "deviceType": "Access Point", "siteId": "1003",
     "description": "AP-SBY-L2-07 lost connectivity to Central", "createdAt": "2026-11-02T08:12:00Z"},
    {"id": "a-2", "name": "High Channel Utilization", "severity": "Major", "status": "Active",
     "category": "WLAN", "deviceType": "Access Point", "siteId": "1003",
     "description": "5GHz channel utilization > 80% on 6 APs", "createdAt": "2026-11-02T07:40:00Z"},
    {"id": "a-3", "name": "Port Flapping", "severity": "Minor", "status": "Active",
     "category": "LAN", "deviceType": "Switch", "siteId": "1001",
     "description": "1/1/24 on SW-HQ-CORE-01 flapped 12 times in 1h", "createdAt": "2026-11-02T06:05:00Z"},
]
MOCK_CLIENTS = [
    {"macAddress": "aa:bb:cc:00:00:01", "name": "laptop-finance-01", "type": "Wireless", "status": "Connected",
     "experience": "Good", "siteId": "1001", "connectedDeviceSerial": "CNXXAP0001", "wlanName": "CORP",
     "ipv4": "10.10.50.21", "vlanId": 50, "band": "5 GHz", "signalStrength": -58},
    {"macAddress": "aa:bb:cc:00:00:02", "name": "nurse-tablet-12", "type": "Wireless", "status": "Connected",
     "experience": "Poor", "siteId": "1003", "connectedDeviceSerial": "CNXXAP0107", "wlanName": "CLINICAL",
     "ipv4": "10.30.60.12", "vlanId": 60, "band": "2.4 GHz", "signalStrength": -79},
]


def mock_get(path: str, params: dict[str, Any]) -> Any:
    def page(items: list) -> dict:
        return {"items": items, "count": len(items), "total": len(items), "next": None}

    site = str(params.get("site-id") or "")
    flt = str(params.get("filter") or "")

    if path.startswith("network-monitoring/v1/sites-health"):
        return page(MOCK_SITES)
    if path.startswith("network-monitoring/v1/site-health/"):
        sid = path.rsplit("/", 1)[-1]
        return next((s for s in MOCK_SITES if s["siteId"] == sid), {})
    if path.startswith("network-monitoring/v1/devices") or path.startswith(
        ("network-monitoring/v1/aps", "network-monitoring/v1/switches", "network-monitoring/v1/gateways")
    ):
        parts = path.split("/")
        type_map = {"aps": "ACCESS_POINT", "switches": "SWITCH", "gateways": "GATEWAY"}
        dtype = type_map.get(parts[2])
        items = [d for d in MOCK_DEVICES if not dtype or d["deviceType"] == dtype]
        if len(parts) > 3:  # detail by serial
            return next((d for d in items if d["serialNumber"] == parts[3]), {})
        for key, field in (("ACCESS_POINT", "deviceType"), ("SWITCH", "deviceType"), ("GATEWAY", "deviceType"),
                           ("OFFLINE", "status"), ("ONLINE", "status")):
            if f"'{key}'" in flt:
                items = [d for d in items if d[field] == key]
        if "serialNumber eq '" in flt:
            sn = flt.split("serialNumber eq '")[1].split("'")[0]
            items = [d for d in items if d["serialNumber"] == sn]
        if site or "siteId eq" in flt:
            sid = site or flt.split("siteId eq '")[1].split("'")[0]
            items = [d for d in items if d["siteId"] == sid]
        return page(items)
    if path.startswith("network-notifications/v1/alerts"):
        items = MOCK_ALERTS
        if "siteId eq '" in flt:
            sid = flt.split("siteId eq '")[1].split("'")[0]
            items = [a for a in items if a["siteId"] == sid]
        return page(items)
    if path.startswith("network-monitoring/v1/clients/"):
        mac = path.rsplit("/", 1)[-1]
        return next((c for c in MOCK_CLIENTS if c["macAddress"] == mac), {})
    if path.startswith("network-monitoring/v1/clients"):
        items = [c for c in MOCK_CLIENTS if not site or c["siteId"] == site]
        return page(items)
    if path.startswith("network-monitoring/v1/wlans"):
        return page([{"wlanName": "CORP", "security": "WPA3-Enterprise", "vlan": "50"},
                     {"wlanName": "CLINICAL", "security": "WPA2-Enterprise", "vlan": "60"},
                     {"wlanName": "GUEST", "security": "Open + Captive Portal", "vlan": "90"}])
    if path.startswith("network-troubleshooting/v1/events"):
        return page([{"eventName": "Client association failed", "category": "Clients",
                      "sourceType": "Access Point", "timeAt": "2026-11-02T08:01:00Z",
                      "description": "Client aa:bb:cc:00:00:02 failed 802.1X authentication (timeout)"}])
    return {"note": f"Mock mode: no dummy data for {path}"}


_client: CentralClient | None = None


def api_get(path: str, params: dict[str, Any] | None = None) -> str:
    """Call the Central API and return a JSON string for the model."""
    global _client
    params = params or {}
    try:
        if MOCK:
            data = mock_get(path.lstrip("/"), params)
        else:
            if _client is None:
                _client = CentralClient()
            data = _client.get(path, params)
    except CentralError as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)
    except httpx.HTTPError as e:
        msg = f"Network error talking to Central: {e}"
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            msg += (
                " | Probably SSL inspection (proxy/Zscaler). Make sure the 'truststore' package is "
                "installed, or set CENTRAL_CA_BUNDLE to the proxy's root CA PEM file."
            )
        return json.dumps({"error": msg}, ensure_ascii=False)
    return json.dumps(data, ensure_ascii=False, default=str)


def odata(**fields: str | None) -> str | None:
    """Build an OData filter: field eq 'v', or field in ('a','b') for comma separated values."""
    parts = []
    for field, value in fields.items():
        if not value:
            continue
        vals = [v.strip().replace("'", "''") for v in str(value).split(",") if v.strip()]  # OData quote escape
        if len(vals) > 1:
            parts.append(f"{field} in (" + ", ".join(f"'{v}'" for v in vals) + ")")
        else:
            parts.append(f"{field} eq '{vals[0]}'")
    return " and ".join(parts) or None


def seg(value: Any) -> str:
    """One URL path segment (serial number, MAC, site id), percent-encoded."""
    from urllib.parse import quote

    return quote(str(value).strip(), safe=":")


def combine(*filters: str | None) -> str | None:
    f = [x for x in filters if x]
    return " and ".join(f"({x})" if " and " in x else x for x in f) or None


def clamp(limit: int, upper: int = MAX_LIMIT) -> int:
    return max(1, min(int(limit), upper))


# ---------------------------------------------------------------------------
# Tools: Sites
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def central_list_sites(limit: int = 100, next: str | None = None) -> str:
    """List all sites with a health summary (devices, clients, good/fair/poor).

    Call this first to get the site_id the other tools need.
    """
    return api_get("network-monitoring/v1/sites-health", {"limit": clamp(limit, 100), "next": next})


@mcp.tool(annotations=READ_ONLY)
def central_get_site_health(site_id: str) -> str:
    """Health details of one site (devices, clients and health score)."""
    return api_get(f"network-monitoring/v1/site-health/{seg(site_id)}")


# ---------------------------------------------------------------------------
# Tools: Devices
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def central_list_devices(
    device_type: Literal["ACCESS_POINT", "SWITCH", "GATEWAY"] | None = None,
    status: Literal["ONLINE", "OFFLINE"] | None = None,
    site_id: str | None = None,
    filter: str | None = None,
    sort: str | None = None,
    limit: int = 100,
    next: str | None = None,
) -> str:
    """List devices monitored by Central (APs, switches, gateways).

    Args:
        device_type: Filter by device type.
        status: Filter ONLINE / OFFLINE.
        site_id: Filter by site (from central_list_sites).
        filter: Extra OData filter, e.g. "model eq 'AP-635'".
        sort: e.g. "deviceName asc".
        limit: Items per page (max 500).
        next: Pagination token from the previous response.
    """
    f = combine(odata(deviceType=device_type, status=status, siteId=site_id), filter)
    return api_get(
        "network-monitoring/v1/devices",
        {"filter": f, "sort": sort, "limit": clamp(limit), "next": next},
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_device_inventory(
    filter: str | None = None, limit: int = 100, next: str | None = None
) -> str:
    """Device inventory in Central (including devices not online yet or not assigned).

    Useful to check part numbers, models and subscription/assignment status.
    """
    return api_get(
        "network-monitoring/v1/device-inventory",
        {"filter": filter, "limit": clamp(limit), "next": next},
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_ap(serial_number: str) -> str:
    """Details of one access point: status, firmware, uplink, radios, etc."""
    return api_get(f"network-monitoring/v1/aps/{seg(serial_number)}")


@mcp.tool(annotations=READ_ONLY)
def central_get_ap_radios(serial_number: str) -> str:
    """AP radio details: band, channel, channel width, power, utilization, noise floor."""
    return api_get(f"network-monitoring/v1/aps/{seg(serial_number)}/radios")


@mcp.tool(annotations=READ_ONLY)
def central_list_switches(
    site_id: str | None = None,
    filter: str | None = None,
    limit: int = 100,
    next: str | None = None,
) -> str:
    """List switches (AOS-CX / AOS-S) with status and basic information."""
    f = combine(odata(siteId=site_id), filter)
    return api_get(
        "network-monitoring/v1/switches",
        {"filter": f, "limit": clamp(limit), "next": next},
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_switch(serial_number: str) -> str:
    """Details of one switch: hardware, firmware, utilization, etc."""
    return api_get(f"network-monitoring/v1/switches/{seg(serial_number)}")


@mcp.tool(annotations=READ_ONLY)
def central_list_gateways(
    site_id: str | None = None,
    filter: str | None = None,
    limit: int = 50,
    next: str | None = None,
) -> str:
    """List gateways (mobility / branch gateways) with status."""
    f = combine(odata(siteId=site_id), filter)
    return api_get(
        "network-monitoring/v1/gateways",
        {"filter": f, "limit": clamp(limit, 100), "next": next},
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_gateway(
    serial_number: str,
    detail: Literal["summary", "uplinks", "tunnels", "ports", "vlans"] = "summary",
) -> str:
    """Gateway details. detail='uplinks' for WAN uplinks, 'tunnels' for tunnels/VPN,
    'ports' for interfaces, 'vlans' for VLANs."""
    suffix = "" if detail == "summary" else f"/{detail}"
    return api_get(f"network-monitoring/v1/gateways/{seg(serial_number)}{suffix}")


# ---------------------------------------------------------------------------
# Tools: Clients
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def central_list_clients(
    site_id: str | None = None,
    serial_number: str | None = None,
    filter: str | None = None,
    duration: str | None = None,
    limit: int = 100,
    next: str | None = None,
) -> str:
    """List wired and wireless clients.

    Args:
        site_id: Filter by site.
        serial_number: Only clients connected to this device (AP/switch).
        filter: OData filter, e.g. "experience eq 'Poor'" or "type eq 'Wireless'".
        duration: Relative time window, e.g. '1h', '3h', '1d'.
    """
    return api_get(
        "network-monitoring/v1/clients",
        {
            "site-id": site_id,
            "serial-number": serial_number,
            "filter": filter,
            "duration": duration,
            "limit": clamp(limit),
            "next": next,
        },
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_client(mac_address: str) -> str:
    """Details of one client by MAC address (connected AP/switch, IP, VLAN, signal)."""
    return api_get(f"network-monitoring/v1/clients/{seg(mac_address)}")


@mcp.tool(annotations=READ_ONLY)
def central_get_client_top_usage(site_id: str | None = None, duration: str = "1d") -> str:
    """Top clients by bandwidth usage."""
    return api_get(
        "network-monitoring/v1/clients-topn-usage",
        {"site-id": site_id, "duration": duration},
    )


# ---------------------------------------------------------------------------
# Tools: Alerts, Events, WLAN
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def central_get_alerts(
    site_id: str | None = None,
    status: Literal["Active", "Cleared", "Deferred"] | None = "Active",
    category: Literal["Clients", "System", "LAN", "WLAN", "WAN", "Cluster", "Routing", "Security"]
    | None = None,
    device_type: Literal["Access Point", "Gateway", "Switch", "Bridge"] | None = None,
    sort: str = "severity desc",
    limit: int = 50,
    next: str | None = None,
) -> str:
    """Alerts from Central; by default Active alerts sorted by severity."""
    f = odata(status=status, category=category, deviceType=device_type, siteId=site_id)
    return api_get(
        "network-notifications/v1/alerts",
        {"filter": f, "sort": sort, "limit": clamp(limit), "next": next},
    )


@mcp.tool(annotations=READ_ONLY)
def central_get_events(
    site_id: str,
    context_type: Literal[
        "SITE", "ACCESS_POINT", "SWITCH", "GATEWAY", "WIRELESS_CLIENT", "WIRED_CLIENT", "BRIDGE"
    ] = "SITE",
    context_identifier: str | None = None,
    hours: int = 1,
    search: str | None = None,
    limit: int = 50,
    next: str | None = None,
) -> str:
    """Troubleshooting events (association, authentication, roaming, ports, etc.).

    Args:
        site_id: Required.
        context_type: SITE for all events at the site, or one kind of device/client.
        context_identifier: Serial number (device) or MAC address (client). Required unless context_type is SITE.
        hours: Look-back window from now (1-720 hours).
        search: Search keyword.
    """
    if context_type != "SITE" and not context_identifier:
        return json.dumps({"error": "context_identifier is required unless context_type is SITE"})
    hours = max(1, min(int(hours), 720))
    end = time.time()
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return api_get(
        "network-troubleshooting/v1/events",
        {
            "site-id": site_id,
            "context-type": context_type,
            "context-identifier": context_identifier or site_id,
            "start-at": time.strftime(fmt, time.gmtime(end - hours * 3600)),
            "end-at": time.strftime(fmt, time.gmtime(end)),
            "search": search,
            "limit": clamp(limit),
            "next": next,
        },
    )


@mcp.tool(annotations=READ_ONLY)
def central_list_wlans(limit: int = 100, next: str | None = None) -> str:
    """List monitored WLANs/SSIDs with their status."""
    return api_get("network-monitoring/v1/wlans", {"limit": clamp(limit), "next": next})


# ---------------------------------------------------------------------------
# Tools: Streaming API (reads the SQLite store filled by collector.py)
# ---------------------------------------------------------------------------

STREAM_TOPICS = Literal[
    "alert-events", "ap-events", "clients-events", "switch-events",
    "audit-trail-events", "location", "rssi-events", "geofence",
]


def _stream_db():
    """Open the stream database read-only. Returns (conn, error_json)."""
    import stream_store

    try:
        return stream_store.connect(readonly=True), None
    except FileNotFoundError as e:
        return None, json.dumps({
            "error": f"No stream data yet ({e}). The collector has never run.",
            "hint": "Run 'bash setup.sh --live --stream' (or --stream for the simulator), "
                    "or start it by hand: python collector.py",
        })


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _row(r, include_data: bool) -> dict:
    d = {
        "time": _fmt_ts(r["ts"]),
        "topic": r["topic"],
        "type": r["ce_type"],
        "summary": r["summary"],
    }
    for k in ("serial", "mac", "site_id", "severity"):
        if r[k]:
            d[k] = r[k]
    if include_data:
        try:
            d["data"] = json.loads(r["data"])
        except (TypeError, json.JSONDecodeError):
            d["data"] = r["data"]
    return d


def _query_events(conn, minutes: int, topic=None, serial=None, mac=None, site_id=None,
                  severity=None, search=None, limit=100, include_data=False) -> list[dict]:
    import stream_store

    sql = ["SELECT * FROM events WHERE ts >= ?"]
    args: list[Any] = [time.time() - max(1, int(minutes)) * 60]
    if topic:
        sql.append("AND topic = ?"); args.append(topic)
    if serial and mac:
        sql.append("AND (serial = ? OR mac = ?)"); args += [serial, stream_store.normalize_mac(mac)]
    elif serial:
        sql.append("AND (serial = ? OR data LIKE ?)"); args += [serial, f"%{serial}%"]
    elif mac:
        sql.append("AND mac = ?"); args.append(stream_store.normalize_mac(mac))
    if site_id:
        sql.append("AND site_id = ?"); args.append(str(site_id))
    if severity:
        sql.append("AND severity = ?"); args.append(severity)
    if search:
        sql.append("AND (summary LIKE ? OR data LIKE ?)"); args += [f"%{search}%", f"%{search}%"]
    sql.append("ORDER BY ts DESC LIMIT ?"); args.append(clamp(limit, 1000))
    rows = conn.execute(" ".join(sql), args).fetchall()
    return [_row(r, include_data) for r in reversed(rows)]  # chronological order


@mcp.tool(annotations=READ_ONLY)
def central_stream_status() -> str:
    """Streaming API status: connection per topic, event counts, last event and errors.

    Check this before using the other stream tools. State 'error' with 403 usually means the
    devices have no Advanced license or the credentials have no access.
    """
    conn, err = _stream_db()
    if err:
        return err
    with closing(conn):
        topics = [dict(r) for r in conn.execute("SELECT * FROM topic_status ORDER BY topic")]
        total = conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM events").fetchone()
    for t in topics:
        for k in ("connected_since", "last_event_ts", "updated_ts"):
            if t.get(k):
                t[k] = _fmt_ts(t[k])
    stale = [t["topic"] for t in topics
             if t.get("updated_ts") and t["state"] == "connected" and not t.get("last_event_ts")]
    import stream_store
    return json.dumps({
        "database": str(stream_store.db_path()),
        "mode": "simulator" if MOCK else "live",
        "events_stored": total[0],
        "oldest_event": _fmt_ts(total[1]) if total[1] else None,
        "newest_event": _fmt_ts(total[2]) if total[2] else None,
        "topics": topics,
        "note": ("Topics connected but no events yet: " + ", ".join(stale)) if stale else None,
    }, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY)
def central_stream_events(
    minutes: int = 30,
    topic: STREAM_TOPICS | None = None,
    serial_number: str | None = None,
    mac_address: str | None = None,
    site_id: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    limit: int = 100,
    include_data: bool = False,
) -> str:
    """Real-time events from the Streaming API, oldest first.

    Args:
        minutes: Look-back window (default 30 minutes).
        topic: alert-events, ap-events, clients-events, switch-events, audit-trail-events, ...
        serial_number: Events about this device (AP/switch/gateway).
        mac_address: Events about this client.
        site_id: Filter by site.
        severity: For alerts, e.g. 'Critical' or 'Major'.
        search: Keyword in the summary/payload, e.g. '802.1X', 'flap', 'RADIUS'.
        include_data: True to include the full payload (longer).
    """
    conn, err = _stream_db()
    if err:
        return err
    with closing(conn):
        items = _query_events(conn, minutes, topic, serial_number, mac_address, site_id,
                              severity, search, limit, include_data)
    return json.dumps({"count": len(items), "window_minutes": minutes, "items": items},
                      ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY)
def central_stream_summary(minutes: int = 60, site_id: str | None = None) -> str:
    """Stream activity summary: event counts per topic and type, the noisiest devices and clients,
    and the latest alerts. Good for 'what happened in the last hour?'.
    """
    conn, err = _stream_db()
    if err:
        return err
    since = time.time() - max(1, int(minutes)) * 60
    where, args = "ts >= ?", [since]
    if site_id:
        where += " AND site_id = ?"
        args.append(str(site_id))
    with closing(conn):
        by_topic = conn.execute(
            f"SELECT topic, ce_type, COUNT(*) n FROM events WHERE {where} "
            "GROUP BY topic, ce_type ORDER BY n DESC LIMIT 30", args).fetchall()
        top_dev = conn.execute(
            f"SELECT serial, COUNT(*) n, MAX(summary) sample FROM events WHERE {where} AND serial IS NOT NULL "
            "GROUP BY serial ORDER BY n DESC LIMIT 10", args).fetchall()
        top_cli = conn.execute(
            f"SELECT mac, COUNT(*) n, MAX(summary) sample FROM events WHERE {where} AND mac IS NOT NULL "
            "GROUP BY mac ORDER BY n DESC LIMIT 10", args).fetchall()
        by_site = conn.execute(
            f"SELECT site_id, COUNT(*) n FROM events WHERE {where} AND site_id IS NOT NULL "
            "GROUP BY site_id ORDER BY n DESC LIMIT 10", args).fetchall()
        alerts = conn.execute(
            f"SELECT * FROM events WHERE {where} AND topic = 'alert-events' ORDER BY ts DESC LIMIT 15",
            args).fetchall()
        changes = conn.execute(
            f"SELECT * FROM events WHERE {where} AND topic = 'audit-trail-events' ORDER BY ts DESC LIMIT 10",
            args).fetchall()
    return json.dumps({
        "window_minutes": minutes,
        "events_by_topic_type": [dict(r) for r in by_topic],
        "events_by_site": [dict(r) for r in by_site],
        "noisiest_devices": [dict(r) for r in top_dev],
        "noisiest_clients": [dict(r) for r in top_cli],
        "recent_alerts": [_row(r, False) for r in alerts],
        "recent_config_changes": [_row(r, False) for r in changes],
    }, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY)
def central_troubleshoot(target: str, minutes: int = 60) -> str:
    """Troubleshoot one device or client in one call.

    Combines:
    1. The current state from the REST API (device/client details).
    2. The real-time Streaming API timeline for the target.
    3. Related context: for a client also the events of the AP it is connected to;
       plus alerts and config changes (audit trail) at the same site in the same window.

    Args:
        target: Device serial number, or client MAC address (any format).
        minutes: Timeline window (default 60 minutes).
    """
    import stream_store

    hexchars = "".join(c for c in target.lower() if c in "0123456789abcdef")
    is_mac = len(hexchars) == 12 and (
        any(sep in target for sep in ":-.") or target.lower() == hexchars
    )
    result: dict[str, Any] = {"target": target, "target_type": "client" if is_mac else "device",
                              "window_minutes": minutes}

    # 1. Current state (REST)
    if is_mac:
        mac = stream_store.normalize_mac(target)
        current = json.loads(api_get(f"network-monitoring/v1/clients/{seg(mac)}"))
    else:
        mac = None
        current = json.loads(api_get(
            "network-monitoring/v1/devices", {"filter": odata(serialNumber=target.strip()), "limit": 1}))
        if isinstance(current, dict) and isinstance(current.get("items"), list):
            current = current["items"][0] if current["items"] else {"note": "device not found in the REST API"}
    result["current_state"] = current

    site_id = None
    related_serial = None
    if isinstance(current, dict):
        site_id = current.get("siteId") or current.get("site_id")
        related_serial = current.get("connectedDeviceSerial") or current.get("associatedDeviceSerial")

    # 2 & 3. Timeline from the stream
    conn, err = _stream_db()
    if err:
        result["stream"] = json.loads(err)
        return json.dumps(result, ensure_ascii=False)
    with closing(conn):
        if is_mac:
            timeline = _query_events(conn, minutes, mac=mac, limit=200)
        else:
            timeline = _query_events(conn, minutes, serial=target, limit=200)
        if not site_id:
            site_id = next((e.get("site_id") for e in timeline if e.get("site_id")), None)
        if is_mac and not related_serial:
            related_serial = next((e.get("serial") for e in timeline if e.get("serial")), None)
        related = (_query_events(conn, minutes, serial=related_serial, limit=100)
                   if related_serial else [])
        site_alerts = (_query_events(conn, minutes, topic="alert-events", site_id=site_id, limit=30)
                       if site_id else [])
        site_changes = (_query_events(conn, minutes, topic="audit-trail-events", site_id=site_id, limit=20)
                        if site_id else _query_events(conn, minutes, topic="audit-trail-events", limit=20))

    result["site_id"] = site_id
    result["timeline"] = timeline
    if related_serial:
        result["connected_device"] = related_serial
        result["connected_device_timeline"] = [e for e in related if e not in timeline]
    result["site_alerts"] = site_alerts
    result["config_changes"] = site_changes
    if not timeline:
        result["note"] = (
            "No stream events for this target in that window. Check central_stream_status, "
            "increase 'minutes', or make sure the device has an Advanced license."
        )
    return json.dumps(result, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Configuration (New Central config API: profiles + config-assignments)
#
# Concept (same as pycentral): configuration = PROFILES at
#   network-config/v1alpha1/<profile-type>/<name>   (wlan-ssids, roles, layer2-vlan, ...)
# which are ASSIGNED to scopes (GLOBAL / SITE / DEVICE_COLLECTION / device) through
#   network-config/v1alpha1/config-assignments
#
# Write mode has two steps:
#   1. *_plan  -> validate + read the current state + diff, store as a plan (writes NOTHING)
#   2. central_config_apply(plan_id) -> execute, ONLY after the user approved the plan in chat
# Write mode is on by default; CENTRAL_WRITE_ENABLED=0 turns it off. Every apply is written to an audit log.
# ---------------------------------------------------------------------------

import re
import secrets as _secrets

import config_catalog
import threading
from pathlib import Path

# Write mode is OFF unless CENTRAL_WRITE_ENABLED=1 (production default: read-only).
WRITE_ENABLED = os.environ.get("CENTRAL_WRITE_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")
STATE_DIR = Path(os.environ.get("CENTRAL_STATE_DIR", Path.home() / ".aruba-central-mcp"))
AUDIT_LOG = Path(os.environ.get("CENTRAL_WRITE_AUDIT", STATE_DIR / "write-audit.jsonl"))
PLAN_DIR = STATE_DIR / "plans"          # plan summaries for approve.py (no secrets)
APPROVAL_DIR = STATE_DIR / "approvals"  # approvals written by approve.py
# Who approves a plan before central_config_apply writes it:
#   auto   (default) an MCP elicitation prompt when the client supports it, otherwise an approval file
#   elicit only the elicitation prompt
#   file   only an approval file written by approve.py in a terminal
#   chat   trust the approval given in the chat (lab/demo only: nothing stops the model approving itself)
APPROVAL_MODE = os.environ.get("CENTRAL_APPROVAL_MODE", "auto").strip().lower()
if APPROVAL_MODE not in ("auto", "elicit", "file", "chat"):
    print(f"[aruba-central-mcp] unknown CENTRAL_APPROVAL_MODE {APPROVAL_MODE!r}, using 'file'", file=sys.stderr)
    APPROVAL_MODE = "file"
EXPECTED_WORKSPACES = {w.strip() for w in os.environ.get("CENTRAL_EXPECTED_WORKSPACE", "").split(",") if w.strip()}
WORKSPACE_CLAIMS = tuple(c for c in (os.environ.get("CENTRAL_WORKSPACE_CLAIM", "").strip(),
                                     "platform_customer_id", "hpe_workspace_id", "workspace_id", "hpe_tenant_id",
                                     "tenant_id") if c)
CONFIG_PREFIX = "network-config/v1alpha1"
PLAN_TTL = int(os.environ.get("CENTRAL_PLAN_TTL_MINUTES", "60")) * 60
# Plans with more steps than this run in the background; poll central_config_apply_status.
APPLY_SYNC_MAX_STEPS = int(os.environ.get("CENTRAL_APPLY_SYNC_MAX_STEPS", "25"))
PROFILE_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
# Profile names: VLAN ids, port names such as 1/1/1, keys such as "PL-1ipv4". Always URL-encoded in the path.
NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-/:@+,]{1,128}$")
SECRET_KEY_RE = re.compile(r"pass|psk|secret|shared-key|private-key|^key$", re.I)
# Device functions (personas) as the configuration API expects them (pycentral v2 SUPPORTED_CONFIG_PERSONAS).
DEVICE_FUNCTIONS = ("CAMPUS_AP", "MICROBRANCH_AP", "ACCESS_SWITCH", "AGG_SWITCH", "CORE_SWITCH",
                    "BRANCH_GW", "MOBILITY_GW", "VPNC", "BRIDGE", "HYBRID_NAC", "IOT", "SERVICE_PERSONA", "ALL")
DEVICE_FUNCTION_ALIASES = {
    "AGGREGATION_SWITCH": "AGG_SWITCH", "AGGREGATION": "AGG_SWITCH", "AGG": "AGG_SWITCH",
    "ACCESS": "ACCESS_SWITCH", "CORE": "CORE_SWITCH", "AP": "CAMPUS_AP", "CAMPUS": "CAMPUS_AP",
    "GATEWAY": "BRANCH_GW", "GW": "BRANCH_GW", "MOBILITY": "MOBILITY_GW", "NAC": "SERVICE_PERSONA",
}
# Device function names as the monitoring API reports them -> config API value.
DEVICE_FUNCTION_LABELS = {
    "Campus Access Point": "CAMPUS_AP", "Micro Branch AP": "MICROBRANCH_AP", "Access Switch": "ACCESS_SWITCH",
    "Core Switch": "CORE_SWITCH", "Aggregation Switch": "AGG_SWITCH", "Mobility Gateway": "MOBILITY_GW",
    "Branch GW": "BRANCH_GW", "Branch Gateway": "BRANCH_GW", "VPN Concentrator": "VPNC", "Bridge": "BRIDGE",
    "Hybrid NAC": "HYBRID_NAC",
}


def _device_function(value: str | None, default: str | None = "CAMPUS_AP") -> str | None:
    """Normalize a device function (accepts aliases such as 'aggregation' or 'AGGREGATION_SWITCH')."""
    if value is None or str(value).strip() == "":
        return default
    v = str(value).strip()
    if v in DEVICE_FUNCTION_LABELS:
        return DEVICE_FUNCTION_LABELS[v]
    v = v.upper().replace(" ", "_").replace("-", "_")
    v = DEVICE_FUNCTION_ALIASES.get(v, v)
    if v not in DEVICE_FUNCTIONS:
        raise CentralError(f"device_function must be one of {DEVICE_FUNCTIONS} (got {value!r})")
    return v

WRITE_TOOL = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)
PLAN_TOOL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)

_plans: dict[str, dict[str, Any]] = {}
_plans_lock = threading.Lock()


def _client_or_raise() -> Any:
    global _client
    if MOCK:
        return _mock_config_client()
    if _client is None:
        _client = CentralClient()
    return _client


def redact(obj: Any, key: str = "") -> Any:
    """Hide secret values (passphrases, shared secrets, keys) in output sent to the chat."""
    if isinstance(obj, dict):
        return {k: redact(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    if key and SECRET_KEY_RE.search(key) and isinstance(obj, str) and obj and key not in ("passphrase-format", "password-policy"):
        return f"<redacted, {len(obj)} chars>"
    return obj


def _state_hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def _workspace() -> dict:
    """The GreenLake workspace the credentials belong to, read from the access token."""
    if MOCK:
        return {"workspace_id": "mock-workspace", "claim": "mock", "claim_keys": []}
    claims = _client_or_raise().token_claims()
    for k in WORKSPACE_CLAIMS:
        if claims.get(k):
            return {"workspace_id": str(claims[k]), "claim": k, "claim_keys": sorted(claims)}
    return {"workspace_id": None, "claim": None, "claim_keys": sorted(claims)}


def _check_workspace() -> str:
    """Refuse to write unless the connected workspace is a pinned one. Returns the workspace id."""
    ws = _workspace()
    if MOCK and not EXPECTED_WORKSPACES:
        return ws["workspace_id"]
    if not EXPECTED_WORKSPACES:
        raise CentralError(
            "No workspace is pinned, so writing is refused. Set CENTRAL_EXPECTED_WORKSPACE to the workspace id "
            f"this server may change (connected now: {ws['workspace_id'] or 'unknown'}; see central_whoami), "
            "or run setup.sh --live again, then restart Claude.")
    if not ws["workspace_id"]:
        raise CentralError("Could not read the workspace id from the access token (claims: "
                           + ", ".join(ws["claim_keys"]) + "). Set CENTRAL_WORKSPACE_CLAIM. Writing is refused.")
    if ws["workspace_id"] not in EXPECTED_WORKSPACES:
        raise CentralError(f"Connected to workspace {ws['workspace_id']}, but this server is pinned to "
                           f"{', '.join(sorted(EXPECTED_WORKSPACES))}. Writing is refused.")
    return ws["workspace_id"]


def _profile_path(profile_type: str, name: str | None = None) -> str:
    if not PROFILE_TYPE_RE.match(profile_type or ""):
        raise CentralError(f"invalid profile_type: {profile_type!r}")
    path = f"{CONFIG_PREFIX}/{profile_type}"
    if name not in (None, ""):
        name = str(name)
        if not NAME_RE.match(name):
            raise CentralError(f"invalid profile name: {name!r} (letters, digits, space, _ . - / : @ + ,  max 128)")
        path += "/" + _quote(name)
    return path


def _quote(s: str) -> str:
    from urllib.parse import quote

    return quote(str(s), safe="")


def _local_params(scope_id: str | None, device_function: str | None) -> dict[str, Any]:
    """LOCAL profile (owned by one scope) vs LIBRARY profile (default)."""
    if not scope_id:
        return {}
    return {"object-type": "LOCAL", "scope-id": str(scope_id),
            "device-function": _device_function(device_function)}


def _get_profile(profile_type: str, name: str, params: dict | None = None) -> dict | None:
    return _get_path(_profile_path(profile_type, name), params)


def _get_path(path: str, params: dict | None = None) -> dict | None:
    try:
        data = _client_or_raise().get(path, params or {})
        # Central answers 200 with an empty body {} for a profile that does not exist.
        return data if data else None
    except CentralError as e:
        if " 404 " in str(e) or "not found" in str(e).lower() or "does not exist" in str(e).lower():
            return None
        if " 400 " in str(e) and ("not exist" in str(e).lower() or "invalid" in str(e).lower()):
            return None
        raise


def _assignments() -> list[dict]:
    return _client_or_raise().get(f"{CONFIG_PREFIX}/config-assignments").get("config-assignment", [])


def _paged_scope(c: CentralClient, path: str) -> dict:
    """The scope list API allows at most 100 per page; read up to 10 pages."""
    items: list[dict] = []
    offset = 0
    for _ in range(10):
        body = c.get(path, {"limit": 100, "offset": offset})
        batch = body.get("items") or []
        items += batch
        offset += len(batch)
        if not batch or offset >= int(body.get("total") or 0):
            break
    return {"items": items}


def _global_scope(c: Any) -> list[dict]:
    try:
        gid = (c.get("network-config/v1/global") or {}).get("scopeId")
        if gid:
            return [{"id": str(gid), "name": "Global", "type": "GLOBAL"}]
    except CentralError:
        pass
    glob = {a["scope-id"] for a in _assignments() if a.get("scope-type") == "GLOBAL"}
    return [{"id": str(gid), "name": "Global", "type": "GLOBAL"} for gid in glob]


def _scopes(include_devices: bool = False) -> dict[str, list[dict]]:
    c = _client_or_raise()
    sites = [{"id": str(s.get("scopeId") or s.get("id")), "name": s.get("scopeName"), "type": "SITE"}
             for s in _paged_scope(c, "network-config/v1/sites").get("items", [])]
    groups = [{"id": str(g.get("scopeId") or g.get("id")), "name": g.get("scopeName"), "type": "DEVICE_COLLECTION"}
              for g in _paged_scope(c, "network-config/v1/device-groups").get("items", [])]
    out = {"global": _global_scope(c), "sites": sites, "device_groups": groups}
    if include_devices:
        out["devices"] = _device_scopes()
    return out


def _device_scopes() -> list[dict]:
    """Devices as configuration scopes (device-level / LOCAL profiles), from the device inventory."""
    c = _client_or_raise()
    items: list[dict] = []
    nxt = None
    for _ in range(10):
        body = c.get("network-monitoring/v1/device-inventory", {"limit": 500, "next": nxt})
        items += body.get("items") or []
        nxt = body.get("next")
        if not nxt:
            break
    out = []
    for d in items:
        sid = d.get("scopeId") or d.get("scope-id")
        func = d.get("deviceFunction") or ""
        out.append({"id": str(sid) if sid else None, "name": d.get("deviceName"), "serial": d.get("serialNumber"),
                    "type": "DEVICE", "device_function": DEVICE_FUNCTION_LABELS.get(func, None),
                    "device_function_label": func or None, "site": d.get("siteName"), "model": d.get("model")})
    return out


def _resolve_scope(scope: str) -> dict:
    """'global', a site name, a device group name, a scope id, or 'device:<serial or name>'."""
    s = (scope or "").strip()
    if not s:
        raise CentralError("scope is required: 'global', a site name, a device group name, a scope id, "
                           "or 'device:<serial or name>'")
    if s.lower().startswith("device:"):
        want = s.split(":", 1)[1].strip().lower()
        for d in _device_scopes():
            if want in ((d["serial"] or "").lower(), (d["name"] or "").lower(), (d["id"] or "")):
                if not d["id"]:
                    raise CentralError(f"Device {s} has no configuration scope id (is it provisioned in New Central?)")
                return d
        raise CentralError(f"Device '{want}' not found in the device inventory")
    sc = _scopes()
    if s.lower() == "global":
        if not sc["global"]:
            raise CentralError("GLOBAL scope id unknown. Use the scope id.")
        return sc["global"][0]
    for item in sc["global"] + sc["sites"] + sc["device_groups"]:
        if s == str(item["id"]) or s.lower() == (item["name"] or "").lower():
            return item
    names = [x["name"] for x in sc["sites"] + sc["device_groups"]]
    raise CentralError(f"Scope '{s}' not found. Choices: global, {', '.join(map(str, names))}, "
                       "or device:<serial>")


def _diff(old: Any, new: Any, path: str = "") -> list[str]:
    out: list[str] = []
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new)):
            if k == "uuid":
                continue
            p = f"{path}.{k}" if path else k
            if k not in new:
                continue  # PATCH: fields not sent stay unchanged
            if k not in old:
                out.append(f"+ {p} = {json.dumps(redact(new[k], k), ensure_ascii=False)}")
            elif old[k] != new[k]:
                if isinstance(old[k], dict) and isinstance(new[k], dict):
                    out += _diff(old[k], new[k], p)
                else:
                    out.append(f"~ {p}: {json.dumps(redact(old[k], k), ensure_ascii=False)} -> "
                               f"{json.dumps(redact(new[k], k), ensure_ascii=False)}")
    return out


def _step(action: str, desc: str, method: str, path: str, *, body: Any = None, params: dict | None = None,
          rollback: dict | None = None) -> dict:
    return {"action": action, "description": desc, "method": method, "path": path,
            "body": body, "params": params or {}, "rollback": rollback}


def _pre(kind: str, path: str, params: dict | None = None, **extra: Any) -> dict:
    """What Central looked like when the plan was built; checked again just before apply."""
    return {"kind": kind, "path": path, "params": params or {},
            "key": path + "?" + json.dumps(params or {}, sort_keys=True), **extra}


def _assignment_step(op: str, scope: dict, device_function: str, profile_type: str, name: str) -> dict:
    body = {"config-assignment": [{"scope-id": str(scope["id"]), "device-function": device_function,
                                   "profile-type": profile_type, "profile-instance": str(name)}]}
    verb = "Assign" if op == "assign" else "Unassign"
    desc = f"{verb} {profile_type}/{name} {'to' if op == 'assign' else 'from'} {scope['type']} '{scope['name']}' ({device_function})"
    # Unassign = DELETE config-assignments/{scope-id}/{device-function}/{profile-type}/{instance} WITHOUT a body
    # (same as pycentral delete_config_assignment; Central drops a DELETE that carries a body).
    unassign_path = f"{CONFIG_PREFIX}/config-assignments/" + "/".join(
        _quote(s) for s in (scope["id"], device_function, profile_type, name) if str(s) != "")
    pre = {"kind": "assignment", "key": "assignment:" + unassign_path, "scope_id": str(scope["id"]),
           "device_function": device_function, "profile_type": profile_type, "name": str(name),
           "expect": op != "assign"}
    if op == "assign":
        rb = {"method": "DELETE", "path": unassign_path, "body": None, "params": {}}
        s = _step(op, desc, "POST", f"{CONFIG_PREFIX}/config-assignments", body=body, rollback=rb)
    else:
        rb = {"method": "POST", "path": f"{CONFIG_PREFIX}/config-assignments", "body": body, "params": {}}
        s = _step(op, desc, "DELETE", unassign_path, rollback=rb)
    s["pre"] = pre
    return s


def _save_plan(title: str, steps: list[dict], notes: list[str]) -> str:
    plan_id = "P-" + _secrets.token_hex(3).upper()
    try:
        ws = _workspace()["workspace_id"]
    except (CentralError, httpx.HTTPError):
        ws = None
    if not (MOCK and not EXPECTED_WORKSPACES) and (not ws or ws not in EXPECTED_WORKSPACES):
        notes = notes + [f"Workspace {ws or 'unknown'} is not a pinned workspace "
                         f"({', '.join(sorted(EXPECTED_WORKSPACES)) or 'none pinned'}): apply will be refused."]
    with _plans_lock:
        now = time.time()
        for k in [k for k, v in _plans.items() if v["expires"] < now]:
            _plans.pop(k, None)
        _plans[plan_id] = {"id": plan_id, "title": title, "steps": steps, "notes": notes,
                           "created": now, "expires": now + PLAN_TTL, "applied": False,
                           "hash": _state_hash(steps), "workspace": ws}
    _write_plan_file(plan_id)
    return plan_id


def _plan_steps_view(p: dict) -> list[dict]:
    return [{"no": i + 1, "action": s["action"], "description": s["description"],
             "request": f"{s['method']} /{s['path']}",
             **({"diff": s["diff"]} if s.get("diff") else {}),
             **({"body": redact(s["body"])} if s.get("body") is not None and not s.get("diff") else {})}
            for i, s in enumerate(p["steps"])]


def _write_plan_file(plan_id: str) -> None:
    """Plan summary (secrets redacted) for approve.py; expired summaries and approvals are removed."""
    p = _plans[plan_id]
    try:
        PLAN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        now = time.time()
        for d in (PLAN_DIR, APPROVAL_DIR):
            for f in (d.glob("P-*.json") if d.exists() else []):
                try:
                    if json.loads(f.read_text()).get("expires", 0) < now:
                        f.unlink()
                except (OSError, ValueError):
                    pass
        f = PLAN_DIR / f"{plan_id}.json"
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"plan_id": plan_id, "title": p["title"], "workspace": p["workspace"], "hash": p["hash"],
                       "created": p["created"], "expires": p["expires"], "steps": _plan_steps_view(p),
                       "notes": p["notes"]}, fh, ensure_ascii=False, indent=1, default=str)
    except OSError as e:
        log(f"Could not write the plan summary for approve.py: {e}")


def _approve_cmd(plan_id: str) -> str:
    return f"{sys.executable} {Path(__file__).with_name('approve.py')} {plan_id}"


def _plan_view(plan_id: str) -> dict:
    p = _plans[plan_id]
    return {
        "plan_id": plan_id,
        "title": p["title"],
        "write_mode": "ENABLED" if WRITE_ENABLED else "DISABLED (default; set CENTRAL_WRITE_ENABLED=1 to allow writes)",
        "workspace": p.get("workspace"),
        "approval": APPROVAL_MODE,
        "expires_in_minutes": int((p["expires"] - time.time()) / 60),
        "steps": _plan_steps_view(p),
        "notes": p["notes"],
        "next": (("Show this plan to the user and ask for explicit approval. Once the user approves, "
                  f"call central_config_apply(plan_id='{plan_id}'). Never apply without the user's approval. "
                  "(CENTRAL_APPROVAL_MODE=chat: lab/demo only.)") if APPROVAL_MODE == "chat" else
                 ("Show this plan to the user. If they want to go ahead, call "
                  f"central_config_apply(plan_id='{plan_id}'): the server then asks the user to approve it outside "
                  "the chat (an approval prompt in the app, or this command in a terminal: "
                  f"{_approve_cmd(plan_id)}). Your own confirmation does not count as approval.")),
    }


def _audit(entry: dict) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a") as f:
            f.write(json.dumps(redact(entry), ensure_ascii=False, default=str) + "\n")
    except OSError as e:
        log(f"Could not write the audit log: {e}")


def _err(e: Exception) -> str:
    return json.dumps({"error": str(e)}, ensure_ascii=False)


# --- Mock configuration API (CENTRAL_MOCK=1): in-memory profiles, scopes and assignments ---


class MockConfigClient:
    """Enough of the configuration API to exercise plan -> apply -> rollback offline.

    A body containing {"__mock_fail__": true} makes that request fail (to test rollback)."""

    def __init__(self) -> None:
        self.profiles: dict[tuple, Any] = {
            ("ntp", "Aruba-ntp", ""): {"name": "Aruba-ntp", "server": [{"address": "pool.ntp.org", "iburst": True}]},
            ("stp", "Aruba-stp", ""): {"name": "Aruba-stp", "mode": "MSTP", "priority": 8},
            ("layer2-vlan", "1", ""): {"vlan": 1, "name": "DEFAULT_VLAN_1"},
            ("lacp", "", ""): {"system-priority": 65534},
        }
        self.assignments: list[dict] = [
            {"scope-id": "1000", "scope-name": "Global", "scope-type": "GLOBAL", "device-function": "ACCESS_SWITCH",
             "profile-type": "ntp", "profile-instance": "Aruba-ntp"},
        ]
        self.sites = [{"scopeId": "2001", "scopeName": "HQ-Jakarta"}, {"scopeId": "2003", "scopeName": "Branch-Surabaya"}]
        self.groups = [{"scopeId": "3001", "scopeName": "Access-Switches"}]
        self.devices = [
            {"serialNumber": "SGXXSW0303", "deviceName": "SW-SBY-ACC-03", "scopeId": "4001",
             "deviceFunction": "Access Switch", "siteName": "Branch-Surabaya", "model": "CX-6200F"},
            {"serialNumber": "SGXXSW0001", "deviceName": "SW-HQ-CORE-01", "scopeId": "4002",
             "deviceFunction": "Core Switch", "siteName": "HQ-Jakarta", "model": "CX-8325"},
        ]

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self.request("GET", path, params)

    @staticmethod
    def _local(params: dict | None) -> str:
        p = params or {}
        return f"{p.get('scope-id')}/{p.get('device-function')}" if p.get("object-type") == "LOCAL" else ""

    def request(self, method: str, path: str, params: dict[str, Any] | None = None, body: Any = None,
                files: Any = None) -> Any:
        from urllib.parse import unquote

        path = path.lstrip("/")
        if isinstance(body, dict) and body.get("__mock_fail__"):
            raise CentralError(f"Central API 400 for {method} /{path}. Invalid parameter or filter. "
                               "Detail: mock failure requested")
        if path == "network-config/v1/global":
            return {"scopeId": "1000"}
        if path == "network-config/v1/sites" and method == "POST":
            sid = str(2100 + len(self.sites))
            self.sites.append({"scopeId": sid, "scopeName": body["name"]})
            return {"items": [sid]}
        if path == "network-config/v1/sites/bulk" and method == "DELETE":
            ids = {i["id"] for i in (body or {}).get("items", [])}
            self.sites = [x for x in self.sites if x["scopeId"] not in ids]
            return {}
        if path in ("network-config/v1/sites", "network-config/v1/device-groups"):
            items = self.sites if path.endswith("sites") else self.groups
            return {"items": items, "total": len(items)}
        if path == "network-monitoring/v1/device-inventory":
            return {"items": self.devices, "total": len(self.devices), "next": None}
        prefix = f"{CONFIG_PREFIX}/"
        if not path.startswith(prefix):
            raise CentralError(f"Central API 404 for {method} /{path}. Resource not found. Detail: mock")
        rest = path[len(prefix):].split("/")
        ptype, name = rest[0], unquote("/".join(rest[1:])) if len(rest) > 1 else ""
        if ptype == "config-assignments":
            return self._assignments(method, rest[1:], body, params)
        if ptype == "policy-groups" and method == "PATCH":
            return {}
        key = (ptype, name, self._local(params))
        if method == "GET":
            if name or key in self.profiles:
                return self.profiles.get(key) or {}
            items = [v for (t, n, l), v in self.profiles.items() if t == ptype and l == self._local(params) and n]
            if not items and ptype not in {k[0] for k in self.profiles} and config_catalog.by_type(ptype) is None:
                raise CentralError(f"Central API 404 for GET /{path}. Resource not found. Detail: mock")
            return {ptype: items}
        if method == "POST":
            if key in self.profiles:
                raise CentralError(f"Central API 400 for POST /{path}. Detail: already exists")
            self.profiles[key] = body
            return {}
        if method in ("PATCH", "PUT"):
            if method == "PATCH" and isinstance(self.profiles.get(key), dict) and isinstance(body, dict):
                self.profiles[key] = {**self.profiles[key], **body}
            else:
                self.profiles[key] = body
            return {}
        if method == "DELETE":
            if key not in self.profiles:
                raise CentralError(f"Central API 404 for DELETE /{path}. Resource not found. Detail: mock")
            self.profiles.pop(key)
            return {}
        raise CentralError(f"mock: unsupported {method} /{path}")

    def _assignments(self, method: str, segs: list[str], body: Any, params: dict | None) -> Any:
        from urllib.parse import unquote

        if method == "GET":
            return {"config-assignment": list(self.assignments)}
        if method == "POST":
            for a in (body or {}).get("config-assignment", []):
                sid = a["scope-id"]
                name = next((s["scopeName"] for s in self.sites + self.groups if s["scopeId"] == sid), None)
                stype = "GLOBAL" if sid == "1000" else ("SITE" if any(s["scopeId"] == sid for s in self.sites)
                                                        else "DEVICE" if sid.startswith("4") else "DEVICE_COLLECTION")
                self.assignments.append({**a, "scope-name": name or ("Global" if sid == "1000" else sid),
                                         "scope-type": stype})
            return {}
        if method == "DELETE":
            segs = [unquote(s) for s in segs]
            sid, df, ptype = segs[0], segs[1], segs[2]
            inst = segs[3] if len(segs) > 3 else ""
            before = len(self.assignments)
            self.assignments = [a for a in self.assignments if not (
                a["scope-id"] == sid and a["device-function"] == df and a["profile-type"] == ptype
                and str(a.get("profile-instance", "")) == inst)]
            if len(self.assignments) == before:
                raise CentralError("Central API 404 for DELETE config-assignments. Detail: mock, no such assignment")
            return {}
        raise CentralError(f"mock: unsupported {method} config-assignments")


_mock_cfg: MockConfigClient | None = None


def _mock_config_client() -> MockConfigClient:
    global _mock_cfg
    if _mock_cfg is None:
        _mock_cfg = MockConfigClient()
    return _mock_cfg


# --- Tools: read config ---


@mcp.tool(annotations=READ_ONLY)
def central_config_scopes(include_devices: bool = False) -> str:
    """Configuration scopes: Global, sites and device groups (with scope ids); devices on request.

    Used to decide where a profile (SSID, VLAN, role, ...) is assigned. include_devices=True also lists
    every device with its scope id and device function, for device-level (LOCAL) profiles such as
    management IPs, SVI addresses or VSX keepalive ('device:<serial>' in the plan tools).
    """
    try:
        return json.dumps(_scopes(include_devices), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


def _read_params(scope_id: str | None, device_function: str | None, local_scope: str | None) -> dict:
    if local_scope:
        sc = _resolve_scope(local_scope)
        return _local_params(sc["id"], device_function or sc.get("device_function"))
    return _local_params(scope_id, device_function)


@mcp.tool(annotations=READ_ONLY)
def central_config_list(profile_type: str, scope_id: str | None = None, device_function: str | None = None,
                        local_scope: str | None = None) -> str:
    """List New Central configuration profiles of one type (read-only, secrets hidden).

    Use it to learn the JSON schema of a profile type before planning a change (default profiles such as
    'Aruba-ntp' or 'Aruba-stp' are good templates). See central_config_catalog for profile types.

    Args:
        profile_type: Profile type, e.g. 'layer2-vlan', 'stp', 'sw-port-profiles', 'portchannels', 'ntp',
            'vsx-profiles', 'ospfv2', 'bgp', 'auth-servers', 'roles', 'policies', 'wlan-ssids'.
        local_scope: list the LOCAL profiles of one scope, e.g. 'device:<serial>' or a site name.
        scope_id / device_function: same with a raw scope id.
    """
    try:
        data = _client_or_raise().get(_profile_path(profile_type),
                                      _read_params(scope_id, device_function, local_scope))
        return json.dumps(redact(data), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_get(profile_type: str, name: str | None = None, scope_id: str | None = None,
                       device_function: str | None = None, local_scope: str | None = None) -> str:
    """One configuration profile (e.g. profile_type='wlan-ssids', name='CORP'). Secrets are hidden.

    Leave name empty for single-instance profiles (e.g. 'lacp', 'ip-routing', 'system-info').
    local_scope='device:<serial>' reads the device's LOCAL profile.
    """
    try:
        params = _read_params(scope_id, device_function, local_scope)
        if not name:
            data = _client_or_raise().get(_profile_path(profile_type), params)
        else:
            data = _get_profile(profile_type, name, params)
        if not data:
            return _err(CentralError(f"{profile_type}/{name or ''} not found"))
        return json.dumps(redact(data), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_assignments(profile_type: str | None = None, scope: str | None = None,
                               name: str | None = None) -> str:
    """Which profile is assigned to which scope (config-assignments). Optional filters by type/scope/name."""
    try:
        rows = _assignments()
        if profile_type:
            rows = [r for r in rows if r.get("profile-type") == profile_type]
        if name:
            rows = [r for r in rows if r.get("profile-instance") == name]
        if scope:
            s = scope.lower()
            rows = [r for r in rows if s in (str(r.get("scope-id")), (r.get("scope-name") or "").lower(),
                                             (r.get("scope-type") or "").lower())]
        return json.dumps({"count": len(rows), "assignments": rows}, ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


# --- Tools: plan (write nothing) ---


def _op_key(profile_type: str, name: Any, params: dict) -> tuple:
    return (profile_type, str(name or ""), params.get("scope-id", ""), params.get("device-function", ""))


def _new_ctx() -> dict:
    # Planned state inside one batch, so later operations see the effect of earlier ones.
    return {"profiles": {}, "assign_add": set(), "assign_del": set(), "_assignments": None}


def _ctx_assignments(ctx: dict) -> list[dict]:
    if ctx["_assignments"] is None:
        ctx["_assignments"] = _assignments()
    return ctx["_assignments"]


def _ctx_profile(ctx: dict, profile_type: str, name: Any, params: dict) -> dict | None:
    k = _op_key(profile_type, name, params)
    if k in ctx["profiles"]:
        return ctx["profiles"][k]
    if name in (None, ""):
        cur = _client_or_raise().get(_profile_path(profile_type), params)
        return cur if cur else None
    return _get_profile(profile_type, str(name), params)


def _is_assigned(ctx: dict, sc: dict, device_function: str, profile_type: str, name: Any) -> bool:
    a_key = (str(sc["id"]), device_function, profile_type, str(name or ""))
    if a_key in ctx["assign_add"]:
        return True
    if a_key in ctx["assign_del"]:
        return False
    return any(a.get("profile-type") == profile_type and str(a.get("profile-instance", "")) == str(name or "")
               and str(a.get("scope-id")) == str(sc["id"]) and a.get("device-function") == device_function
               for a in _ctx_assignments(ctx))


def _build_op(op: dict, ctx: dict) -> tuple[list[dict], list[str], str]:
    """Turn one operation into plan steps. Reads Central to validate; writes nothing."""
    action = (op.get("action") or "").strip().lower()
    if action not in ("create", "update", "upsert", "delete", "assign", "unassign"):
        raise CentralError(f"action must be create|update|upsert|delete|assign|unassign (got {action!r})")
    profile_type = (op.get("profile_type") or "").strip()
    if not profile_type and op.get("feature"):
        hits = config_catalog.find(op["feature"])
        if len(hits) != 1:
            raise CentralError(f"feature {op['feature']!r} matches {[h['profile_type'] for h in hits] or 'nothing'}; "
                               "set profile_type explicitly")
        profile_type = hits[0]["profile_type"]
    cat = config_catalog.by_type(profile_type)
    name = op.get("name")
    name = "" if name is None else str(name)
    if name == "" and cat and not cat["singleton"] and profile_type != "policy-groups":
        raise CentralError(f"name is required for {profile_type} (it is not a single-instance profile)")
    singleton = bool(cat and cat["singleton"]) or name == ""
    body = op.get("body")
    scope = op.get("scope")
    device_function = _device_function(op.get("device_function"), None)

    # LOCAL (scope-owned) profile: local_scope='device:<serial>' / site name / scope id, or local_scope_id.
    local_sc = None
    if op.get("local_scope"):
        local_sc = _resolve_scope(str(op["local_scope"]))
    elif op.get("local_scope_id"):
        local_sc = {"id": str(op["local_scope_id"]), "name": str(op["local_scope_id"]), "type": "SCOPE"}
    if device_function is None:
        device_function = (local_sc or {}).get("device_function") or "CAMPUS_AP"
    params = _local_params(local_sc["id"], device_function) if local_sc else {}
    path = _profile_path(profile_type, name or None)
    label = f"{profile_type}/{name}" if name else profile_type
    if local_sc:
        label += f" (LOCAL @ {local_sc.get('type')} {local_sc.get('name') or local_sc['id']})"
    steps: list[dict] = []
    notes: list[str] = []
    if cat and cat["source"] == "guess":
        notes.append(f"'{profile_type}' is not confirmed in the API reference; check it with central_config_discover "
                     "if a step fails with 404.")

    if profile_type == "policy-groups":
        if action in ("assign", "unassign"):
            raise CentralError("policy-groups is assigned once at Global (already done); assign the "
                               "'policies' profile to scopes instead.")
        if not name:
            raise CentralError("policy-groups needs name = the policy name")
        current = _ctx_profile(ctx, profile_type, name, {})
        group_path = _profile_path(profile_type)
        entry = {"name": name, "position": (body or {}).get("position")}
        if action in ("create", "upsert") and current is None:
            pol_k = _op_key("policies", name, {})
            if ctx["profiles"].get(pol_k) is None and _get_profile("policies", name) is None:
                raise CentralError(f"policies/{name} does not exist. Create the policy first.")
            if not isinstance(entry["position"], int) or not 1 <= entry["position"] <= 2000:
                raise CentralError("body.position is required (1-2000; lower is evaluated first, "
                                   "sys_allow_all is at 1999)")
            s = _step("create", f"Add '{name}' to the policy group at position {entry['position']}",
                      "PATCH", group_path, body={"policy-group": {"policy-group-list": [entry]}},
                      rollback={"method": "DELETE", "path": path, "params": {}, "body": None})
            s["pre"] = _pre("absent", path)
            steps.append(s)
            ctx["profiles"][_op_key(profile_type, name, {})] = entry
        elif action in ("update", "upsert"):
            if current is None:
                raise CentralError(f"'{name}' is not in the policy group")
            if not isinstance(entry["position"], int) or entry["position"] == current.get("position"):
                raise CentralError("body.position is required and must differ from the current one")
            s = _step("update", f"Move '{name}' in the policy group to position {entry['position']}",
                      "PATCH", group_path, body={"policy-group": {"policy-group-list": [entry]}},
                      rollback={"method": "PATCH", "path": group_path, "params": {},
                                "body": {"policy-group": {"policy-group-list": [
                                    {"name": name, "position": current.get("position")}]}}})
            s["diff"] = [f"~ position: {current.get('position')} -> {entry['position']}"]
            s["pre"] = _pre("fields", path, fields={"position": current.get("position")})
            steps.append(s)
            ctx["profiles"][_op_key(profile_type, name, {})] = entry
        elif action == "create":
            raise CentralError(f"'{name}' is already in the policy group (position {current.get('position')}).")
        else:  # delete
            if current is None:
                raise CentralError(f"'{name}' is not in the policy group")
            if name.startswith("sys_") or name == "System Default GW Policy":
                raise CentralError("System entries may not be removed")
            s = _step("delete", f"Remove '{name}' from the policy group", "DELETE", path,
                      rollback={"method": "PATCH", "path": group_path, "params": {},
                                "body": {"policy-group": {"policy-group-list": [dict(current)]}}})
            s["pre"] = _pre("hash", path, hash=_state_hash(current))
            steps.append(s)
            ctx["profiles"][_op_key(profile_type, name, {})] = None
        notes.append("The policy group is one GLOBAL list for every device. Only this entry is sent; "
                     "after applying, check with central_config_list('policy-groups') that the other entries are intact.")
        return steps, notes, f"{action} {label}"

    current = _ctx_profile(ctx, profile_type, name, params) if action in ("create", "update", "upsert", "delete") else None
    if action == "upsert":
        action = "update" if current is not None else "create"
    k = _op_key(profile_type, name, params)

    if action == "create":
        if current is not None:
            raise CentralError(f"{label} already exists. Use action='update' or 'upsert'.")
        if not body:
            raise CentralError(f"body is required to create {label}")
        method = "PATCH" if singleton and not name else "POST"
        s = _step("create", f"Create {label}", method, path, body=body, params=params,
                  rollback={"method": "DELETE", "path": path, "params": params, "body": None})
        s["pre"] = _pre("absent", path, params)
        steps.append(s)
        ctx["profiles"][k] = body
        if scope:
            sc = _resolve_scope(scope)
            df = sc.get("device_function") if sc.get("type") == "DEVICE" and not op.get("device_function") else device_function
            steps.append(_assignment_step("assign", sc, df, profile_type, name))
            ctx["assign_add"].add((str(sc["id"]), df, profile_type, name))
    elif action == "update":
        if current is None:
            raise CentralError(f"{label} not found")
        if not body:
            raise CentralError(f"body is required to update {label} (only the fields to change)")
        d = _diff(current, body)
        if not d:
            notes.append(f"{label}: no change compared with the current configuration, skipped.")
        else:
            s = _step("update", f"Update {label} ({len(d)} field)", "PATCH", path, body=body, params=params,
                      rollback={"method": "PATCH", "path": path, "params": params,
                                "body": {kk: current[kk] for kk in body if kk in current}})
            s["diff"] = d
            s["pre"] = _pre("fields", path, params, fields={kk: current.get(kk) for kk in body})
            steps.append(s)
            merged = dict(current)
            merged.update(body)
            ctx["profiles"][k] = merged
            if any(isinstance(v, list) or (isinstance(v, dict) and any(isinstance(x, list) for x in v.values()))
                   for v in body.values()):
                notes.append(f"{label}: the body holds a list. Central's PATCH MERGES list items by key: old items "
                             "that are not sent stay, and fields not named in a new item keep their old value. Name "
                             "every field explicitly, then check with central_config_get after applying.")
        if scope:
            sc = _resolve_scope(scope)
            df = sc.get("device_function") if sc.get("type") == "DEVICE" and not op.get("device_function") else device_function
            if not _is_assigned(ctx, sc, df, profile_type, name):
                steps.append(_assignment_step("assign", sc, df, profile_type, name))
                ctx["assign_add"].add((str(sc["id"]), df, profile_type, name))
    elif action == "delete":
        if current is None:
            raise CentralError(f"{label} not found")
        if profile_type == "role-gpids" and _get_profile("roles", name) is not None:
            raise CentralError(f"Delete roles/{name} first: Central refuses to delete the gpid before its role, "
                               "and the gpid is deleted automatically with the role.")
        if profile_type == "wlan-ssids":
            notes.append(f"Role '{current.get('auto-default-role')}' is not deleted with it. Delete it separately "
                         "if no other SSID uses it; its gpid goes with it automatically.")
        if not params:
            linked = [a for a in _ctx_assignments(ctx)
                      if a.get("profile-type") == profile_type and str(a.get("profile-instance", "")) == name
                      and (str(a.get("scope-id")), a.get("device-function"), profile_type, name) not in ctx["assign_del"]]
            for a in linked:
                sc = {"id": a["scope-id"], "name": a.get("scope-name"), "type": a.get("scope-type")}
                steps.append(_assignment_step("unassign", sc, a["device-function"], profile_type, name))
                ctx["assign_del"].add((str(a["scope-id"]), a["device-function"], profile_type, name))
            if linked:
                notes.append(f"{label} is used by {len(linked)} scope(s); it is unassigned before it is deleted.")
        s = _step("delete", f"Delete {label}", "DELETE", path, params=params)
        s["backup"] = current
        s["pre"] = _pre("hash", path, params, hash=_state_hash(current))
        steps.append(s)
        ctx["profiles"][k] = None
        notes.append(f"Deleting {label} CANNOT be rolled back automatically. The old configuration is kept in the "
                     "audit log.")
    else:  # assign / unassign
        if not scope:
            raise CentralError("scope is required for assign/unassign")
        sc = _resolve_scope(scope)
        df = sc.get("device_function") if sc.get("type") == "DEVICE" and not op.get("device_function") else device_function
        exists = _is_assigned(ctx, sc, df, profile_type, name)
        if action == "assign" and exists:
            notes.append(f"{label} is already assigned to {sc['type']} '{sc['name']}' ({df}); skipped.")
        elif action == "unassign" and not exists:
            raise CentralError(f"No assignment of {label} at {sc['type']} '{sc['name']}' ({df})")
        else:
            steps.append(_assignment_step(action, sc, df, profile_type, name))
            (ctx["assign_add"] if action == "assign" else ctx["assign_del"]).add((str(sc["id"]), df, profile_type, name))
    return steps, notes, f"{action} {label}"


@mcp.tool(annotations=PLAN_TOOL)
def central_config_plan(
    action: Literal["create", "update", "upsert", "delete", "assign", "unassign"],
    profile_type: str,
    name: str | None = None,
    body: dict[str, Any] | None = None,
    scope: str | None = None,
    device_function: str | None = None,
    local_scope: str | None = None,
    local_scope_id: str | None = None,
) -> str:
    """Plan ONE configuration change (profile CRUD or assign/unassign). Writes nothing yet.

    Works for every New Central profile type (switch, AP, gateway): see central_config_catalog for the
    profile type of a feature (VLAN, STP, LAG, OSPF, BGP, VSX, DHCP, AAA, ...). For several changes, e.g. a
    whole LLD, use central_config_plan_batch instead (one plan, one approval, rollback across all steps).

    Returns a plan_id, a summary and a diff. Show it to the user; apply only with central_config_apply
    after the user approves.

    Args:
        action: create | update (PATCH, only the fields sent) | upsert (create or update) | delete |
            assign | unassign.
        profile_type: e.g. 'layer2-vlan', 'stp', 'sw-port-profiles', 'portchannels', 'ospfv2', 'bgp',
            'vsx-profiles', 'dhcp-relay', 'auth-servers', 'roles', 'policies', 'wlan-ssids'.
        name: profile name (layer2-vlan: the VLAN id; ethernet-interfaces: the port, e.g. '1/1/1').
            Leave empty for single-instance profiles (e.g. 'lacp', 'ip-routing', 'system-info').
        body: profile JSON for create/update. Learn the schema from an existing profile first
            (central_config_list / central_config_get, e.g. the default 'Aruba-stp' or 'Aruba-ntp').
        scope: assign target -> 'global', a site name, a device group name, a scope id, or
            'device:<serial>'. With create/update the profile is assigned right away.
        device_function: ACCESS_SWITCH | AGG_SWITCH | CORE_SWITCH | CAMPUS_AP | MICROBRANCH_AP | BRANCH_GW |
            MOBILITY_GW | VPNC | ... (aliases: access, aggregation, core, ap, gateway). Default CAMPUS_AP,
            or the device's own function for a device scope.
        local_scope: make it a LOCAL profile owned by one scope, e.g. 'device:SG12345678' for per-device
            values (management IP, SVI IPs, VSX keepalive) or a site name.
        local_scope_id: same as local_scope but with a raw scope id.
    """
    try:
        op = {"action": action, "profile_type": profile_type, "name": name, "body": body, "scope": scope,
              "device_function": device_function, "local_scope": local_scope, "local_scope_id": local_scope_id}
        steps, notes, title = _build_op(op, _new_ctx())
        if not steps:
            return json.dumps({"result": "NOTHING_TO_DO", "notes": notes}, ensure_ascii=False)
        plan_id = _save_plan(title, steps, notes)
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


MAX_BATCH_OPS = 500


@mcp.tool(annotations=PLAN_TOOL)
def central_config_plan_batch(operations: list[dict[str, Any]], title: str = "Configuration batch",
                              order: Literal["as_given", "dependency"] = "as_given") -> str:
    """Plan MANY configuration changes as ONE plan (e.g. a whole Low Level Design). Writes nothing yet.

    Typical LLD flow: read the document -> map every item to a profile type with central_config_catalog ->
    read existing/default profiles to learn each JSON schema -> call this tool with all operations ->
    show the plan to the user -> central_config_apply(plan_id) after explicit approval. If any step fails
    during apply, every step already done is rolled back.

    Each operation is a dict with the same fields as central_config_plan:
      {"action": "create|update|upsert|delete|assign|unassign", "profile_type": "layer2-vlan",
       "name": "10", "body": {...}, "scope": "global | <site> | <device group> | device:<serial>",
       "device_function": "ACCESS_SWITCH", "local_scope": "device:<serial>"}
    'feature' (e.g. "vlan", "ospf", "lag") may replace profile_type when it maps to one type.
    Later operations see the planned result of earlier ones (create then update/assign in one batch works).

    Args:
        operations: list of operations (max 500).
        title: short plan title shown to the user, e.g. "LLD Site-A access layer".
        order: as_given (default) keeps your order; dependency sorts by category so referenced objects
            come first (system, security, roles/policy, VLANs, routing, interfaces, HA, services, wireless,
            gateway) and deletes run last in reverse order.
    """
    try:
        if not operations:
            raise CentralError("operations is empty")
        if len(operations) > MAX_BATCH_OPS:
            raise CentralError(f"At most {MAX_BATCH_OPS} operations per batch; split the LLD into several plans")
        ops = list(enumerate(operations, 1))
        if order == "dependency":
            def rank(item: tuple[int, dict]) -> tuple:
                i, o = item
                pt = o.get("profile_type") or ""
                if not pt and o.get("feature"):
                    hits = config_catalog.find(o["feature"])
                    pt = hits[0]["profile_type"] if len(hits) == 1 else ""
                cat = config_catalog.by_type(pt)
                cidx = config_catalog.APPLY_ORDER.index(cat["category"]) if cat and cat["category"] in config_catalog.APPLY_ORDER else 50
                act = (o.get("action") or "").lower()
                if act in ("delete", "unassign"):
                    return (2, -cidx, -i)
                return (1 if act == "assign" else 0, cidx, i)
            ops.sort(key=rank)
        ctx = _new_ctx()
        steps: list[dict] = []
        notes: list[str] = []
        errors: list[dict] = []
        summary: list[str] = []
        for i, op in ops:
            if not isinstance(op, dict):
                errors.append({"operation": i, "error": "must be an object"})
                continue
            try:
                s, n, t = _build_op(op, ctx)
                for st in s:
                    st["op"] = i
                steps += s
                notes += [f"[op {i}] {x}" for x in n]
                summary.append(f"op {i}: {t} -> {len(s)} step(s)")
            except (CentralError, httpx.HTTPError) as e:
                errors.append({"operation": i, "op": {k: v for k, v in op.items() if k != "body"}, "error": str(e)})
        if errors:
            return json.dumps({"result": "INVALID", "errors": errors,
                               "hint": "Fix these operations and call central_config_plan_batch again. "
                                       "Nothing was planned or written.",
                               "valid_operations": summary}, ensure_ascii=False)
        if not steps:
            return json.dumps({"result": "NOTHING_TO_DO", "notes": notes}, ensure_ascii=False)
        plan_id = _save_plan(title, steps, notes)
        view = _plan_view(plan_id)
        view["operations"] = summary
        return json.dumps(view, ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


RAW_ALLOWED = ("network-config/v1/", "network-config/v1alpha1/")


@mcp.tool(annotations=PLAN_TOOL)
def central_config_raw_plan(method: Literal["POST", "PUT", "PATCH", "DELETE"], path: str,
                            body: dict[str, Any] | None = None, params: dict[str, str] | None = None,
                            description: str = "",
                            rollback: dict[str, Any] | None = None) -> str:
    """Plan a raw configuration API call for anything without a profile workflow (writes nothing yet).

    For example: create a site or device group (network-config/v1/sites, device-groups), persona assignment,
    config checkpoints, profile rename, sub-resources such as stacks/<name>/members/<n>. Only
    network-config/ paths are allowed. Prefer central_config_plan / _batch for profiles: they read the
    current state, build a diff and a rollback. Here the rollback is only what you pass in 'rollback'
    ({"method": ..., "path": ..., "body": ..., "params": ...}).
    """
    try:
        p = path.strip().lstrip("/")
        if ".." in p or "://" in p or not p.startswith(RAW_ALLOWED):
            raise CentralError(f"path must start with one of {RAW_ALLOWED}")
        rb = None
        if rollback:
            rp = str(rollback.get("path", "")).lstrip("/")
            if not rp.startswith(RAW_ALLOWED) or ".." in rp:
                raise CentralError("rollback.path must be a network-config/ path")
            rb = {"method": str(rollback.get("method", "DELETE")).upper(), "path": rp,
                  "body": rollback.get("body"), "params": rollback.get("params") or {}}
        desc = description or f"{method} /{p}"
        steps = [_step("raw", desc, method, p, body=body, params=params or {}, rollback=rb)]
        notes = ["Raw API call: Central validates the body only when it is applied."]
        if not rb:
            notes.append("No rollback given: if a later step fails, this call is not undone automatically.")
        plan_id = _save_plan(desc, steps, notes)
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


def _site_body(site: dict) -> dict:
    from datetime import datetime
    from zoneinfo import ZoneInfo

    name = str(site.get("name") or "").strip()
    if not name:
        raise CentralError("site.name is required")
    missing = [k for k in ("address", "city", "state", "country", "zipcode", "timezone", "latitude", "longitude")
               if site.get(k) in (None, "")]
    if missing:
        raise CentralError(f"site '{name}' is missing {missing} (Central requires a full address, an IANA "
                           "timezone such as 'Asia/Jakarta', and latitude/longitude)")
    try:
        now = datetime.now(ZoneInfo(str(site["timezone"])))
    except Exception:
        raise CentralError(f"site '{name}': unknown timezone {site['timezone']!r} (use an IANA name, e.g. Asia/Jakarta)")
    return {"name": name, "address": site["address"], "city": site["city"], "state": site["state"],
            "country": site["country"], "zipcode": str(site["zipcode"]),
            "timezone": {"rawOffset": int(now.utcoffset().total_seconds() * 1000), "timezoneId": str(site["timezone"]),
                         "timezoneName": now.tzname()},
            "latitude": float(site["latitude"]), "longitude": float(site["longitude"])}


@mcp.tool(annotations=PLAN_TOOL)
def central_site_plan_create(sites: list[dict[str, Any]]) -> str:
    """Plan creating sites (configuration scopes) in an empty or existing Central. Writes nothing yet.

    Sites are the scopes that profiles are assigned to, so create them first (one plan), apply it, then
    plan the configuration batches. Devices are placed in a site later, when they are claimed.

    Each site: {"name": "HQ-BLDG-A", "address": "...", "city": "...", "state": "...", "country": "...",
    "zipcode": "...", "timezone": "Asia/Jakarta", "latitude": -6.2, "longitude": 106.8}.
    Country/state/city follow ISO 3166 names as Central expects (e.g. country "Indonesia").
    """
    try:
        if not sites:
            raise CentralError("sites is empty")
        existing = {(x.get("scopeName") or "").lower()
                    for x in _paged_scope(_client_or_raise(), "network-config/v1/sites").get("items", [])}
        steps, notes = [], []
        for site in sites:
            body = _site_body(site)
            if body["name"].lower() in existing:
                notes.append(f"Site '{body['name']}' already exists; skipped.")
                continue
            steps.append(_step("create", f"Create site '{body['name']}' ({body['city']}, {body['country']})", "POST",
                               "network-config/v1/sites", body=body,
                               rollback={"kind": "site_delete", "name": body["name"]}))
        if not steps:
            return json.dumps({"result": "NOTHING_TO_DO", "notes": notes}, ensure_ascii=False)
        notes.append("Apply this plan before planning profiles that are assigned to these sites.")
        plan_id = _save_plan(f"Create {len(steps)} site(s)", steps, notes)
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_catalog(feature: str | None = None, device_function: str | None = None,
                           category: str | None = None) -> str:
    """Which New Central profile type holds a feature, and for which device functions (offline lookup).

    Covers switches (access / aggregation / core), APs and gateways: system (NTP, DNS, hostname, admin
    users), interfaces (port profiles, LAG/LACP, management/VLAN/loopback interfaces), VLANs & L2 (VLAN, STP,
    VRRP, loop protect), HA (VSX, VSF), routing (VRF, static routes, OSPF, BGP, route maps, prefix lists,
    EVPN), network services (DHCP pool/server/relay/snooping), security & AAA (RADIUS/TACACS, server groups,
    AAA, 802.1X, MAC auth, UBT, port security), roles & policies, wireless and gateway.

    Args:
        feature: e.g. "vlan", "ospf", "lag", "dhcp relay", "admin user", or a profile type.
        device_function: filter, e.g. ACCESS_SWITCH, AGG_SWITCH, CORE_SWITCH, CAMPUS_AP, BRANCH_GW.
        category: filter, one of the returned 'categories'.
    """
    try:
        rows = config_catalog.find(feature) if feature else list(config_catalog.CATALOG)
        if device_function:
            df = _device_function(device_function)
            rows = [r for r in rows if df in r["applies_to"]]
        if category:
            rows = [r for r in rows if r["category"] == category]
        return json.dumps({
            "count": len(rows), "categories": config_catalog.CATEGORIES, "profiles": rows,
            "how_to": ("Read an existing or default profile of that type (central_config_list / central_config_get) "
                       "to learn its JSON, then plan with central_config_plan or central_config_plan_batch. "
                       "source='guess' entries: confirm with central_config_discover first."),
        }, ensure_ascii=False)
    except CentralError as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_discover(category: str | None = None, profile_types: list[str] | None = None,
                            include_guesses: bool = True) -> str:
    """Check against the live tenant which catalog profile types exist and how many profiles each holds.

    One GET per profile type (read-only). Use it once per tenant, or after a 404 on a profile type.
    Returns per type: available (true/false), count of library profiles, sample names, or the error.
    """
    try:
        c = _client_or_raise()
        rows = list(config_catalog.CATALOG)
        if category:
            rows = [r for r in rows if r["category"] == category]
        if profile_types:
            known = {r["profile_type"] for r in rows}
            rows = [r for r in rows if r["profile_type"] in profile_types]
            rows += [{"key": t, "profile_type": t, "category": "custom", "source": "user", "singleton": False}
                     for t in profile_types if t not in known]
        if not include_guesses:
            rows = [r for r in rows if r["source"] != "guess"]
        out = []
        for r in rows:
            item = {"profile_type": r["profile_type"], "feature": r["key"], "category": r["category"],
                    "catalog_source": r["source"]}
            try:
                data = c.get(_profile_path(r["profile_type"]), {})
                names = _profile_names(data)
                item.update({"available": True, "count": len(names), "sample": names[:5]})
            except CentralError as e:
                msg = str(e)
                item.update({"available": False if (" 404 " in msg or " 400 " in msg) else None,
                             "error": msg[:200]})
            out.append(item)
        ok = sum(1 for x in out if x.get("available"))
        return json.dumps({"checked": len(out), "available": ok, "profiles": out}, ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


def _profile_names(data: Any) -> list[str]:
    """Profile names from a list response, whatever the wrapper key is."""
    items: list = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list):
                items = v
                break
        else:
            if data:
                items = [data]
    names = []
    for it in items:
        if isinstance(it, dict):
            n = it.get("name") or it.get("id") or it.get("ssid") or it.get("vlan") or it.get("profile-name")
            names.append(str(n) if n is not None else "?")
    return names


@mcp.tool(annotations=PLAN_TOOL)
def central_wlan_plan_create(
    ssid: str,
    passphrase: str,
    scope: str,
    security: Literal["wpa3-wpa2-personal", "wpa3-personal"] = "wpa3-wpa2-personal",
    vlan: str = "1",
    band: Literal["24GHZ_5GHZ", "24GHZ", "5GHZ", "ALL"] = "24GHZ_5GHZ",
    hidden: bool = False,
    template_ssid: str | None = None,
) -> str:
    """Plan a new WPA3/WPA2-Personal SSID + its role + assignment to a scope. Writes nothing yet.

    Radio/rate settings are copied from an existing personal SSID (template) so the format is
    accepted by Central; name, passphrase, security, VLAN, band and hidden are overridden.

    Args:
        ssid: SSID name (as phones show it), max 32 characters.
        passphrase: Wi-Fi password, 8-63 characters. Never echoed back.
        scope: 'global', a site name (e.g. 'HQ'), a device group name, or a scope id.
        security: wpa3-wpa2-personal (works with older devices, default) or wpa3-personal.
        vlan: client VLAN id.
        template_ssid: SSID to copy. Empty = pick an existing personal SSID automatically.
    """
    try:
        if not 1 <= len(ssid) <= 32 or not NAME_RE.match(ssid):
            raise CentralError("SSID name: 1-32 characters, letters, digits, space, _ . -")
        if not 8 <= len(passphrase) <= 63:
            raise CentralError("The passphrase must be 8-63 characters")
        if not vlan.isdigit() or not 1 <= int(vlan) <= 4094:
            raise CentralError("VLAN must be 1-4094")
        if _get_profile("wlan-ssids", ssid) is not None:
            raise CentralError(f"SSID '{ssid}' already exists. Use central_config_plan(action='update').")
        sc = _resolve_scope(scope)

        template = None
        if template_ssid:
            template = _get_profile("wlan-ssids", template_ssid)
            if template is None:
                raise CentralError(f"Template SSID '{template_ssid}' not found")
        else:
            for w in _client_or_raise().get(_profile_path("wlan-ssids")).get("wlan-ssid", []):
                if w.get("personal-security"):
                    template = w
                    break
        keep = ("ap-mode", "forward-mode", "dmo", "broadcast-filter-ipv4", "broadcast-filter-ipv6",
                "local-proxy-ns", "optimize-mcast-rate", "ssid-utf8", "advertise-apname", "dot11k",
                "dtim-period", "inactivity-timeout", "max-clients-threshold", "high-throughput",
                "g-legacy-rates", "a-legacy-rates", "high-efficiency", "extremely-high-throughput",
                "wmm-cfg", "out-of-service", "client-isolation", "enforce-dhcp", "called-station-id")
        body: dict[str, Any] = {k: template[k] for k in keep if template and k in template}
        body.update({
            "ssid": ssid,
            "essid": {"name": ssid},
            "enable": True,
            "type": "EMPLOYEE",
            "opmode": "WPA3_SAE",
            "wpa3-transition-mode-enable": security == "wpa3-wpa2-personal",
            "personal-security": {"passphrase-format": "STRING", "wpa-passphrase": passphrase},
            "rf-band": band,
            "hide-ssid": hidden,
            "vlan-selector": "VLAN_RANGES",
            "vlan-id-range": [vlan],
            "auto-default-role": ssid,
        })
        body.setdefault("ap-mode", "CAMPUS_AP")
        body.setdefault("forward-mode", "FORWARD_MODE_BRIDGE")

        role_exists = _get_profile("roles", ssid) is not None
        steps: list[dict] = []
        if not role_exists:
            rpath = _profile_path("roles", ssid)
            steps.append(_step("create", f"Create role '{ssid}' (default client role of this SSID)", "POST", rpath,
                               body={"name": ssid, "description": ssid, "utf8": True},
                               rollback={"method": "DELETE", "path": rpath, "params": {}, "body": None}))
        wpath = _profile_path("wlan-ssids", ssid)
        steps.append(_step("create", f"Create SSID '{ssid}' ({security}, VLAN {vlan}, {band}"
                                     f"{', hidden' if hidden else ''})", "POST", wpath, body=body,
                           rollback={"method": "DELETE", "path": wpath, "params": {}, "body": None}))
        if not role_exists:
            steps.append(_assignment_step("assign", sc, "CAMPUS_AP", "roles", ssid))
        steps.append(_assignment_step("assign", sc, "CAMPUS_AP", "wlan-ssids", ssid))
        notes = [f"Radio/rate settings copied from SSID '{template['ssid']}'." if template
                 else "No personal SSID to use as a template; minimal settings are used."]
        notes.append("If a step fails, the steps already done are rolled back automatically.")
        notes.append("After applying, APs in that scope get the config within 1-2 minutes.")
        plan_id = _save_plan(f"Create SSID '{ssid}' at {sc['type']} '{sc['name']}'", steps, notes)
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)



# --- MPSK (Central NAC Named MPSK) ---
#
# Same flow as the New Central UI:
#   1. one role per VLAN (roles/<ssid>-vlan<id>, vlan-parameters.access-vlan) + the SSID's default role
#   2. SSID opmode WPA2_MPSK_AES, cloud-auth (Central NAC), no 6 GHz (MPSK does not support WPA3)
#   3. assign the roles + SSID to the scope
#   4. Central NAC auth profile (auth-type MPSK, networks=[ssid]) -> Central creates a Named MPSK store
#   5. assign the auth profile to Global (device-function SERVICE_PERSONA), like the UI
#   6. (central_mpsk_plan_add) import Named MPSK (CSV Name,Role,Enabled) into that store; Central GENERATES
#      the passphrases, readable with central_mpsk_list(reveal=True).

NAC_FUNCTION = "SERVICE_PERSONA"
MPSK_MODULE = f"{CONFIG_PREFIX}/cnac-named-mpsk-reg"


KEY_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+$")


def _mpsk_key_name(name: str, ssid: str) -> str:
    """Central NAC requires Named MPSK names in email format. 'MPSK1' -> 'mpsk1@<ssid>.local'."""
    n = name.strip()
    if "@" not in n:
        n = f"{n.lower()}@{re.sub(r'[^A-Za-z0-9-]', '-', ssid).lower()}.local"
    if not KEY_EMAIL_RE.match(n):
        raise CentralError(f"Key name '{name}' must be in email format (e.g. printer-lt2@{ssid}.local)")
    return n


def _csv_rows(rows: list[list[str]]) -> bytes:
    import csv
    import io

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["Name", "Role", "Enabled"])
    w.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _mpsk_entries(store: str | None = None) -> list[dict]:
    c = _client_or_raise()
    items: list[dict] = []
    extra: dict[str, Any] = {}  # the list API does not accept identity-store-id; callers filter
    for _ in range(50):
        data = c.get(MPSK_MODULE, {"limit": 100, "offset": len(items), **extra}) or {}
        page = data.get("items") or []
        items += page
        if not page or len(items) >= int(data.get("total") or 0):
            break
    return items


def _mpsk_store_of(auth_profile_id: str) -> str:
    c = _client_or_raise()
    prof = c.get(_profile_path("auth-profiles", auth_profile_id)) or {}
    stores = prof.get("identity-stores") or []
    named = {st.get("id") for st in (c.get(_profile_path("identity-stores")) or {}).get("store", [])
             if st.get("id-store-type") == "NAMED_MPSK"}
    for sid in stores:
        if sid in named:
            return sid
    if stores:
        return stores[0]
    raise CentralError("The MPSK auth profile has no Named MPSK store yet (Central has not created it)")


def _run_mpsk_import(step: dict) -> Any:
    c = _client_or_raise()
    store = step.get("store_id") or _mpsk_store_of(step["auth_profile_id"])
    rows = [[e["name"], e["role"], "TRUE"] for e in step["entries"]]
    import_resp = c.request("POST", f"{MPSK_MODULE}/import", {"identity-store-id": store},
                            files={"file": (f"{step['ssid']}.csv", _csv_rows(rows), "text/csv")})
    # The import is an async job (response {"job_id": [...]}); status at cnac-job/{id}/status, errors at /error
    jid = import_resp.get("job_id") if isinstance(import_resp, dict) else None
    if isinstance(jid, list):
        jid = jid[0] if jid else None
    job = None
    if jid:
        for _ in range(10):
            job = c.get(f"{CONFIG_PREFIX}/cnac-job/{_quote(jid)}/status") or {}
            if job.get("status") in ("COMPLETED", "FAILED", "TERMINATED"):
                break
            time.sleep(3)
        if job and (job.get("errorCount") or job.get("status") == "FAILED"):
            try:
                err = c.get(f"{CONFIG_PREFIX}/cnac-job/{_quote(jid)}/error")
                err = err.get("raw") if isinstance(err, dict) else err
            except CentralError as e:
                err = str(e)[:300]
            raise CentralError(f"Central rejected the Named MPSK import ({job.get('errorCount')} errors, "
                               f"{job.get('successCount')} succeeded). Detail: {str(err)[:800]}")
    want = {e["name"].casefold() for e in step["entries"]}
    found: dict[str, dict] = {}
    for _ in range(6):  # the import runs in the background; keep the total short to avoid a timeout
        found = {str(x.get("name")).casefold(): x for x in _mpsk_entries(store)
                 if x.get("network") == step["ssid"] and str(x.get("name")).casefold() in want}
        if len(found) == len(want):
            break
        time.sleep(5)
    missing = sorted(want - set(found))
    if missing:
        return {"status": "PENDING", "missing": missing, "store_id": store, "import_response": import_resp,
                "job": job,
                "note": "Import accepted but the entries are not visible yet. Check again with central_mpsk_list shortly."}
    return {"named_mpsk": [{"name": x.get("name"), "role": x.get("userRole"), "enabled": x.get("enable")}
                           for x in found.values()],
            "note": "Central generated the passphrases. See them with central_mpsk_list(ssid, reveal=True)."}


@mcp.tool(annotations=PLAN_TOOL)
def central_mpsk_plan_create(
    ssid: str,
    scope: str,
    keys: list[dict[str, Any]],
    band: Literal["24GHZ_5GHZ", "24GHZ", "5GHZ"] = "24GHZ_5GHZ",
    password_format: Literal["ALPHANUMERIC", "WORDS"] = "ALPHANUMERIC",
    template_ssid: str | None = None,
) -> str:
    """Plan an MPSK SSID (Central NAC) with one role per VLAN. Writes nothing yet.

    Creates: one role per VLAN (vlan-parameters.access-vlan), a WPA2_MPSK_AES SSID (cloud auth / Central NAC),
    the assignments to the scope, and a Central NAC auth profile of type MPSK. After applying, add the
    Named MPSK keys with central_mpsk_plan_add (one per key, role = its VLAN). Central generates the
    passphrases (they cannot be chosen); read them with central_mpsk_list(reveal=True).

    Args:
        ssid: SSID name, max 32 characters.
        scope: 'global', a site name, a device group name, or a scope id.
        keys: list of {"name": "MPSK1", "vlan": 10}. The role is '<ssid>-vlan<vlan>'.
            {"name": ..., "role": "existing-role"} is also accepted.
        band: no 6 GHz, because MPSK does not support WPA3.
        password_format: ALPHANUMERIC (random password) or WORDS (word passphrase).
        template_ssid: SSID whose radio/rate settings are copied. Empty = the first existing SSID.
    """
    try:
        import uuid

        if not 1 <= len(ssid) <= 32 or not NAME_RE.match(ssid):
            raise CentralError("SSID name: 1-32 characters, letters, digits, space, _ . -")
        if not keys:
            raise CentralError("keys is required, e.g. [{'name': 'MPSK1', 'vlan': 10}]")
        if _get_profile("wlan-ssids", ssid) is not None:
            raise CentralError(f"SSID '{ssid}' already exists")
        sc = _resolve_scope(scope)
        c = _client_or_raise()

        entries: list[dict] = []
        vlan_roles: dict[int, str] = {}
        seen: set[str] = set()
        for k in keys:
            name = str(k.get("name") or "").strip()
            if not name or not NAME_RE.match(name):
                raise CentralError(f"Invalid key name: {name!r}")
            if name.casefold() in seen:
                raise CentralError(f"Duplicate key name: {name}")
            seen.add(name.casefold())
            role = k.get("role")
            if role:
                if _get_profile("roles", str(role)) is None:
                    raise CentralError(f"Role '{role}' does not exist")
            else:
                v = str(k.get("vlan", "")).strip()
                if not v.isdigit() or not 1 <= int(v) <= 4094:
                    raise CentralError(f"The VLAN of key {name} must be 1-4094")
                role = vlan_roles.setdefault(int(v), f"{ssid}-vlan{int(v)}")
            entries.append({"name": name, "role": str(role), "vlan": k.get("vlan")})

        # Radio/rate template from an existing SSID
        template = _get_profile("wlan-ssids", template_ssid) if template_ssid else None
        if template_ssid and template is None:
            raise CentralError(f"Template SSID '{template_ssid}' not found")
        if template is None:
            wl = c.get(_profile_path("wlan-ssids")).get("wlan-ssid", [])
            template = wl[0] if wl else None
        keep = ("ap-mode", "forward-mode", "dmo", "broadcast-filter-ipv4", "broadcast-filter-ipv6",
                "local-proxy-ns", "optimize-mcast-rate", "ssid-utf8", "advertise-apname", "dot11k",
                "dtim-period", "inactivity-timeout", "max-clients-threshold", "high-throughput",
                "g-legacy-rates", "a-legacy-rates", "high-efficiency", "wmm-cfg", "out-of-service",
                "client-isolation", "enforce-dhcp", "called-station-id")
        body: dict[str, Any] = {k: template[k] for k in keep if template and k in template}
        body.update({
            "ssid": ssid,
            "essid": {"name": ssid},
            "enable": True,
            "type": "EMPLOYEE",
            "opmode": "WPA2_MPSK_AES",
            "cloud-auth": True,
            "rf-band": band,
            "hide-ssid": False,
            "vlan-selector": "VLAN_RANGES",
            "vlan-id-range": ["1"],
            "auto-default-role": ssid,
        })
        body.setdefault("ap-mode", "CAMPUS_AP")
        body.setdefault("forward-mode", "FORWARD_MODE_BRIDGE")

        # organization-name is taken from an existing auth profile (required by Central NAC)
        org = None
        for pr in (c.get(_profile_path("auth-profiles")) or {}).get("profile", []):
            if pr.get("organization-name"):
                org = pr["organization-name"]
                break

        steps: list[dict] = []
        new_roles = [ssid] if _get_profile("roles", ssid) is None else []
        new_roles += [r for v, r in sorted(vlan_roles.items()) if _get_profile("roles", r) is None]
        for r in new_roles:
            rpath = _profile_path("roles", r)
            vlan = next((v for v, rn in vlan_roles.items() if rn == r), None)
            rbody: dict[str, Any] = {"name": r, "description": r, "utf8": True}
            if vlan is not None:
                rbody["vlan-parameters"] = {"access-vlan": vlan}
            steps.append(_step("create", f"Create role '{r}'" + (f" (VLAN {vlan})" if vlan else " (SSID default role)"),
                               "POST", rpath, body=rbody,
                               rollback={"method": "DELETE", "path": rpath, "params": {}, "body": None}))
        wpath = _profile_path("wlan-ssids", ssid)
        steps.append(_step("create", f"Create SSID '{ssid}' (MPSK AES via Central NAC, {band})", "POST", wpath,
                           body=body, rollback={"method": "DELETE", "path": wpath, "params": {}, "body": None}))
        for r in new_roles:
            steps.append(_assignment_step("assign", sc, "CAMPUS_AP", "roles", r))
        steps.append(_assignment_step("assign", sc, "CAMPUS_AP", "wlan-ssids", ssid))

        ap_id = str(uuid.uuid4())
        ap_path = _profile_path("auth-profiles", ap_id)
        ap_body = {"auth-profile-id": ap_id, "name": f"{ssid}-mpsk"[:64], "description": f"MPSK {ssid}",
                   "auth-type": "MPSK", "identity-stores": [], "networks": [ssid], "wired": False,
                   "mpsk": {"password-policy": password_format}}
        if org:
            ap_body["organization-name"] = org
        steps.append(_step("create", f"Create Central NAC auth profile '{ap_body['name']}' (MPSK, network {ssid})",
                           "POST", ap_path, body=ap_body,
                           rollback={"method": "DELETE", "path": ap_path, "params": {}, "body": None}))
        glob = _resolve_scope("global")
        steps.append(_assignment_step("assign", glob, NAC_FUNCTION, "auth-profiles", ap_id))

        notes = [
            "MPSK does not support WPA3, so this SSID is not broadcast on 6 GHz.",
            "The Named MPSK keys are added in a separate step after applying: central_mpsk_plan_add(ssid='" + ssid
            + "', keys=...). Central NAC GENERATES the passphrases (format " + password_format + ").",
            ("VLANs are set on the roles (vlan-parameters.access-vlan). The AP's switch uplink must trunk VLANs: "
             + ", ".join(str(v) for v in sorted(vlan_roles)) + ".") if vlan_roles
            else "All keys use existing roles; no VLAN roles are created.",
            f"Radio/rate settings copied from SSID '{template['ssid']}'." if template else "No template SSID.",
            "If a step fails, the previous steps are rolled back automatically.",
        ]
        if not org:
            notes.append("No organization-name found on other auth profiles; Central may reject the auth profile.")
        plan_id = _save_plan(f"Create MPSK SSID '{ssid}' ({len(entries)} keys planned) at {sc['type']} '{sc['name']}'",
                             steps, notes)
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=PLAN_TOOL)
def central_mpsk_plan_add(ssid: str, keys: list[dict[str, Any]]) -> str:
    """Plan adding Named MPSK keys to an existing MPSK SSID. Writes nothing yet.

    Args:
        ssid: An MPSK SSID that already has a Central NAC auth profile of type MPSK.
        keys: list of {"name": "MPSK1", "vlan": 10} (role '<ssid>-vlan<vlan>' must exist)
            or {"name": ..., "role": "role-name"}.
    """
    try:
        c = _client_or_raise()
        prof = next((p for p in (c.get(_profile_path("auth-profiles")) or {}).get("profile", [])
                     if p.get("auth-type") == "MPSK" and ssid in (p.get("networks") or [])), None)
        if prof is None:
            raise CentralError(f"No MPSK auth profile for SSID '{ssid}'")
        store = _mpsk_store_of(prof["auth-profile-id"])
        have = {str(x.get("name")).casefold() for x in _mpsk_entries() if x.get("network") == ssid}
        entries = []
        for k in keys:
            label = str(k.get("name") or "").strip()
            if not label:
                raise CentralError("Every key needs a name")
            name = _mpsk_key_name(label, ssid)
            if name.casefold() in have:
                raise CentralError(f"Key '{name}' already exists on {ssid}")
            role = k.get("role") or (f"{ssid}-vlan{int(k['vlan'])}" if str(k.get("vlan", "")).isdigit() else None)
            if not role or _get_profile("roles", str(role)) is None:
                raise CentralError(f"The role for key {name} does not exist ({role})")
            entries.append({"name": name, "role": str(role)})
        imp = _step("create", "Import Named MPSK into " + ssid + ": " + ", ".join(f"{e['name']} -> {e['role']}" for e in entries),
                    "POST", f"{MPSK_MODULE}/import", params={"identity-store-id": store})
        imp.update({"kind": "mpsk_import", "auth_profile_id": prof["auth-profile-id"], "store_id": store,
                    "ssid": ssid, "entries": entries})
        plan_id = _save_plan(f"Add {len(entries)} Named MPSK key(s) to '{ssid}'", [imp], [
            f"Named MPSK store: {store} (auth profile '{prof.get('name')}').",
            "Central generates the passphrases. Read them with central_mpsk_list(ssid, reveal=True)."])
        return json.dumps(_plan_view(plan_id), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_nac_get(path: str, params: dict[str, str] | None = None) -> str:
    """Read-only GET of Central NAC objects: paths under network-config/v1alpha1/ starting with
    cnac-, auth-profiles, identity-stores or authz-policies. Secrets are hidden."""
    p = path.strip().lstrip("/")
    if not p.startswith(CONFIG_PREFIX + "/"):
        p = f"{CONFIG_PREFIX}/{p}"
    sub = p[len(CONFIG_PREFIX) + 1:]
    if ".." in p or not sub.startswith(("cnac-", "auth-profiles", "identity-stores", "authz-policies")):
        return _err(CentralError("Path not allowed for central_nac_get"))
    try:
        return json.dumps(redact(_client_or_raise().get(p, params or {})), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_audit(last: int = 3) -> str:
    """Latest entries of the write-mode audit log (apply results, Central errors, rollbacks). Secrets are hidden."""
    try:
        lines = AUDIT_LOG.read_text().splitlines()[-max(1, min(last, 20)):]
        out = []
        for ln in lines:
            e = json.loads(ln)
            out.append({"time": e.get("time"), "plan_id": e.get("plan_id"), "title": e.get("title"),
                        "result": e.get("result"), "results": e.get("results"), "rollback": e.get("rollback")})
        return json.dumps(out, ensure_ascii=False)
    except FileNotFoundError:
        return json.dumps({"entries": []})
    except (OSError, ValueError) as e:
        return _err(e)


def _redact_csv(text: Any) -> Any:
    """Blank out passphrase columns in a Named MPSK CSV export ({'raw': '<csv>'} or a plain string)."""
    import csv
    import io

    raw = text.get("raw") if isinstance(text, dict) else text
    if not isinstance(raw, str):
        return redact(text)
    rows = list(csv.reader(io.StringIO(raw)))
    if not rows:
        return text
    secret_cols = [i for i, h in enumerate(rows[0]) if SECRET_KEY_RE.search(h or "") or "mpsk" in (h or "").lower()]
    for r in rows[1:]:
        for i in secret_cols:
            if i < len(r) and r[i]:
                r[i] = "<redacted>"
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    return {"raw": buf.getvalue()} if isinstance(text, dict) else buf.getvalue()


@mcp.tool(annotations=READ_ONLY)
def central_mpsk_list(ssid: str | None = None, reveal: bool = False, store_id: str | None = None,
                      raw: bool = False) -> str:
    """List the Named MPSK keys in Central NAC (name, role, enabled, SSID).

    reveal=True shows the passphrases. Use it ONLY when the user explicitly asks for them.
    raw=True returns the API fields as they are (passphrases still hidden unless reveal=True), for debugging;
    raw=True with store_id exports that Named MPSK store (identity-store-id) as CSV.
    """
    try:
        if raw and store_id:
            # CSV export of one store (same format as the UI import)
            c = _client_or_raise()
            text = c.request("GET", f"{MPSK_MODULE}/export", {"identity-store-id": store_id})
            if not reveal:
                text = _redact_csv(text)
            return json.dumps({"export": text}, ensure_ascii=False)
        if raw:
            data = _client_or_raise().get(MPSK_MODULE, {"limit": 100, "offset": 0})
            return json.dumps(data if reveal else redact(data), ensure_ascii=False)
        out = []
        for x in _mpsk_entries(store_id):
            if ssid and x.get("network") != ssid:
                continue
            row = {"name": x.get("name"), "ssid": x.get("network"), "role": x.get("userRole"),
                   "enabled": x.get("enable"), "id": x.get("id")}
            if reveal:
                row["passphrase"] = x.get("mpsk")
            out.append(row)
        return json.dumps({"count": len(out), "items": out, "revealed": reveal}, ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


@mcp.tool(annotations=READ_ONLY)
def central_config_plans() -> str:
    """Change plans still waiting for approval and not expired."""
    now = time.time()
    with _plans_lock:
        live = [_plan_view(k) for k, v in _plans.items() if v["expires"] > now and not v["applied"]]
    return json.dumps({"write_mode": WRITE_ENABLED, "approval": APPROVAL_MODE, "plans": live}, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY)
def central_whoami() -> str:
    """Which Central this server is connected to: API gateway, GreenLake workspace id (from the access token),
    the pinned workspace(s), write mode and approval mode. Call it before any configuration work."""
    try:
        ws = _workspace()
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)
    pinned = sorted(EXPECTED_WORKSPACES)
    allowed = bool(ws["workspace_id"]) and (ws["workspace_id"] in EXPECTED_WORKSPACES or (MOCK and not pinned))
    return json.dumps({
        "base_url": "mock" if MOCK else BASE_URL,
        "workspace_id": ws["workspace_id"],
        "workspace_claim": ws["claim"],
        **({"token_claim_keys": ws["claim_keys"]} if not ws["workspace_id"] else {}),
        "pinned_workspaces": pinned,
        "writes_allowed_here": WRITE_ENABLED and allowed,
        "write_mode": WRITE_ENABLED,
        "approval_mode": APPROVAL_MODE,
    }, ensure_ascii=False)


# --- Tool: apply (the only tool that writes to Central) ---


def _site_id_by_name(name: str) -> str | None:
    for s_ in _paged_scope(_client_or_raise(), "network-config/v1/sites").get("items", []):
        if (s_.get("scopeName") or s_.get("name") or "").lower() == name.lower():
            return str(s_.get("scopeId") or s_.get("id"))
    return None


def _rollback(rb: dict) -> Any:
    if rb.get("kind") == "site_delete":
        sid = _site_id_by_name(rb["name"])
        if not sid:
            return {}
        return _client_or_raise().request("DELETE", "network-config/v1/sites/bulk", None, {"items": [{"id": sid}]})
    return _client_or_raise().request(rb["method"], rb["path"], rb.get("params"), rb.get("body"))


def _run(step: dict) -> Any:
    if step.get("kind") == "mpsk_import":
        return _run_mpsk_import(step)
    return _client_or_raise().request(step["method"], step["path"], step.get("params"), step.get("body"))


_runs: dict[str, dict[str, Any]] = {}


def _execute_plan(plan_id: str, plan: dict) -> dict:
    """Run every step in order; on a failure roll back the steps already done. Progress goes to _runs."""
    run = _runs[plan_id]
    done: list[dict] = []
    results: list[dict] = run["results"]
    started = run["started"]
    total = len(plan["steps"])
    for i, step in enumerate(plan["steps"]):
        run["current"] = f"{i + 1}/{total}: {step['description']}"
        try:
            resp = _run(step)
            done.append(step)
            results.append({"no": i + 1, "step": step["description"], "status": "OK",
                            "response": redact(resp) if resp else None})
        except (CentralError, httpx.HTTPError) as e:
            results.append({"no": i + 1, "step": step["description"], "status": "FAILED", "error": str(e)[:600]})
            rolled = []
            run["current"] = "rolling back"
            for prev in reversed(done):
                rb = prev.get("rollback")
                if not rb:
                    rolled.append({"step": prev["description"], "rollback": "not available, check manually"})
                    continue
                try:
                    _rollback(rb)
                    rolled.append({"step": prev["description"], "rollback": "OK"})
                except (CentralError, httpx.HTTPError) as re_:
                    rolled.append({"step": prev["description"], "rollback": f"FAILED: {str(re_)[:300]}"})
            _audit({"time": started, "plan_id": plan_id, "title": plan["title"], "result": "FAILED",
                    "workspace": run.get("workspace"), "approved_by": run.get("approved_by"),
                    "steps": plan["steps"], "results": results, "rollback": rolled})
            out = {"plan_id": plan_id, "result": "FAILED", "results": results, "rollback": rolled}
            run.update(state="FAILED", current=None, outcome=out)
            return out
    _audit({"time": started, "plan_id": plan_id, "title": plan["title"], "result": "OK",
            "workspace": run.get("workspace"), "approved_by": run.get("approved_by"),
            "steps": plan["steps"], "results": results})
    out = {"plan_id": plan_id, "result": "OK", "title": plan["title"], "results": results,
           "audit_log": str(AUDIT_LOG)}
    run.update(state="OK", current=None, outcome=out)
    return out


def _run_safely(plan_id: str, plan: dict) -> None:
    try:
        _execute_plan(plan_id, plan)
    except Exception as e:  # never leave a background run in RUNNING state
        _runs[plan_id].update(state="ERROR", current=None, outcome={"plan_id": plan_id, "result": "ERROR",
                                                                     "error": str(e)[:600]})


def _check_preconditions(plan: dict) -> dict:
    """Re-read what each step depends on and compare it with the state the plan was built on.

    Only the first step that touches an object is checked: later steps in the same plan build on it.
    """
    problems: list[str] = []
    seen: set[str] = set()
    checked = unchecked = 0
    assigns: list[dict] | None = None
    for s in plan["steps"]:
        pre = s.get("pre")
        if not pre:
            unchecked += 1
            continue
        if pre["key"] in seen:
            continue
        seen.add(pre["key"])
        checked += 1
        if pre["kind"] == "assignment":
            if assigns is None:
                assigns = _assignments()
            now = any(str(a.get("scope-id")) == pre["scope_id"] and a.get("device-function") == pre["device_function"]
                      and a.get("profile-type") == pre["profile_type"]
                      and str(a.get("profile-instance", "")) == pre["name"] for a in assigns)
            if now != pre["expect"]:
                problems.append(f"{s['description']}: the assignment {'was added' if now else 'was removed'} meanwhile")
            continue
        live = _get_path(pre["path"], pre["params"])
        if pre["kind"] == "absent" and live is not None:
            problems.append(f"{s['description']}: it was created meanwhile")
        elif pre["kind"] == "fields":
            if live is None:
                problems.append(f"{s['description']}: it was deleted meanwhile")
            else:
                changed = [k for k, v in pre["fields"].items() if _state_hash(live.get(k)) != _state_hash(v)]
                if changed:
                    problems.append(f"{s['description']}: changed meanwhile ({', '.join(changed)})")
        elif pre["kind"] == "hash" and (live is None or _state_hash(live) != pre["hash"]):
            problems.append(f"{s['description']}: it {'was deleted' if live is None else 'changed'} meanwhile")
    return {"problems": problems, "checked": checked, "not_checked": unchecked}


class _Approval(BaseModel):
    approve: bool = Field(default=False, description="Tick to write this plan to Aruba Central")


def _elicitation_supported(ctx: Any) -> bool:
    try:
        sess = ctx.session
    except Exception:
        return False
    caps = getattr(sess, "client_capabilities", None)
    if caps is None:
        caps = getattr(getattr(sess, "client_params", None), "capabilities", None)
    return getattr(caps, "elicitation", None) is not None


def _approval_file_problem(plan_id: str, plan: dict) -> str | None:
    """None when approve.py approved exactly this plan, else the reason it did not."""
    f = APPROVAL_DIR / f"{plan_id}.json"
    if not f.exists():
        return "no approval yet"
    try:
        a = json.loads(f.read_text())
    except (OSError, ValueError):
        return "the approval file is unreadable"
    if a.get("plan_id") != plan_id or a.get("hash") != plan["hash"]:
        return "the approval does not match this plan"
    if float(a.get("approved_at", 0)) < plan["created"]:
        return "the approval is older than the plan"
    return None


def _approval_message(plan_id: str, plan: dict, ws: str) -> str:
    lines = [f"Apply plan {plan_id} to Aruba Central?", f"Workspace: {ws}", f"Title: {plan['title']}",
             f"{len(plan['steps'])} step(s):"]
    lines += [f"  {i + 1}. {s['description']}" for i, s in enumerate(plan["steps"][:15])]
    if len(plan["steps"]) > 15:
        lines.append(f"  ... and {len(plan['steps']) - 15} more (see the plan in the chat)")
    if plan["notes"]:
        lines.append(f"{len(plan['notes'])} note(s) in the plan; read them first.")
    return "\n".join(lines)


async def _human_approval(ctx: Any, plan_id: str, plan: dict, ws: str) -> tuple[bool, str]:
    """Approval the model cannot give itself. Returns (approved, how or why not)."""
    if APPROVAL_MODE == "chat":
        return True, "chat (CENTRAL_APPROVAL_MODE=chat, lab only)"
    if APPROVAL_MODE in ("auto", "file") and _approval_file_problem(plan_id, plan) is None:
        return True, "approve.py"
    if APPROVAL_MODE in ("auto", "elicit") and _elicitation_supported(ctx):
        try:
            res = await ctx.elicit(message=_approval_message(plan_id, plan, ws), schema=_Approval)
        except Exception as e:  # the client claimed support but the prompt failed
            log(f"Approval prompt failed: {e}")
            if APPROVAL_MODE == "elicit":
                return False, f"the approval prompt failed ({str(e)[:200]})"
        else:
            if res.action == "accept" and getattr(res.data, "approve", False):
                return True, "approval prompt"
            return False, f"not approved in the approval prompt ({res.action})"
    if APPROVAL_MODE == "elicit":
        return False, ("this MCP client cannot show an approval prompt (elicitation); "
                       "use CENTRAL_APPROVAL_MODE=auto or file")
    return False, ("waiting for the user to approve it outside the chat. Ask them to run this in a terminal, "
                   f"then call central_config_apply again: {_approve_cmd(plan_id)}")


@mcp.tool(annotations=WRITE_TOOL)
async def central_config_apply(plan_id: str, ctx: Context) -> str:
    """WRITES to Aruba Central: executes a plan after the user approves it outside the chat.

    Call it only when the user wants to go ahead with that plan_id. Before anything is written the server
    checks, in order: write mode is on, the connected workspace is a pinned one, the user approved this exact
    plan (approval prompt or approve.py; your own confirmation does not count), and Central still looks the way
    it did when the plan was built. NOT_APPROVED, STALE or an error is final for this call: report it.
    Steps run in order; if one fails, the previous steps are rolled back where possible. Plans with more steps
    than CENTRAL_APPLY_SYNC_MAX_STEPS (default 25) run in the background: poll central_config_apply_status.
    """
    if not WRITE_ENABLED:
        return _err(CentralError(
            "Write mode is off (the default). Set CENTRAL_WRITE_ENABLED=1 in the MCP server env "
            "(claude_desktop_config.json, or run setup.sh --live), then restart Claude Desktop."))
    with _plans_lock:
        plan = _plans.get(plan_id)
        if not plan or plan["expires"] < time.time():
            return _err(CentralError(f"Plan not found or expired ({PLAN_TTL // 60} minutes). Build a new plan."))
        if plan["applied"]:
            return _err(CentralError("This plan has already been applied"))
        if plan.get("busy"):
            return _err(CentralError("This plan is already waiting for approval or being checked"))
        plan["busy"] = True
    try:
        try:
            ws = await anyio.to_thread.run_sync(_check_workspace)
        except (CentralError, httpx.HTTPError) as e:
            _audit({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "plan_id": plan_id,
                    "title": plan["title"], "result": "REFUSED", "reason": str(e)[:300]})
            return _err(e)
        if plan.get("workspace") and plan["workspace"] != ws:
            return _err(CentralError(f"The plan was built on workspace {plan['workspace']} but the server is now "
                                     f"connected to {ws}. Build a new plan."))
        approved, how = await _human_approval(ctx, plan_id, plan, ws)
        if not approved:
            return json.dumps({"plan_id": plan_id, "result": "NOT_APPROVED", "reason": how}, ensure_ascii=False)
        try:
            pre = await anyio.to_thread.run_sync(_check_preconditions, plan)
        except (CentralError, httpx.HTTPError) as e:
            return _err(CentralError(f"Could not re-check Central before applying, nothing was written: {e}"))
        if pre["problems"]:
            with _plans_lock:
                plan["expires"] = 0
            _audit({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "plan_id": plan_id,
                    "title": plan["title"], "result": "STALE", "workspace": ws, "approved_by": how,
                    "problems": pre["problems"]})
            return json.dumps({"plan_id": plan_id, "result": "STALE", "problems": pre["problems"][:20],
                               "next": "Central changed since this plan was built; nothing was written. Build a "
                                       "new plan, show it to the user and get a new approval."}, ensure_ascii=False)
        with _plans_lock:
            if plan["applied"]:
                return _err(CentralError("This plan has already been applied"))
            plan["applied"] = True
            _runs[plan_id] = {"state": "RUNNING", "results": [], "current": None, "outcome": None,
                              "total": len(plan["steps"]), "workspace": ws, "approved_by": how,
                              "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            (APPROVAL_DIR / f"{plan_id}.json").unlink(missing_ok=True)
        except OSError:
            pass
        if len(plan["steps"]) <= APPLY_SYNC_MAX_STEPS:
            out = await anyio.to_thread.run_sync(_execute_plan, plan_id, plan)
            out["approved_by"], out["preconditions_checked"] = how, pre["checked"]
            return json.dumps(out, ensure_ascii=False)
        threading.Thread(target=_run_safely, args=(plan_id, plan), daemon=True).start()
        return json.dumps({"plan_id": plan_id, "result": "RUNNING", "steps": len(plan["steps"]),
                           "approved_by": how, "preconditions_checked": pre["checked"],
                           "next": f"Poll central_config_apply_status(plan_id='{plan_id}') every 15-30 s until the "
                                   "result is OK or FAILED. Do not start another apply meanwhile."},
                          ensure_ascii=False)
    finally:
        with _plans_lock:
            plan["busy"] = False


@mcp.tool(annotations=READ_ONLY)
def central_config_apply_status(plan_id: str) -> str:
    """Progress of an apply: RUNNING (step n of N), OK or FAILED (with rollback details)."""
    run = _runs.get(plan_id)
    if not run:
        return _err(CentralError("No apply found for this plan_id in this server session"))
    if run["state"] == "RUNNING":
        ok = sum(1 for r in run["results"] if r["status"] == "OK")
        return json.dumps({"plan_id": plan_id, "result": "RUNNING", "done": ok, "total": run["total"],
                           "current": run["current"]}, ensure_ascii=False)
    return json.dumps(run["outcome"], ensure_ascii=False)


# --- Validation: run 'show' commands on a device (read-only on the device) ---


SHOW_DEVICE_TYPES = {"switch": "cx", "cx": "cx", "aos-s": "aos-s", "ap": "aps", "aps": "aps",
                     "gateway": "gateways", "gateways": "gateways"}


@mcp.tool(annotations=READ_ONLY)
def central_show_commands(serial_number: str, commands: list[str], device_type: str = "cx",
                          wait_seconds: int = 60) -> str:
    """Run up to 20 'show' commands on one device through Central and return the output.

    Used to validate a push (e.g. 'show vsx status', 'show lacp interfaces', 'show ip ospf neighbor',
    'show ntp status', 'show spanning-tree'). Only commands starting with 'show ' are accepted.

    Args:
        serial_number: device serial.
        commands: list of show commands (max 20).
        device_type: cx (AOS-CX switch, default) | aos-s | aps | gateways.
        wait_seconds: how long to wait for the result (max 120).
    """
    try:
        dt = SHOW_DEVICE_TYPES.get(device_type.strip().lower())
        if not dt:
            raise CentralError(f"device_type must be one of {sorted(set(SHOW_DEVICE_TYPES.values()))}")
        cmds = [c.strip() for c in (commands or []) if c and c.strip()]
        if not cmds or len(cmds) > 20:
            raise CentralError("Give 1 to 20 commands")
        bad = [c for c in cmds if not c.lower().startswith("show ")]
        if bad:
            raise CentralError(f"Only 'show ...' commands are allowed: {bad}")
        if MOCK:
            return json.dumps({"status": "COMPLETED", "mock": True,
                               "output": {c: "(mock output)" for c in cmds}}, ensure_ascii=False)
        c = _client_or_raise()
        base = f"network-troubleshooting/v1/{dt}/{seg(serial_number)}/showCommands"
        resp = c.request("POST", base, None, {"commands": cmds})
        task = str((resp or {}).get("location", "")).rstrip("/").split("/")[-1]
        if not task:
            return json.dumps({"status": "STARTED", "response": resp}, ensure_ascii=False)
        deadline = time.time() + max(5, min(int(wait_seconds), 120))
        result: Any = None
        while time.time() < deadline:
            time.sleep(3)
            result = c.get(f"{base}/async-operations/{seg(task)}")
            if str((result or {}).get("status", "")).upper() in ("COMPLETED", "FAILED"):
                break
        return json.dumps(redact(result), ensure_ascii=False)
    except (CentralError, httpx.HTTPError) as e:
        return _err(e)


# ---------------------------------------------------------------------------
# Generic tool (read-only, path allowlist)
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY)
def central_api_get(path: str, params: dict[str, str] | None = None) -> str:
    """Generic GET for other Central endpoints that have no dedicated tool.

    Only paths with these prefixes are allowed (read-only):
    network-monitoring/, network-notifications/, network-troubleshooting/v1/events*.
    Example paths: 'network-monitoring/v1/aps/CNXXXX/radios/1/channel-utilization-trends',
    'network-monitoring/v1/gateways/TWXXXX/uplinks', 'network-monitoring/v1/clients-trend'.
    Full reference: https://developer.arubanetworks.com/new-central/reference
    """
    p = path.strip().lstrip("/")
    if ".." in p or "%2e" in p.lower() or "://" in p or not p.startswith(ALLOWED_PREFIXES):
        return json.dumps(
            {"error": f"Path not allowed. Allowed prefixes: {list(ALLOWED_PREFIXES)}"}
        )
    return api_get(p, params or {})


# ---------------------------------------------------------------------------
# Central Hub (findings, fix plans, daily summary) - read-only, via the hub's /api/v1
# ---------------------------------------------------------------------------

HUB_URL = os.environ.get("CENTRAL_HUB_URL", "").rstrip("/")
HUB_TOKEN = os.environ.get("CENTRAL_HUB_TOKEN", "")
HUB_CA = os.environ.get("CENTRAL_HUB_CA_BUNDLE", "")  # Caddy internal root CA for https://<ip>


def _hub_get(path: str, params: dict[str, Any] | None = None) -> str:
    if not (HUB_URL and HUB_TOKEN):
        return _err(CentralError("Central Hub is not configured: set CENTRAL_HUB_URL and CENTRAL_HUB_TOKEN in the MCP "
                                 "server env (claude_desktop_config.json), then restart Claude Desktop."))
    verify: Any = HUB_CA if HUB_CA else True
    try:
        r = httpx.get(f"{HUB_URL}{path}", params={k: v for k, v in (params or {}).items() if v is not None},
                      headers={"Authorization": f"Bearer {HUB_TOKEN}"}, timeout=20, verify=verify)
    except httpx.HTTPError as e:
        return _err(CentralError(f"Cannot reach Central Hub ({HUB_URL}): {e}"))
    if r.status_code != 200:
        return _err(CentralError(f"Central Hub {r.status_code}: {r.text[:200]}"))
    try:
        return json.dumps(r.json(), ensure_ascii=False)
    except ValueError:
        return _err(CentralError(f"Central Hub returned a non-JSON answer: {r.text[:200]}"))


@mcp.tool(annotations=READ_ONLY)
def central_hub_findings(status: Literal["open", "recovered", "closed", ""] = "open", severity: str = "",
                         limit: int = 20) -> str:
    """Findings from Central Hub's proactive sweep: symptoms found by rule-based detectors before they become alerts
    or complaints, e.g. AP offline, auth server down, auth failure spikes per SSID, DHCP timeouts. status '' = all."""
    return _hub_get("/api/v1/findings", {"status": status, "severity": severity or None, "limit": limit})


@mcp.tool(annotations=READ_ONLY)
def central_hub_finding(finding_id: int) -> str:
    """One Central Hub finding: evidence (events), metrics, the agent's analysis (cause, confidence, actions) and the
    related fix plans."""
    return _hub_get(f"/api/v1/findings/{int(finding_id)}")


@mcp.tool(annotations=READ_ONLY)
def central_hub_plans(status: Literal["proposed", "applied", "failed", "rejected", "superseded", ""] = "proposed",
                      limit: int = 20) -> str:
    """Central Hub fix plans (config changes proposed by its agent, waiting for an admin in the dashboard or chat).
    Read-only; approve in the Hub dashboard or by replying APPROVE P-xxxx in chat."""
    return _hub_get("/api/v1/plans", {"status": status, "limit": limit})


@mcp.tool(annotations=READ_ONLY)
def central_hub_summary() -> str:
    """Central Hub's current summary (same format as the daily summary): findings of the last 24 h, incidents,
    plans, offline devices."""
    return _hub_get("/api/v1/summary")


def main() -> None:
    if "--workspace-id" in sys.argv:  # used by setup.sh / setup.ps1 to pin the workspace
        try:
            print(_workspace()["workspace_id"] or "")
        except (CentralError, httpx.HTTPError) as e:
            log(f"Could not read the workspace id: {e}")
            print("")
        return
    if MOCK:
        log("Running in MOCK mode (dummy data, not connected to Central)")
    elif not (BASE_URL and CLIENT_ID and CLIENT_SECRET):
        log("WARNING: CENTRAL_BASE_URL / CLIENT_ID / CLIENT_SECRET are not all set")
    else:
        log(f"Connecting to {BASE_URL}")
    transport = "streamable-http" if "--http" in sys.argv else "stdio"
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
