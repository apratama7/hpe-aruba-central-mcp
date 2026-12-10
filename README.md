# hpen-mcp-server-apratama

MCP servers for HPE Networking platforms (Aruba Central and Apstra), with guarded configuration changes.

> **Disclaimer**
> This is an independent, personal project. It is not an HPE product and is not
> developed, endorsed, or supported by Hewlett Packard Enterprise. Use it at your
> own risk, and test it in a lab workspace before pointing it at production.
> HPE, Aruba, HPE Aruba Networking Central, Juniper and Apstra are trademarks of
> Hewlett Packard Enterprise and/or its affiliates and are used here only to describe
> compatibility.

Two MCP servers in one repository, with the same write guardrails:

- **`server.py`** for **HPE Aruba Networking Central (New Central on HPE GreenLake)**: campus and branch (most of this
  README).
- **`apstra_server.py`** for **Juniper Apstra** data center fabrics: see [*Apstra*](#apstra-data-center-fabrics).

They are separate servers on purpose: separate credentials, separate write switches and pins, and each can run where
its platform is reachable. Claude can use both in one conversation.

The Central server exposes the Central REST API as MCP tools so Claude (Claude Desktop, Claude Code or any MCP client)
can query sites, devices, clients, alerts and events, troubleshoot with real-time stream data, and change
configuration through an approval flow.

- **Monitoring tools are read-only** (HTTP GET) and run on a **Foundation** license.
- **Configuration changes** for **every New Central profile** on access / aggregation / core switches, APs and
  gateways (VLAN, STP, port profiles, LAG/LACP, VSX, VSF, VRF, static routes, OSPF, BGP, route maps, EVPN, VRRP,
  DHCP pool/relay/snooping, NTP, DNS, AAA, RADIUS/TACACS, UBT, admin users, roles and policies, SSIDs, MPSK, ...),
  device-level (LOCAL) profiles, and assignments to Global /
  sites / device groups) only go through **plan → human approval outside the chat → apply**. The server is
  **read-only by default**; writing needs `CENTRAL_WRITE_ENABLED=1` and a pinned workspace (see *Guardrails*).
  There are no tools to reboot devices or disconnect clients.
- **Streaming tools** (optional) need devices with an **Advanced** license; see *Streaming API*.
- **Central Hub tools** (optional) read findings and fix plans from a Central Hub server; see *Central Hub*.

## Tools

| Tool | Endpoint | Purpose |
|---|---|---|
| `central_list_sites` | `network-monitoring/v1/sites-health` | Sites with health summary (start here to get a `site_id`) |
| `central_get_site_health` | `network-monitoring/v1/site-health/{id}` | Health of one site |
| `central_list_devices` | `network-monitoring/v1/devices` | APs / switches / gateways, filter by type, status, site |
| `central_get_device_inventory` | `network-monitoring/v1/device-inventory` | Device inventory |
| `central_get_ap` / `central_get_ap_radios` | `network-monitoring/v1/aps/{sn}[/radios]` | AP and radio details |
| `central_list_switches` / `central_get_switch` | `network-monitoring/v1/switches[/{sn}]` | Switches |
| `central_list_gateways` / `central_get_gateway` | `network-monitoring/v1/gateways[/{sn}/...]` | Gateways, uplinks, tunnels, ports, VLANs |
| `central_list_clients` / `central_get_client` | `network-monitoring/v1/clients[/{mac}]` | Wired / wireless clients |
| `central_get_client_top_usage` | `network-monitoring/v1/clients-topn-usage` | Top clients by usage |
| `central_get_alerts` | `network-notifications/v1/alerts` | Alerts (default Active, sorted by severity) |
| `central_get_events` | `network-troubleshooting/v1/events` | Troubleshooting events per site / device / client |
| `central_list_wlans` | `network-monitoring/v1/wlans` | WLANs / SSIDs |
| `central_api_get` | allow-listed GET | Other monitoring endpoints (trends, uplink probes, ...) |
| `central_config_catalog` | (offline) | Feature → profile type → device functions (VLAN, OSPF, LAG, VSX, DHCP, AAA, ...) |
| `central_config_discover` | GET per profile type | Which profile types exist in the live tenant, with counts |
| `central_config_scopes` | `network-config/v1/sites`, `device-groups`, `global`, device inventory | Configuration scopes: Global, sites, device groups, devices |
| `central_config_list` / `central_config_get` | `network-config/v1alpha1/{type}[/{name}]` | Read config profiles (passphrases/secrets hidden) |
| `central_config_assignments` | `network-config/v1alpha1/config-assignments` | Which profile is assigned to which scope |
| `central_nac_get` | `network-config/v1alpha1/cnac-*`, `auth-profiles`, ... | Read Central NAC objects (secrets hidden) |
| `central_wlan_plan_create` | (plan only) | Plan a WPA3/WPA2-Personal SSID + role + assignment |
| `central_mpsk_plan_create` | (plan only) | Plan an MPSK SSID (Central NAC) with one role per VLAN |
| `central_mpsk_plan_add` | (plan only) | Plan adding Named MPSK keys to an MPSK SSID |
| `central_config_plan` | (plan only) | Plan create / update / upsert / delete of any profile, or assign / unassign |
| `central_config_plan_batch` | (plan only) | Plan up to 500 operations as one plan (e.g. a whole LLD), one approval, rollback across all |
| `central_site_plan_create` | `network-config/v1/sites` | Plan creating sites (scopes) in an empty Central, with rollback |
| `central_config_raw_plan` | (plan only) | Plan a raw `network-config/` call (sites, device groups, persona assignment, ...) |
| `central_config_plans` | (memory) | Plans waiting for approval |
| `central_whoami` | access token | Connected API gateway and GreenLake workspace, pinned workspace(s), write and approval mode |
| `central_config_apply` | POST/PATCH/DELETE `network-config/...` | **The only tool that writes.** Checks write mode, workspace pin, human approval and the current state, then runs the plan; plans over 25 steps run in the background |
| `central_config_apply_status` | (memory) | Progress of a background apply: step n of N, then OK or FAILED with rollback |
| `central_show_commands` | `network-troubleshooting/v1/{type}/{sn}/showCommands` | Run up to 20 `show` commands on a device, e.g. to validate a push |
| `central_config_audit` | local audit log | Latest applies, errors and rollbacks |
| `central_mpsk_list` | `cnac-named-mpsk-reg` | Named MPSK keys; `reveal=True` shows passphrases (only when asked) |
| `central_stream_status` | SQLite (collector) | Streaming connection state per topic |
| `central_stream_events` | SQLite (collector) | Real-time events filtered by device / client / site / keyword |
| `central_stream_summary` | SQLite (collector) | Activity summary, noisiest devices/clients, alerts, config changes |
| `central_troubleshoot` | REST + SQLite | One device/client: current state + timeline + site context |
| `central_hub_findings` / `central_hub_finding` | Central Hub `/api/v1` | Proactive findings from a Central Hub server |
| `central_hub_plans` / `central_hub_summary` | Central Hub `/api/v1` | Central Hub fix plans and current summary |

## 1. API credentials

1. Sign in to HPE GreenLake → **Manage Workspace** → **Personal API clients**.
2. **Create Personal API client** and pick the **Central instance** in the service manager (not GLP).
3. Store the **client ID** and **client secret** (the secret is shown only once).
4. Pick the **base URL** of the customer's Central cluster, e.g. `https://in1.api.central.arubanetworks.com`
   (APAC-1). Other clusters: `jp1`, `au1`, `us1`/`us2`/`us4`/`us5`/`us6`, `de1`/`de2`/`de3`, `gb1`, `ca1`, `ae1`.

API credentials have the permissions of the user who created them. For monitoring only, create them from a
read-only user; the server is read-only by default anyway. For production, use separate credentials for
monitoring (read-only role) and for change windows (write role), and enable write mode only with the latter.

## Quick setup (macOS)

```bash
cd hpen-mcp-server-apratama
```
```bash
bash setup.sh          # install + self-test + register with Claude Desktop (mock mode)
```
```bash
bash setup.sh --live   # same, with real Central credentials (asked interactively)
```
```bash
bash setup.sh apstra --live   # the Apstra server (see Apstra below); "all --live" sets up both
```

The script creates a virtualenv, runs the self-test and adds an `aruba-central` entry to
`claude_desktop_config.json` without touching other MCP servers. The old config is backed up (`.bak.<timestamp>`).
Then quit Claude Desktop (Cmd+Q) and open it again.

## Quick setup (Windows)

From PowerShell in the project folder:

```powershell
cd hpen-mcp-server-apratama
```
```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1          # install + self-test + register (mock mode)
```
```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Live    # same, with real Central credentials
```

`setup.ps1` does the same as `setup.sh`: it creates the virtualenv, runs the self-test and adds the
`aruba-central` entry to `claude_desktop_config.json` (backed up first as `.bak.<timestamp>`). It updates both
config locations Claude Desktop can use on Windows: `%APPDATA%\Claude` (standard installer) and
`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude` (Microsoft Store / WinGet / MSIX install).
Then quit Claude Desktop (right-click the tray icon > Quit) and open it again.

The manual steps below are only needed without `setup.sh` / `setup.ps1`.

## 2. Manual install

Requires Python 3.10+.

```bash
cd hpen-mcp-server-apratama
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Try mock mode first (dummy data, no connection to Central):

```bash
CENTRAL_MOCK=1 python server.py
```

If there is no error, press Ctrl+C. An MCP server on stdio just waits for input.

## 3. Connect to Claude Desktop

Open **Settings → Developer → Edit Config** and add (adjust the paths):

**macOS / Linux**
```json
{
  "mcpServers": {
    "aruba-central": {
      "command": "/Users/you/hpen-mcp-server-apratama/.venv/bin/python",
      "args": ["/Users/you/hpen-mcp-server-apratama/server.py"],
      "env": {
        "CENTRAL_BASE_URL": "https://in1.api.central.arubanetworks.com",
        "CENTRAL_CLIENT_ID": "xxxxxxxx",
        "CENTRAL_CLIENT_SECRET": "xxxxxxxx"
      }
    }
  }
}
```

**Windows**
```json
{
  "mcpServers": {
    "aruba-central": {
      "command": "C:\\Users\\you\\hpen-mcp-server-apratama\\.venv\\Scripts\\python.exe",
      "args": ["C:\\Users\\you\\hpen-mcp-server-apratama\\server.py"],
      "env": {
        "CENTRAL_BASE_URL": "https://in1.api.central.arubanetworks.com",
        "CENTRAL_CLIENT_ID": "xxxxxxxx",
        "CENTRAL_CLIENT_SECRET": "xxxxxxxx"
      }
    }
  }
}
```

For a demo without Central, use `"env": {"CENTRAL_MOCK": "1"}`.

Restart Claude Desktop; the `aruba-central` tools appear in the tools menu.

**Claude Code:**
```bash
claude mcp add aruba-central -e CENTRAL_BASE_URL=https://in1.api.central.arubanetworks.com -e CENTRAL_CLIENT_ID=xxx -e CENTRAL_CLIENT_SECRET=xxx -- /path/to/.venv/bin/python /path/to/server.py
```

The `env` values are passed to the server process only; they are not sent to the model. Never paste a client secret
into the chat.

## 4. Example questions

- "List all sites; which one has the worst health?"
- "Are any APs offline? At which sites?"
- "Show the highest-severity active alerts at site Branch-1 and explain the likely root cause."
- "Clients with Poor experience at site X: which AP and band are they on?"
- "Check the last 4 hours of events for client aa:bb:cc:dd:ee:ff; why does it fail to connect?"
- "Compare the uplink status of gateway TWXXXXXXX."
- "Write a network health summary for management."

## Streaming API for real-time troubleshooting

MCP is request/response while the Streaming API pushes events continuously, so streaming has two parts:

```
Central Stream Gateway (WSS, CloudEvents + protobuf)
        │  wss://<base-url>/<service>/<version>/<topic>
        ▼
collector.py  (background service via launchd, keeps running when Claude Desktop is closed)
        │  decodes protobuf, stores in SQLite (~/.aruba-central-mcp/stream.db, 24 h retention)
        ▼
server.py  (MCP)  →  central_stream_status / central_stream_events /
                     central_stream_summary / central_troubleshoot
```

**Turn it on:**
```bash
bash setup.sh --stream            # simulator: dummy events + a troubleshooting scenario
```
```bash
bash setup.sh --live --stream     # against the real Central
```
```bash
bash setup.sh --stream-status     # collector state + log
```
```bash
bash setup.sh --stop-stream       # stop the collector
```

On Windows the collector runs as a per-user Task Scheduler task (started at logon, restarted on failure):

```powershell
.\setup.ps1 -Stream               # simulator
.\setup.ps1 -Live -Stream         # against the real Central
.\setup.ps1 -StreamStatus         # task state + log (%LOCALAPPDATA%\aruba-central-mcp\collector.log)
.\setup.ps1 -StopStream           # stop and remove the task
```

The collector's settings, including the client secret, are stored in
`%USERPROFILE%\.aruba-central-mcp\collector-env.json`, readable only by the current user.

**Requirement:** streamed devices need an **Advanced** subscription. On Foundation accounts a topic shows `error`
(403) or receives no events; `central_stream_status` reports this.

**Default topics:** `alert-events`, `ap-events`, `clients-events`, `switch-events`, `audit-trail-events`. Change them
with `CENTRAL_STREAM_TOPICS` (others: `location`, `rssi-events`, `geofence`).

**Implementation notes:**
- Auth uses the same OAuth token as the REST API. The collector reconnects 2 minutes before the 2-hour token expires.
  Central queues events for up to 15 minutes while disconnected.
- The `Subscriber-Id` is unique per machine (`~/.aruba-central-mcp/subscriber_id`), so the collector runs in mirror
  mode and does not take events away from the customer's other consumers (e.g. a SIEM).
- Protobuf decoding uses the official `*_pb2` files of the pycentral v2 SDK. Streaming endpoints still mix `v1` and
  `v1alpha1` and may change between releases.
- Switching workspaces: run `bash setup.sh --live --stream` again. Events of the old workspace stay in the database
  until retention removes them; delete `~/.aruba-central-mcp/stream.db` for a clean start.

**Suggested flow in Claude:**
1. *"Check the streaming status."* → `central_stream_status`
2. *"What happened at site Branch-1 in the last hour?"* → `central_stream_summary`
3. *"Troubleshoot client aa:bb:cc:00:00:02"* or *"Troubleshoot AP CNXXAP0107"* → `central_troubleshoot`: current
   state from REST + the target's stream timeline + the device the client is on + alerts and config changes at the
   same site.
4. *"Find all 802.1X / RADIUS events of the last 30 minutes."* → `central_stream_events` with `search`.

The simulator plays a scenario: RADIUS server group change on WLAN CLINICAL → 802.1X timeouts → AP uplink port
flapping → AP down → Critical alert. Useful to show how the AI correlates events.

## Full configuration coverage (switch, AP, gateway)

In New Central every configuration item is a **profile** under `network-config/v1alpha1/<profile-type>`, assigned to
a scope (Global, site, device group or a single device) for a **device function**. The server does not hard-code one
tool per feature; it works on any profile type:

| Need | How |
|---|---|
| Which profile holds a feature? | `central_config_catalog(feature="ospf")`, `central_config_catalog(device_function="AGG_SWITCH")` |
| Does the tenant have it? | `central_config_discover()` (one GET per type) |
| What does the JSON look like? | `central_config_list` / `central_config_get` on an existing or default profile (e.g. `Aruba-stp`, `Aruba-ntp`) |
| One change | `central_config_plan(action, profile_type, name, body, scope, device_function, local_scope)` |
| Many changes / an LLD | `central_config_plan_batch(operations=[...], title=..., order="dependency")` |
| Per-device values (mgmt IP, SVI IP, VSX keepalive, port settings) | `local_scope="device:<serial>"` → LOCAL profile on that device |
| Single-instance profiles (`lacp`, `ip-routing`, `system-info`) | leave `name` empty |
| Anything else under `network-config/` | `central_config_raw_plan` |

Device functions: `ACCESS_SWITCH`, `AGG_SWITCH`, `CORE_SWITCH`, `CAMPUS_AP`, `MICROBRANCH_AP`, `BRANCH_GW`,
`MOBILITY_GW`, `VPNC`, `BRIDGE`, `HYBRID_NAC`, `SERVICE_PERSONA` (aliases such as `access`, `aggregation`, `core`, `ap`,
`gateway` are accepted).

The catalog marks each profile type with its source: `api` (listed in HPE's API reference), `used` (verified by this
server) or `guess` (name derived from the UI; confirm with `central_config_discover`).

### From a design document (LLD) to Central

1. Attach the LLD (Word, PDF, Excel) to the chat and ask Claude to push it to a site or device group.
2. Claude maps every item (VLANs, port profiles, LAGs, VSX pair, routing, AAA, SSIDs, ...) to profile types with
   `central_config_catalog`, reads existing profiles to match the JSON, and resolves scopes and devices
   (`central_config_scopes(include_devices=True)`).
3. Claude builds **one** plan with `central_config_plan_batch`. Later operations see the planned result of earlier
   ones, so "create VLAN 10, then assign it" works in one batch. Invalid operations are reported all at once and
   nothing is planned.
4. You review the steps and diffs, and approve the plan outside the chat (approval prompt or `approve.py`).
5. `central_config_apply` re-checks Central, then runs the steps in order. If one fails, everything already done is
   rolled back (deletes excepted, see *Guardrails*).

Keep a batch to one logical change (for example one site or one layer) so that the review stays readable.
A batch holds up to 500 operations. Plans with more than 25 steps (`CENTRAL_APPLY_SYNC_MAX_STEPS`) are applied in the
background so the chat does not time out; Claude polls `central_config_apply_status`. After each batch, validate with
`central_show_commands` (for example `show vsx status`, `show ip ospf neighbor`).

### Starting from an empty Central

1. `central_site_plan_create` creates the sites (scopes), then apply it.
2. Push every shared profile (Global and site scopes, filtered by device function). No device is needed: a device
   picks up its configuration when it joins the site with its device function.
3. Per-device values (hostname, loopback, OOBM, SVI and /31 addresses, VSX role) are LOCAL profiles on the device
   scope, so they need the device in the inventory. Claim the devices in GreenLake by serial and MAC (possible before
   the hardware arrives), assign them to Central and to their site, then push the per-device batch.

Not covered by the API, done in GreenLake / the Central UI: claiming devices and subscriptions, and placing devices in a
site. Device groups and device function (persona) assignment can be sent with `central_config_raw_plan`.

## Write mode (configuration from the chat)

The model is the same as [pycentral](https://github.com/aruba/pycentral): New Central configuration consists of
**profiles** (`network-config/v1alpha1/<type>/<name>`, e.g. `wlan-ssids`, `roles`, `layer2-vlan`) that are
**assigned** to scopes (Global, site, device group) through `config-assignments`.

### The guarded flow

1. **Plan** (`central_wlan_plan_create`, `central_mpsk_plan_create`, `central_mpsk_plan_add`, `central_config_plan`,
   `central_config_plan_batch`, ...): validates the input, reads the current state in Central and builds the steps +
   diff. **Nothing is written.** A plan is valid for 60 minutes (`CENTRAL_PLAN_TTL_MINUTES`) and can be applied once.
2. Claude shows the plan (steps, scope, diff) in the chat.
3. **Apply** (`central_config_apply(plan_id)`). Before anything is written the server checks, in this order:
   1. write mode is on (`CENTRAL_WRITE_ENABLED=1`);
   2. the connected GreenLake workspace is a pinned one (`CENTRAL_EXPECTED_WORKSPACE`), and the same one the plan
      was built on;
   3. **a person approved this exact plan outside the chat** (see *Approval*). An approval typed in the chat does not
      count, because the model could produce it itself;
   4. **Central still looks the way it did when the plan was built**: every object the plan touches is read again
      (exists / does not exist, the fields being changed, the full content of what is deleted, assignments). If
      anything changed meanwhile the plan is refused as `STALE` and nothing is written.
4. Steps run in order. If one fails, the steps already done are **rolled back automatically** (create → delete,
   assign → unassign, update → old values of the changed fields). A delete is not rolled back; the old content is
   kept in the plan and the audit log.
5. Every apply, refusal and rollback is written to `~/.aruba-central-mcp/write-audit.jsonl` with the workspace and
   how the plan was approved (secrets masked).

### Approval

`CENTRAL_APPROVAL_MODE` decides how a person approves a plan:

| Mode | How |
|---|---|
| `auto` (default) | The app shows an approval prompt (MCP *elicitation*) if it supports one; otherwise the server waits for `approve.py` |
| `elicit` | Only the approval prompt; refused if the app has no prompt support |
| `file` | Only `approve.py` in a terminal |
| `chat` | Trust the approval in the chat. **Lab / demo only**: nothing stops the model approving by itself |

With `approve.py`, Claude tells you the command when you ask it to apply:

```bash
~/projects/hpen-mcp-server-apratama/.venv/bin/python ~/projects/hpen-mcp-server-apratama/approve.py            # list plans waiting
~/projects/hpen-mcp-server-apratama/.venv/bin/python ~/projects/hpen-mcp-server-apratama/approve.py P-1A2B3C   # review and approve
```

It prints the plan (steps, diffs, notes) and asks you to type the plan id. It refuses to run without a terminal, so a
tool call cannot approve by itself. The approval is bound to the exact plan content (hash) and is used once.
Then tell Claude to apply the plan again.

### Guardrails and their limits

| Guardrail | Setting |
|---|---|
| Read-only unless enabled | `CENTRAL_WRITE_ENABLED=1` (default off) |
| Writes only to pinned workspace(s), read from the access token | `CENTRAL_EXPECTED_WORKSPACE` (set by `setup.sh --live`) |
| Approval outside the chat, bound to the plan content, single use | `CENTRAL_APPROVAL_MODE` |
| State re-check at apply time (no lost updates) | always on |
| Plan expiry, single use | `CENTRAL_PLAN_TTL_MINUTES` |
| Rollback of completed steps when a step fails | always on |
| Audit log of every apply / refusal | `CENTRAL_WRITE_AUDIT` |
| Path allow-lists (GET: monitoring prefixes; raw writes: `network-config/` only), input validation | always on |

Known limits:

- **Anything that can write files in your home folder can forge an approval file** (for example an agent with
  shell access). Use `CENTRAL_APPROVAL_MODE=elicit` with an app that supports approval prompts where that matters.
- The workspace id is read from the access token claims (`platform_customer_id`, then `hpe_workspace_id` and similar; override with
  `CENTRAL_WORKSPACE_CLAIM`). `central_whoami` shows what the server sees; check it once against GreenLake.
- Deletes are not rolled back automatically; updates restore the old values of the changed fields only.
- Steps from `central_config_raw_plan` and the site / SSID / MPSK planners are not all covered by the state
  re-check; the apply result says how many objects were checked.
- Test every new kind of change in a lab workspace first.

Passphrases, shared secrets and keys are **never shown** in tool output, except `central_mpsk_list(reveal=True)`
when the user explicitly asks for MPSK passphrases.

### Policies (role-based ACLs)

In New Central a policy is not attached to a role. A policy holds rules whose source is `ADDRESS_ROLE`, and it must be
in the **policy group** (`policy-groups`, one ordered global list) before it can be assigned to a scope:

1. `central_config_plan(create, roles, <role>)` + scope
2. `central_config_plan(create, policies, <policy>)` (rule source = that role)
3. `central_config_plan(create, policy-groups, <policy>, body={"position": 10})`. This PATCHes `/policy-groups` with
   that entry only; other entries are untouched. Lower positions are evaluated first (`sys_allow_all` = 1999).
4. `central_config_plan(assign, policies, <policy>, scope=...)`

Central's PATCH merges list items by key (e.g. `position`): fields not named in a new item keep their old value. Name
every field explicitly and check the profile with `central_config_get` after applying.

### Turning it on

The server is read-only by default. `setup.sh --live` (or `setup.ps1 -Live`) asks whether to allow configuration
changes and pins the server to the workspace of the credentials you enter. By hand, add to the `env` of
`aruba-central` in `claude_desktop_config.json`:

```json
"CENTRAL_WRITE_ENABLED": "1",
"CENTRAL_EXPECTED_WORKSPACE": "<workspace id from central_whoami>"
```

then quit Claude Desktop (Cmd+Q) and open it again. The Central API client also needs a role that may change
configuration.

### Examples

- "Create SSID `Guest-Floor3`, WPA3/WPA2, password `...`, VLAN 20, at site HQ"
- "Hide SSID `corp-legacy`" (updates `hide-ssid`)
- "Assign SSID `CORP` to Global as well"
- "Delete SSID `old-test`" (the plan unassigns it from every scope first)
- "Which profiles are assigned at site HQ?"

## MPSK (Central NAC Named MPSK)

| Tool | Purpose |
|---|---|
| `central_mpsk_plan_create` | Plan an MPSK SSID: one role per VLAN, SSID `WPA2_MPSK_AES` (Central NAC), assignments, MPSK auth profile. Apply with `central_config_apply`. |
| `central_mpsk_plan_add` | Plan importing Named MPSK keys (one per key, role = its VLAN) into the SSID's Named MPSK store. |
| `central_mpsk_list` | Named MPSK keys per SSID; `reveal=True` shows the passphrases (only when asked). |

Central NAC generates the passphrases (ALPHANUMERIC or WORDS); they cannot be chosen. MPSK does not support WPA3, so
the SSID is not broadcast on 6 GHz. VLANs are set on the roles (`vlan-parameters.access-vlan`); the AP's switch uplink
must trunk those VLANs.

## Central Hub (optional)

Central Hub (published alongside this server) is a companion server that receives Central webhooks, runs proactive health sweeps and
proposes fix plans. These tools read its read-only API:

| Env | Value |
|---|---|
| `CENTRAL_HUB_URL` | e.g. `https://central-hub.example.com` |
| `CENTRAL_HUB_TOKEN` | the hub's `HUB_API_TOKEN` (Settings → Chat commands & API) |
| `CENTRAL_HUB_CA_BUNDLE` | optional: Caddy's internal root CA when the hub uses `tls internal` on an IP |

Approving hub fix plans stays in the hub (dashboard or `APPROVE P-xxxx` in chat); these tools are read-only.

## Technical notes

- **Token:** OAuth2 `client_credentials` at `https://sso.common.cloud.hpe.com/as/token.oauth2`. Tokens last 2 hours,
  are cached and renewed 5 minutes before expiry or on a 401.
- **TLS:** the OS trust store is used (via `truststore`), so SSL-inspection root CAs installed by IT are trusted. Set
  `CENTRAL_CA_BUNDLE` to a PEM file otherwise.
- **Pagination:** list responses carry `next`; Claude calls the tool again with `next` for the following page.
- **Filters:** OData, e.g. `model eq 'AP-635'` or `deviceType in ('SWITCH', 'GATEWAY')`. Supported fields per endpoint
  are in the [API reference](https://developer.arubanetworks.com/new-central/reference).
- **Rate limit:** 5000 API calls per day by default (more with more devices). One question can trigger several tool
  calls; keep this in mind with many users.
- **`v1alpha1` / `v1` endpoints:** parts of the New Central API are still evolving. If an endpoint returns 404 in an
  environment, check the current path in the API reference and adjust `server.py`.
- **Classic Central is not supported**; its tokens and APIs differ.
- **HTTP mode:** `python server.py --http` runs the streamable HTTP transport (for use from another host). Put
  authentication and TLS in front of it for production.
- **Tests:** `CENTRAL_MOCK=1 python selftest.py` (mock: plan → approval → apply, declined approval, stale plan,
  rollback, write mode off, wrong workspace and approval through `approve.py`, against an in-memory configuration API; PowerShell: `$env:CENTRAL_MOCK="1"; python selftest.py`) or `python selftest.py --live` (needs the `CENTRAL_*` env).

## Apstra (data center fabrics)

`apstra_server.py` works with Apstra's own change model instead of replacing it. Changes are made in the **staged**
blueprint, Apstra validates them, and only a **deploy** (commit) pushes them to the fabric. Every committed version
is kept as a Time Voyager **revision** that can be rolled back to.

### Tools

| Tool | Apstra API | What it does |
|---|---|---|
| `apstra_whoami` | `/api/version` | Server URL, Apstra version, user, pinned blueprints, write and approval mode |
| `apstra_list_blueprints` | `/api/blueprints` | Blueprints, and which ones this server may change |
| `apstra_blueprint_status` | `diff-status`, `deploy`, `errors`, `anomalies` | Staging vs deployed version, deploy state, build errors, anomaly count |
| `apstra_get_anomalies` | `anomalies` | Active anomalies |
| `apstra_staged_diff` | `diff` | What is staged but not deployed |
| `apstra_graph_query` | `POST qe` | Read-only graph query on the staging, deployed or operation graph |
| `apstra_api_get` | GET (allow-listed prefixes) | Any other read endpoint, e.g. virtual networks, rendered device config, templates, pools |
| `apstra_list_revisions` | `revisions` | Time Voyager revisions |
| `apstra_stage_plan` | (plan only) | Plan changes to the staged blueprint (POST/PUT/PATCH/DELETE under the blueprint) |
| `apstra_deploy_plan` | (plan only) | Plan a deploy of the staged version, with an anomaly baseline |
| `apstra_revert_plan` | (plan only) | Plan discarding all uncommitted staged changes |
| `apstra_rollback_plan` | (plan only) | Plan staging an older revision (Time Voyager); deploy it with a second plan |
| `apstra_apply` | `PUT deploy`, `POST revert`, `POST rollback`, staged edits | **The only tool that writes.** Checks write mode, pin, human approval and versions, then runs the plan |
| `apstra_apply_status` | (memory) | Progress of a long apply (deploy) |
| `apstra_plans` / `apstra_audit` | (memory / local log) | Plans waiting for approval; applies, refusals and deploy results |

### The flow

1. **Stage** (`apstra_stage_plan`): the blueprint must have no uncommitted changes (`allow_dirty_staging=True`
   overrides this). PUT / PATCH / DELETE targets are read first: the plan shows the field diff and keeps a backup.
   Deploy, revert, rollback and graph-query paths are refused here: they are separate plans.
2. **Apply** (`apstra_apply`): write mode on, blueprint pinned, a person approves this exact plan outside the chat,
   and the staging and deployed versions are the ones the plan was built on (otherwise `STALE`, nothing written).
   If a staged step fails, the staged blueprint is **reverted** to the deployed version.
3. **Deploy** (`apstra_deploy_plan` → `apstra_apply`): refused when there is nothing to deploy or Apstra reports
   build errors. After the deploy the server waits for Apstra to finish, waits `APSTRA_POSTCHECK_SECONDS`, and
   compares the anomalies with the baseline taken when the plan was built: new and cleared anomalies are reported.
4. **Rollback** (`apstra_rollback_plan` → apply → `apstra_deploy_plan` → apply): when new anomalies appear the
   result names the previous revision. Rolling back stages that revision; a second approved plan deploys it.

`approve.py` approves Apstra plans too (their ids start with `A-`, Central plans with `P-`).

### Setup

```bash
bash setup.sh apstra --live      # Windows: .\setup.ps1 apstra -Live
```

It asks for the Apstra URL, user and password, whether to verify the TLS certificate (answer *no* only for a lab
with a self-signed certificate), tests the connection, lists the blueprints, and asks whether to allow changes and
on which blueprint(s). The server is registered as `apstra` in Claude Desktop; if another server already uses that
name, the script asks whether to replace it or to register this one as `apstra-guarded`.

Environment (`env` of the entry in `claude_desktop_config.json`):

| Variable | Meaning |
|---|---|
| `APSTRA_URL`, `APSTRA_USERNAME`, `APSTRA_PASSWORD` | Apstra server and an account (use a least-privilege role) |
| `APSTRA_VERIFY_SSL` | `1` (default) verifies the certificate; `0` for a lab with a self-signed certificate |
| `APSTRA_CA_BUNDLE` | PEM file of the CA that signed the Apstra certificate |
| `APSTRA_WRITE_ENABLED` | `1` allows `apstra_apply` (default: off, read-only) |
| `APSTRA_ALLOWED_BLUEPRINTS` | Blueprint id(s) this server may change, comma-separated; required to write |
| `APSTRA_APPROVAL_MODE` | `auto` (default), `elicit`, `file` or `chat` (lab / demo only), as for Central |
| `APSTRA_STATE_DIR` | Plans, approvals and audit log (default `~/.apstra-mcp`) |
| `APSTRA_PLAN_TTL_MINUTES`, `APSTRA_DEPLOY_TIMEOUT`, `APSTRA_POSTCHECK_SECONDS` | 60 min, 300 s, 30 s by default |
| `APSTRA_MOCK` | `1` runs against an in-memory blueprint |

### Known limits

- Endpoint paths follow Juniper's official SDK (`aos-sdk-api` 6.2). The server is tested against an in-memory mock;
  check it against your Apstra version in a lab first (`apstra_whoami`, `apstra_blueprint_status`, a small stage,
  deploy and rollback).
- The blueprint lock of newer Apstra versions is not used. Concurrent changes are caught by the version check at
  apply time instead (the plan becomes `STALE`).
- The anomaly comparison is a snapshot after a fixed wait: anomalies that need longer to appear are not caught.
- Time Voyager cannot roll back in every case (for example after an Apstra upgrade, a NOS version change or
  accepted manual device configuration); Apstra reports this when the rollback is applied.
- A stage plan makes raw API calls under the blueprint. Read an existing object first to learn its JSON; there are
  no dedicated builders for virtual networks or connectivity templates yet.
- **Tests:** `python selftest_apstra.py` (mock) or `python selftest_apstra.py --live` (read-only, needs the
  `APSTRA_*` env).

## License

MIT, see [LICENSE](LICENSE).

## References

- [Generating & managing access tokens](https://developer.arubanetworks.com/new-central/docs/generating-and-managing-access-tokens)
- [Making API calls](https://developer.arubanetworks.com/new-central/docs/making-api-calls)
- [API reference](https://developer.arubanetworks.com/new-central/reference)
- Endpoint paths follow the official [pycentral](https://github.com/aruba/pycentral) v2 SDK.
- Apstra endpoint paths follow Juniper's official SDK (`aos-sdk-api`, used by the
  [juniper.apstra Ansible collection](https://github.com/Juniper/apstra-ansible-collection)).
- [Apstra Time Voyager](https://www.juniper.net/documentation/us/en/software/apstra6.1/apstra-user-guide/topics/concept/time-voyager.html)
  and [Commit / Revert changes](https://www.juniper.net/documentation/us/en/software/apstra6.1/apstra-user-guide/topics/task/blueprint-commit-revert.html).
