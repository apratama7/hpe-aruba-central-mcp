"""Self-test: start server.py as an MCP server (stdio) and call a few tools.

  CENTRAL_MOCK=1 python selftest.py   -> test with dummy data, including plan -> apply -> rollback
                                         against the in-memory mock configuration API
  python selftest.py --live           -> read-only test against the real Central (needs the CENTRAL_* env)
"""

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).with_name("server.py")
LIVE = "--live" in sys.argv


async def call(s: ClientSession, name: str, args: dict) -> dict:
    res = await s.call_tool(name, args)
    text = res.content[0].text if res.content else ""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"error": text[:200]}


def report(ok: bool, name: str, detail: str) -> int:
    print(f"  {'OK    ' if ok else 'FAILED'} {name}: {detail}")
    return 0 if ok else 1


async def write_checks(s: ClientSession) -> int:
    """Mock only: plan -> apply -> verify, and rollback on a failing step."""
    failed = 0
    cat = await call(s, "central_config_catalog", {"feature": "ospf"})
    failed += report(cat.get("count", 0) >= 1, "central_config_catalog", f"ospf -> {cat['profiles'][0]['profile_type']}"
                     if cat.get("count") else str(cat)[:200])

    plan = await call(s, "central_config_plan_batch", {"title": "selftest", "operations": [
        {"action": "create", "feature": "vlan", "name": "10", "body": {"vlan": 10, "name": "DATA"},
         "scope": "global", "device_function": "ACCESS_SWITCH"},
        {"action": "upsert", "profile_type": "lacp", "body": {"system-priority": 100}},
        {"action": "create", "profile_type": "ethernet-interfaces", "name": "1/1/1",
         "body": {"description": "uplink"}, "local_scope": "device:SGXXSW0303"},
    ]})
    if "plan_id" not in plan:
        return failed + report(False, "central_config_plan_batch", str(plan)[:300])
    failed += report(True, "central_config_plan_batch", f"{len(plan['steps'])} steps")
    applied = await call(s, "central_config_apply", {"plan_id": plan["plan_id"]})
    failed += report(applied.get("result") == "OK", "central_config_apply", applied.get("result", str(applied)[:200]))
    vlan = await call(s, "central_config_get", {"profile_type": "layer2-vlan", "name": "10"})
    failed += report(vlan.get("name") == "DATA", "central_config_get", f"layer2-vlan/10 = {vlan}")

    bad = await call(s, "central_config_plan_batch", {"operations": [
        {"action": "create", "profile_type": "layer2-vlan", "name": "20", "body": {"vlan": 20}},
        {"action": "create", "profile_type": "layer2-vlan", "name": "30", "body": {"vlan": 30, "__mock_fail__": True}},
    ]})
    res = await call(s, "central_config_apply", {"plan_id": bad.get("plan_id", "")})
    gone = await call(s, "central_config_get", {"profile_type": "layer2-vlan", "name": "20"})
    failed += report(res.get("result") == "FAILED" and "error" in gone, "rollback",
                     "failed step rolled back the earlier create" if "error" in gone else str(res)[:200])
    return failed


async def main() -> int:
    env = dict(os.environ)
    if not LIVE:
        env["CENTRAL_MOCK"] = "1"
        env["CENTRAL_STATE_DIR"] = tempfile.mkdtemp(prefix="aruba-central-mcp-selftest-")
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    failed = 0
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = (await s.list_tools()).tools
            print(f"  {len(tools)} tools loaded")
            checks = [
                ("central_list_sites", {"limit": 5}),
                ("central_list_devices", {"limit": 5}),
                ("central_get_alerts", {"limit": 5}),
            ]
            for name, args in checks:
                data = await call(s, name, args)
                if isinstance(data, dict) and "error" in data:
                    failed += report(False, name, data["error"][:300])
                else:
                    n = len(data.get("items", [])) if isinstance(data, dict) else "?"
                    failed += report(True, name, f"{n} item")
            if not LIVE:
                failed += await write_checks(s)
    return failed


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
