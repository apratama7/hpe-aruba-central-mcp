"""Self-test: start server.py as an MCP server (stdio) and call a few tools.

  CENTRAL_MOCK=1 python selftest.py   -> test with dummy data against the in-memory mock configuration API:
                                         plan -> approval -> apply, declined approval, stale plan, rollback,
                                         write mode off, wrong workspace, approval through approve.py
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


ANSWER = {"action": "accept", "approve": True}  # what the fake approval prompt answers


async def approval_prompt(context, params):
    """Stands in for the user answering the app's approval prompt (MCP elicitation)."""
    from mcp import types
    if ANSWER["action"] != "accept":
        return types.ElicitResult(action=ANSWER["action"])
    return types.ElicitResult(action="accept", content={"approve": ANSWER["approve"]})


async def write_checks(s: ClientSession) -> int:
    """Mock only: plan -> approval -> apply -> verify; decline; stale plan; rollback on a failing step."""
    failed = 0
    who = await call(s, "central_whoami", {})
    failed += report(who.get("workspace_id") == "mock-workspace" and who.get("writes_allowed_here") is True,
                     "central_whoami", f"workspace {who.get('workspace_id')}, writes allowed {who.get('writes_allowed_here')}")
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

    ANSWER.update(action="decline")
    res = await call(s, "central_config_apply", {"plan_id": plan["plan_id"]})
    failed += report(res.get("result") == "NOT_APPROVED", "approval declined", res.get("reason", str(res))[:120])
    ANSWER.update(action="accept", approve=False)
    res = await call(s, "central_config_apply", {"plan_id": plan["plan_id"]})
    failed += report(res.get("result") == "NOT_APPROVED", "approval box left unticked", res.get("reason", str(res))[:120])

    ANSWER.update(action="accept", approve=True)
    applied = await call(s, "central_config_apply", {"plan_id": plan["plan_id"]})
    failed += report(applied.get("result") == "OK" and applied.get("approved_by") == "approval prompt",
                     "central_config_apply", f"{applied.get('result')} via {applied.get('approved_by')}, "
                     f"{applied.get('preconditions_checked')} preconditions checked" if "result" in applied else str(applied)[:200])
    vlan = await call(s, "central_config_get", {"profile_type": "layer2-vlan", "name": "10"})
    failed += report(vlan.get("name") == "DATA", "central_config_get", f"layer2-vlan/10 = {vlan}")

    # Two plans on the same VLAN: after B is applied, A no longer matches Central and must be refused.
    a = await call(s, "central_config_plan", {"action": "update", "profile_type": "layer2-vlan", "name": "10",
                                              "body": {"name": "PLAN-A"}})
    b = await call(s, "central_config_plan", {"action": "update", "profile_type": "layer2-vlan", "name": "10",
                                              "body": {"name": "PLAN-B"}})
    rb = await call(s, "central_config_apply", {"plan_id": b.get("plan_id", "")})
    ra = await call(s, "central_config_apply", {"plan_id": a.get("plan_id", "")})
    vlan = await call(s, "central_config_get", {"profile_type": "layer2-vlan", "name": "10"})
    failed += report(rb.get("result") == "OK" and ra.get("result") == "STALE" and vlan.get("name") == "PLAN-B",
                     "stale plan refused", "; ".join(ra.get("problems", [])) or str(ra)[:200])

    bad = await call(s, "central_config_plan_batch", {"operations": [
        {"action": "create", "profile_type": "layer2-vlan", "name": "20", "body": {"vlan": 20}},
        {"action": "create", "profile_type": "layer2-vlan", "name": "30", "body": {"vlan": 30, "__mock_fail__": True}},
    ]})
    res = await call(s, "central_config_apply", {"plan_id": bad.get("plan_id", "")})
    gone = await call(s, "central_config_get", {"profile_type": "layer2-vlan", "name": "20"})
    failed += report(res.get("result") == "FAILED" and "error" in gone, "rollback",
                     "failed step rolled back the earlier create" if "error" in gone else str(res)[:200])
    return failed


async def guard_checks(extra_env: dict, check) -> int:
    """Start a separate mock server with other guard settings and run one check against it."""
    env = dict(os.environ, CENTRAL_MOCK="1",
               CENTRAL_STATE_DIR=tempfile.mkdtemp(prefix="aruba-central-mcp-selftest-"), **extra_env)
    for k in [k for k, v in env.items() if v is None]:
        env.pop(k)
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:  # no elicitation support: like a client without approval prompts
            await s.initialize()
            return await check(s, env)


async def _plan_one(s: ClientSession) -> dict:
    return await call(s, "central_config_plan", {"action": "create", "profile_type": "layer2-vlan", "name": "50",
                                                 "body": {"vlan": 50, "name": "GUARD"}})


async def check_write_off(s, env) -> int:
    p = await _plan_one(s)
    res = await call(s, "central_config_apply", {"plan_id": p.get("plan_id", "")})
    return report("Write mode is off" in res.get("error", ""), "write mode off by default", res.get("error", str(res))[:90])


async def check_wrong_workspace(s, env) -> int:
    p = await _plan_one(s)
    res = await call(s, "central_config_apply", {"plan_id": p.get("plan_id", "")})
    return report("pinned to" in res.get("error", ""), "wrong workspace refused", res.get("error", str(res))[:90])


async def check_file_approval(s, env) -> int:
    sys.path.insert(0, str(SERVER.parent))
    import approve
    failed = 0
    p = await _plan_one(s)
    pid = p.get("plan_id", "")
    res = await call(s, "central_config_apply", {"plan_id": pid})
    failed += report(res.get("result") == "NOT_APPROVED" and "approve.py" in res.get("reason", ""),
                     "no prompt support -> waits for approve.py", res.get("reason", str(res))[:90])
    approve.PLAN_DIR = Path(env["CENTRAL_STATE_DIR"]) / "plans"
    approve.APPROVAL_DIR = Path(env["CENTRAL_STATE_DIR"]) / "approvals"
    plan = approve.load_plan(pid)
    failed += report(bool(plan) and "hash" in plan, "plan summary for approve.py", f"{len(plan['steps'])} step(s)" if plan else "missing")
    approve.write_approval(plan)
    res = await call(s, "central_config_apply", {"plan_id": pid})
    failed += report(res.get("result") == "OK" and res.get("approved_by") == "approve.py",
                     "apply after approve.py", f"{res.get('result')} via {res.get('approved_by')}")
    return failed


async def main() -> int:
    env = dict(os.environ)
    if not LIVE:
        env.update(CENTRAL_MOCK="1", CENTRAL_WRITE_ENABLED="1", CENTRAL_EXPECTED_WORKSPACE="mock-workspace",
                   CENTRAL_APPROVAL_MODE="auto",
                   CENTRAL_STATE_DIR=tempfile.mkdtemp(prefix="aruba-central-mcp-selftest-"))
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    failed = 0
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w, elicitation_callback=approval_prompt) as s:
            await s.initialize()
            tools = (await s.list_tools()).tools
            print(f"  {len(tools)} tools loaded")
            who = await call(s, "central_whoami", {})
            if LIVE:
                failed += report("error" not in who, "central_whoami",
                                 f"workspace {who.get('workspace_id')}, pinned {who.get('pinned_workspaces')}, "
                                 f"write mode {who.get('write_mode')}" if "error" not in who else who["error"][:200])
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
    if not LIVE:
        failed += await guard_checks({"CENTRAL_WRITE_ENABLED": None}, check_write_off)
        failed += await guard_checks({"CENTRAL_WRITE_ENABLED": "1", "CENTRAL_EXPECTED_WORKSPACE": "some-other-workspace"},
                                     check_wrong_workspace)
        failed += await guard_checks({"CENTRAL_WRITE_ENABLED": "1", "CENTRAL_EXPECTED_WORKSPACE": "mock-workspace",
                                      "CENTRAL_APPROVAL_MODE": "auto"}, check_file_approval)
    return failed


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
