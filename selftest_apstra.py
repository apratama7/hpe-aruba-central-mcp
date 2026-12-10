"""Self-test for apstra_server.py: start it as an MCP server (stdio) and call its tools.

  python selftest_apstra.py          -> mock Apstra (in-memory blueprint): stage -> deploy, declined approval,
                                        staging not clean, stale plan, revert on a failing step, anomaly check
                                        after a deploy, Time Voyager rollback, write mode off, blueprint not
                                        pinned, approval through approve.py
  python selftest_apstra.py --live   -> read-only test against a real Apstra (needs the APSTRA_* env)
"""

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).with_name("apstra_server.py")
LIVE = "--live" in sys.argv
BP = "bp-mock-dc1"
ANSWER = {"action": "accept", "approve": True}  # what the fake approval prompt answers


async def approval_prompt(context, params):
    """Stands in for the user answering the app's approval prompt (MCP elicitation)."""
    from mcp import types
    if ANSWER["action"] != "accept":
        return types.ElicitResult(action=ANSWER["action"])
    return types.ElicitResult(action="accept", content={"approve": ANSWER["approve"]})


async def call(s: ClientSession, name: str, args: dict) -> dict:
    res = await s.call_tool(name, args)
    text = res.content[0].text if res.content else ""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"error": text[:300]}


def report(ok: bool, name: str, detail: str) -> int:
    print(f"  {'OK    ' if ok else 'FAILED'} {name}: {detail}")
    return 0 if ok else 1


def vn(label: str, **extra) -> dict:
    return {"method": "POST", "path": "virtual-networks", "description": f"Create VN {label}",
            "body": {"label": label, "vn_type": "vxlan", **extra}}


async def write_checks(s: ClientSession) -> int:
    failed = 0
    st = await call(s, "apstra_blueprint_status", {"blueprint": "dc1"})
    failed += report(st.get("uncommitted_changes") is False, "apstra_blueprint_status",
                     f"staging v{st.get('staging_version')} / deployed v{st.get('deployed_version')}")

    plan = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-APP")], "title": "add VN-APP"})
    pid = plan.get("plan_id", "")
    failed += report(pid.startswith("A-"), "apstra_stage_plan", f"{pid}, {len(plan.get('steps', []))} step(s)")
    ANSWER.update(action="decline")
    res = await call(s, "apstra_apply", {"plan_id": pid})
    failed += report(res.get("result") == "NOT_APPROVED", "approval declined", res.get("reason", str(res))[:90])
    ANSWER.update(action="accept", approve=True)
    res = await call(s, "apstra_apply", {"plan_id": pid})
    failed += report(res.get("result") == "OK" and res.get("approved_by") == "approval prompt",
                     "stage applied", f"{res.get('result')}, staging v{res.get('staging_version')}")

    dirty = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-X")]})
    failed += report("uncommitted" in dirty.get("error", ""), "stage refused on dirty staging",
                     dirty.get("error", str(dirty))[:90])
    diff = await call(s, "apstra_staged_diff", {"blueprint": "dc1"})
    failed += report(bool(diff.get("diff", {}).get("added")), "apstra_staged_diff", str(diff.get("diff"))[:90])

    dep = await call(s, "apstra_deploy_plan", {"blueprint": "dc1", "description": "CR-1 add VN-APP"})
    res = await call(s, "apstra_apply", {"plan_id": dep.get("plan_id", "")})
    failed += report(res.get("result") == "OK" and res.get("anomalies", {}).get("new") == 0, "deploy applied",
                     f"{res.get('result')}, deployed v{res.get('deployed_version')}, anomalies {res.get('anomalies')}")

    a = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-A")]})
    b = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-B")]})
    rb = await call(s, "apstra_apply", {"plan_id": b.get("plan_id", "")})
    ra = await call(s, "apstra_apply", {"plan_id": a.get("plan_id", "")})
    failed += report(rb.get("result") == "OK" and ra.get("result") == "STALE", "stale plan refused",
                     "; ".join(ra.get("problems", [])) or str(ra)[:120])
    rv = await call(s, "apstra_revert_plan", {"blueprint": "dc1"})
    res = await call(s, "apstra_apply", {"plan_id": rv.get("plan_id", "")})
    st = await call(s, "apstra_blueprint_status", {"blueprint": "dc1"})
    failed += report(res.get("result") == "OK" and st.get("uncommitted_changes") is False, "revert plan",
                     f"staging v{st.get('staging_version')} = deployed v{st.get('deployed_version')}")

    bad = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-OK"), vn("VN-BAD", __mock_fail__=True)]})
    res = await call(s, "apstra_apply", {"plan_id": bad.get("plan_id", "")})
    st = await call(s, "apstra_blueprint_status", {"blueprint": "dc1"})
    failed += report(res.get("result") == "FAILED" and "reverted" in res.get("rollback", "")
                     and st.get("uncommitted_changes") is False, "failed stage reverted", res.get("rollback", str(res))[:90])

    st1 = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-RISKY")]})
    await call(s, "apstra_apply", {"plan_id": st1.get("plan_id", "")})
    dep = await call(s, "apstra_deploy_plan", {"blueprint": "dc1", "description": "CR-2 __mock_anomaly__"})
    res = await call(s, "apstra_apply", {"plan_id": dep.get("plan_id", "")})
    cand = (res.get("rollback_candidate") or {}).get("revision_id")
    failed += report(res.get("anomalies", {}).get("new") == 1 and cand is not None, "new anomaly after deploy",
                     f"new {res.get('anomalies', {}).get('new')}, rollback candidate revision {cand}")
    rp = await call(s, "apstra_rollback_plan", {"blueprint": "dc1", "revision_id": str(cand)})
    res = await call(s, "apstra_apply", {"plan_id": rp.get("plan_id", "")})
    dep = await call(s, "apstra_deploy_plan", {"blueprint": "dc1", "description": f"rollback to {cand}"})
    res2 = await call(s, "apstra_apply", {"plan_id": dep.get("plan_id", "")})
    failed += report(res.get("result") == "OK" and res2.get("result") == "OK"
                     and res2.get("anomalies", {}).get("after") == 0, "Time Voyager rollback + deploy",
                     f"stage {res.get('result')}, deploy {res2.get('result')}, anomalies after {res2.get('anomalies', {}).get('after')}")

    bad_path = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [
        {"method": "PUT", "path": "deploy", "body": {"version": 1}}]})
    failed += report("not allowed" in bad_path.get("error", ""), "deploy hidden in a stage plan refused",
                     bad_path.get("error", str(bad_path))[:90])
    audit = await call(s, "apstra_audit", {"limit": 50})
    failed += report(len(audit.get("entries", [])) >= 8, "apstra_audit", f"{len(audit.get('entries', []))} entries")
    return failed


async def guard_check(extra_env: dict, check) -> int:
    env = dict(os.environ, APSTRA_MOCK="1", APSTRA_POSTCHECK_SECONDS="0",
               APSTRA_STATE_DIR=tempfile.mkdtemp(prefix="apstra-mcp-selftest-"), **extra_env)
    for k in [k for k, v in env.items() if v is None]:
        env.pop(k)
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:  # no approval prompt support
            await s.initialize()
            return await check(s, env)


async def check_write_off(s, env) -> int:
    p = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-G")]})
    res = await call(s, "apstra_apply", {"plan_id": p.get("plan_id", "")})
    return report("Write mode is off" in res.get("error", ""), "write mode off by default", res.get("error", str(res))[:80])


async def check_not_pinned(s, env) -> int:
    p = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-G")]})
    res = await call(s, "apstra_apply", {"plan_id": p.get("plan_id", "")})
    return report("not in APSTRA_ALLOWED_BLUEPRINTS" in res.get("error", ""), "blueprint not pinned refused",
                  res.get("error", str(res))[:80])


async def check_file_approval(s, env) -> int:
    sys.path.insert(0, str(SERVER.parent))
    import approve
    failed = 0
    p = await call(s, "apstra_stage_plan", {"blueprint": "dc1", "operations": [vn("VN-F")]})
    pid = p.get("plan_id", "")
    res = await call(s, "apstra_apply", {"plan_id": pid})
    failed += report(res.get("result") == "NOT_APPROVED" and "approve.py" in res.get("reason", ""),
                     "no prompt support -> waits for approve.py", res.get("reason", str(res))[:80])
    approve.STATE_DIRS["A"] = Path(env["APSTRA_STATE_DIR"])
    plan = approve.load_plan(pid)
    failed += report(bool(plan) and plan.get("product") == "Apstra", "plan summary for approve.py",
                     f"{plan.get('target')}" if plan else "missing")
    approve.write_approval(plan)
    res = await call(s, "apstra_apply", {"plan_id": pid})
    failed += report(res.get("result") == "OK" and res.get("approved_by") == "approve.py",
                     "apply after approve.py", f"{res.get('result')} via {res.get('approved_by')}")
    return failed


async def main() -> int:
    env = dict(os.environ)
    if not LIVE:
        env.update(APSTRA_MOCK="1", APSTRA_WRITE_ENABLED="1", APSTRA_ALLOWED_BLUEPRINTS=BP,
                   APSTRA_APPROVAL_MODE="auto", APSTRA_POSTCHECK_SECONDS="0",
                   APSTRA_STATE_DIR=tempfile.mkdtemp(prefix="apstra-mcp-selftest-"))
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    failed = 0
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w, elicitation_callback=approval_prompt) as s:
            await s.initialize()
            print(f"  {len((await s.list_tools()).tools)} tools loaded")
            who = await call(s, "apstra_whoami", {})
            failed += report("error" not in who, "apstra_whoami",
                             f"Apstra {who.get('apstra_version', {}).get('version')}, pinned {who.get('pinned_blueprints')}, "
                             f"write mode {who.get('write_mode')}" if "error" not in who else who["error"][:200])
            bps = await call(s, "apstra_list_blueprints", {})
            failed += report("error" not in bps, "apstra_list_blueprints",
                             f"{bps.get('count')} blueprint(s)" if "error" not in bps else bps["error"][:200])
            if not LIVE:
                failed += await write_checks(s)
    if not LIVE:
        failed += await guard_check({"APSTRA_WRITE_ENABLED": None}, check_write_off)
        failed += await guard_check({"APSTRA_WRITE_ENABLED": "1", "APSTRA_ALLOWED_BLUEPRINTS": "bp-other"},
                                    check_not_pinned)
        failed += await guard_check({"APSTRA_WRITE_ENABLED": "1", "APSTRA_ALLOWED_BLUEPRINTS": BP},
                                    check_file_approval)
    return failed


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(main()) else 0)
