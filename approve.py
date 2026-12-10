"""Approve a change plan of the MCP servers in this repository, outside the chat.

  python approve.py              list the plans waiting for approval (Aruba Central and Apstra)
  python approve.py P-1A2B3C     show an Aruba Central plan and approve it (you type the plan id to confirm)
  python approve.py A-1A2B3C     same for an Apstra plan

central_config_apply / apstra_apply only write a plan after it was approved here (or in the app's approval
prompt), and only if the approval matches that exact plan. This script must be run by a person in a terminal:
it refuses to approve when stdin is not a terminal, so a tool call cannot approve a plan by itself.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
import time
from pathlib import Path

# Plan id prefix -> state folder of the server that wrote it.
STATE_DIRS = {
    "P": Path(os.environ.get("CENTRAL_STATE_DIR", Path.home() / ".aruba-central-mcp")),
    "A": Path(os.environ.get("APSTRA_STATE_DIR", Path.home() / ".apstra-mcp")),
}
# Set by tests to use one folder for every prefix.
PLAN_DIR: Path | None = None
APPROVAL_DIR: Path | None = None


def _dirs(plan_id: str) -> tuple[Path, Path]:
    if PLAN_DIR is not None and APPROVAL_DIR is not None:
        return PLAN_DIR, APPROVAL_DIR
    base = STATE_DIRS.get(plan_id.split("-")[0], STATE_DIRS["P"])
    return base / "plans", base / "approvals"


def load_plan(plan_id: str) -> dict | None:
    f = _dirs(plan_id)[0] / f"{plan_id}.json"
    try:
        return json.loads(f.read_text())
    except (OSError, ValueError):
        return None


def pending() -> list[dict]:
    now = time.time()
    plans = []
    folders = [PLAN_DIR] if PLAN_DIR is not None else [d / "plans" for d in STATE_DIRS.values()]
    for d in folders:
        for f in sorted(d.glob("*-*.json")) if d.exists() else []:
            try:
                p = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
            if p.get("expires", 0) > now:
                plans.append(p)
    return plans


def show(p: dict) -> None:
    mins = int((p["expires"] - time.time()) / 60)
    print(f"\nPlan {p['plan_id']} ({p.get('product', 'Aruba Central')}): {p['title']}")
    print(f"Target: {p.get('target') or p.get('workspace') or 'unknown'}    expires in {mins} min")
    print(f"{len(p['steps'])} step(s):")
    for s in p["steps"]:
        print(f"  {s['no']:>3}. {s['description']}")
        print(f"       {s['request']}")
        for line in s.get("diff") or []:
            print(f"       {line}")
        if "body" in s:
            body = json.dumps(s["body"], ensure_ascii=False)
            print(f"       body: {body[:300]}{' ...' if len(body) > 300 else ''}")
    for n in p.get("notes") or []:
        print(f"  note: {n}")
    print()


def write_approval(plan: dict) -> Path:
    """Record the approval of this exact plan (its hash) for the MCP server."""
    approval_dir = _dirs(plan["plan_id"])[1]
    approval_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    f = approval_dir / f"{plan['plan_id']}.json"
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"plan_id": plan["plan_id"], "hash": plan["hash"], "expires": plan["expires"],
                   "approved_at": time.time(), "approved_by": getpass.getuser()}, fh)
    return f


def main() -> int:
    args = sys.argv[1:]
    if not args:
        plans = pending()
        if not plans:
            print("No plans are waiting for approval.")
        for p in plans:
            print(f"{p['plan_id']}  {p.get('product', 'Aruba Central'):<13} {len(p['steps']):>3} step(s)  {p['title']}")
        return 0
    plan_id = args[0].strip().upper()
    plan = load_plan(plan_id)
    if not plan:
        print(f"Plan {plan_id} not found in {_dirs(plan_id)[0]}.")
        return 1
    if plan.get("expires", 0) < time.time():
        print(f"Plan {plan_id} has expired. Ask Claude to build it again.")
        return 1
    show(plan)
    if not sys.stdin.isatty():
        print("Refused: run this yourself in a terminal (stdin is not a terminal).")
        return 2
    typed = input(f"Type the plan id ({plan_id}) to approve it, anything else cancels: ").strip().upper()
    if typed != plan_id:
        print("Not approved.")
        return 1
    write_approval(plan)
    print(f"Approved. Tell Claude to apply {plan_id}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
