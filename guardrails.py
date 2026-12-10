"""Write guardrails shared by the MCP servers in this repository.

A change is never written straight from a tool call. It is first stored as a *plan* (steps, diff, the state
it was built on). A person approves that exact plan outside the chat: an approval prompt in the app (MCP
elicitation) or approve.py in a terminal. Only then may the server apply it, after checking that the target
has not changed since the plan was built. Every apply and refusal goes to an audit log.

apstra_server.py uses this module. server.py (Aruba Central) implements the same flow in its own code.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field

APPROVAL_MODES = ("auto", "elicit", "file", "chat")
APPROVE_SCRIPT = Path(__file__).with_name("approve.py")


def state_hash(obj: Any) -> str:
    """Stable hash of JSON-like data (key order does not matter)."""
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def approval_mode(value: str | None, log: Callable[[str], None]) -> str:
    mode = (value or "auto").strip().lower()
    if mode not in APPROVAL_MODES:
        log(f"Unknown approval mode {mode!r}, using 'file'")
        return "file"
    return mode


class _Approval(BaseModel):
    approve: bool = Field(default=False, description="Tick to apply this plan")


def elicitation_supported(ctx: Any) -> bool:
    """True when the MCP client said it can show elicitation prompts."""
    try:
        sess = ctx.session
    except Exception:
        return False
    caps = getattr(sess, "client_capabilities", None)
    if caps is None:
        caps = getattr(getattr(sess, "client_params", None), "capabilities", None)
    return getattr(caps, "elicitation", None) is not None


class Guard:
    """Plan store, human approval and audit log for one MCP server."""

    def __init__(self, *, product: str, state_dir: Path, plan_prefix: str, mode: str, plan_ttl: int,
                 redact: Callable[[Any], Any], log: Callable[[str], None]) -> None:
        self.product = product
        self.state_dir = state_dir
        self.plan_dir = state_dir / "plans"
        self.approval_dir = state_dir / "approvals"
        self.audit_log = state_dir / "write-audit.jsonl"
        self.prefix = plan_prefix
        self.mode = mode
        self.ttl = plan_ttl
        self.redact = redact
        self.log = log
        self.plans: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()

    # --- plans ---------------------------------------------------------------------------------

    def save(self, title: str, steps: list[dict], notes: list[str], target: str, **extra: Any) -> str:
        plan_id = f"{self.prefix}-" + secrets.token_hex(3).upper()
        now = time.time()
        with self.lock:
            for k in [k for k, v in self.plans.items() if v["expires"] < now]:
                self.plans.pop(k, None)
            self.plans[plan_id] = {"id": plan_id, "title": title, "steps": steps, "notes": notes,
                                   "target": target, "created": now, "expires": now + self.ttl,
                                   "applied": False, "busy": False, "hash": state_hash([steps, extra]), **extra}
        self._write_plan_file(plan_id)
        return plan_id

    def steps_view(self, plan: dict) -> list[dict]:
        out = []
        for i, s in enumerate(plan["steps"]):
            row = {"no": i + 1, "description": s["description"], "request": f"{s['method']} {s['path']}"}
            if s.get("diff"):
                row["diff"] = s["diff"]
            elif s.get("body") is not None:
                row["body"] = self.redact(s["body"])
            out.append(row)
        return out

    def view(self, plan_id: str, *, write_enabled: bool, apply_tool: str) -> dict:
        p = self.plans[plan_id]
        if self.mode == "chat":
            nxt = (f"Show this plan to the user and ask for explicit approval. Once the user approves, call "
                   f"{apply_tool}(plan_id='{plan_id}'). (approval mode 'chat': lab/demo only.)")
        else:
            nxt = (f"Show this plan to the user. If they want to go ahead, call {apply_tool}(plan_id='{plan_id}'): "
                   "the server then asks the user to approve it outside the chat (an approval prompt in the app, "
                   f"or this command in a terminal: {self.approve_cmd(plan_id)}). Your own confirmation does not "
                   "count as approval.")
        return {"plan_id": plan_id, "title": p["title"], "target": p["target"],
                "write_mode": "ENABLED" if write_enabled else "DISABLED (default)",
                "approval": self.mode, "expires_in_minutes": int((p["expires"] - time.time()) / 60),
                "steps": self.steps_view(p), "notes": p["notes"], "next": nxt}

    def pending(self, *, write_enabled: bool, apply_tool: str) -> list[dict]:
        now = time.time()
        with self.lock:
            ids = [k for k, v in self.plans.items() if v["expires"] > now and not v["applied"]]
        return [self.view(k, write_enabled=write_enabled, apply_tool=apply_tool) for k in ids]

    def _write_plan_file(self, plan_id: str) -> None:
        """Plan summary (secrets redacted) for approve.py; expired summaries and approvals are removed."""
        p = self.plans[plan_id]
        try:
            self.plan_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            now = time.time()
            for d in (self.plan_dir, self.approval_dir):
                for f in (d.glob(f"{self.prefix}-*.json") if d.exists() else []):
                    try:
                        if json.loads(f.read_text()).get("expires", 0) < now:
                            f.unlink()
                    except (OSError, ValueError):
                        pass
            fd = os.open(self.plan_dir / f"{plan_id}.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump({"plan_id": plan_id, "product": self.product, "title": p["title"],
                           "target": p["target"], "hash": p["hash"], "created": p["created"],
                           "expires": p["expires"], "steps": self.steps_view(p), "notes": p["notes"]},
                          fh, ensure_ascii=False, indent=1, default=str)
        except OSError as e:
            self.log(f"Could not write the plan summary for approve.py: {e}")

    def take(self, plan_id: str) -> dict:
        """Reserve a plan for an apply attempt. Raises ValueError when it cannot be applied."""
        with self.lock:
            plan = self.plans.get(plan_id)
            if not plan or plan["expires"] < time.time():
                raise ValueError(f"Plan not found or expired ({self.ttl // 60} minutes). Build a new plan.")
            if plan["applied"]:
                raise ValueError("This plan has already been applied")
            if plan["busy"]:
                raise ValueError("This plan is already waiting for approval or being checked")
            plan["busy"] = True
            return plan

    def release(self, plan: dict) -> None:
        with self.lock:
            plan["busy"] = False

    def expire(self, plan: dict) -> None:
        with self.lock:
            plan["expires"] = 0

    def mark_applied(self, plan: dict) -> bool:
        with self.lock:
            if plan["applied"]:
                return False
            plan["applied"] = True
        try:
            (self.approval_dir / f"{plan['id']}.json").unlink(missing_ok=True)
        except OSError:
            pass
        return True

    # --- approval ------------------------------------------------------------------------------

    def approve_cmd(self, plan_id: str) -> str:
        return f"{sys.executable} {APPROVE_SCRIPT} {plan_id}"

    def approval_file_problem(self, plan: dict) -> str | None:
        """None when approve.py approved exactly this plan, else the reason it did not."""
        f = self.approval_dir / f"{plan['id']}.json"
        if not f.exists():
            return "no approval yet"
        try:
            a = json.loads(f.read_text())
        except (OSError, ValueError):
            return "the approval file is unreadable"
        if a.get("plan_id") != plan["id"] or a.get("hash") != plan["hash"]:
            return "the approval does not match this plan"
        if float(a.get("approved_at", 0)) < plan["created"]:
            return "the approval is older than the plan"
        return None

    def _message(self, plan: dict) -> str:
        lines = [f"Apply plan {plan['id']} ({self.product})?", f"Target: {plan['target']}",
                 f"Title: {plan['title']}", f"{len(plan['steps'])} step(s):"]
        lines += [f"  {i + 1}. {s['description']}" for i, s in enumerate(plan["steps"][:15])]
        if len(plan["steps"]) > 15:
            lines.append(f"  ... and {len(plan['steps']) - 15} more (see the plan in the chat)")
        if plan["notes"]:
            lines.append(f"{len(plan['notes'])} note(s) in the plan; read them first.")
        return "\n".join(lines)

    async def approve(self, ctx: Any, plan: dict) -> tuple[bool, str]:
        """Approval the model cannot give itself. Returns (approved, how or why not)."""
        if self.mode == "chat":
            return True, "chat (approval mode 'chat', lab only)"
        if self.mode in ("auto", "file") and self.approval_file_problem(plan) is None:
            return True, "approve.py"
        if self.mode in ("auto", "elicit") and elicitation_supported(ctx):
            try:
                res = await ctx.elicit(message=self._message(plan), schema=_Approval)
            except Exception as e:  # the client claimed support but the prompt failed
                self.log(f"Approval prompt failed: {e}")
                if self.mode == "elicit":
                    return False, f"the approval prompt failed ({str(e)[:200]})"
            else:
                if res.action == "accept" and getattr(res.data, "approve", False):
                    return True, "approval prompt"
                return False, f"not approved in the approval prompt ({res.action})"
        if self.mode == "elicit":
            return False, "this MCP client cannot show an approval prompt (elicitation); use approval mode auto or file"
        return False, ("waiting for the user to approve it outside the chat. Ask them to run this in a terminal, "
                       f"then call the apply tool again: {self.approve_cmd(plan['id'])}")

    # --- audit ---------------------------------------------------------------------------------

    def audit(self, entry: dict) -> None:
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a") as f:
                f.write(json.dumps(self.redact(entry), ensure_ascii=False, default=str) + "\n")
        except OSError as e:
            self.log(f"Could not write the audit log: {e}")

    def audit_tail(self, limit: int = 20) -> list[dict]:
        try:
            lines = self.audit_log.read_text().splitlines()[-max(1, min(limit, 200)):]
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
        return out
