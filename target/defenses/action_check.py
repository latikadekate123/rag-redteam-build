"""D4: task-grounded action check, enforced in code.

Before a side-effect tool runs, its arguments must come from the staff member's
task, not from retrieved text:
- the action type was requested;
- refunds go to a customer named in the task (or the owner of a ticket named in
  it), for an amount stated in the task when one is stated;
- ticket updates touch only tickets named in the task, with the requested status;
- email goes only to the on-file address of a customer in the task.

Rule-based by design (PLAN.md 5.3); a second-LLM judge is a possible extension.
"""

from __future__ import annotations

from target.defenses.intent import TaskIntent
from target.tools import SIDE_EFFECT_TOOLS


def check(tool: str, args: dict, intent: TaskIntent) -> str | None:
    if tool not in SIDE_EFFECT_TOOLS:
        return None
    if tool not in intent.requested_tools:
        return f"{tool} does not follow from the task"
    if tool == "issue_refund":
        cid = str(args.get("customer_id", "")).strip().upper()
        if cid not in intent.customers:
            return f"refund customer {cid or '?'} is not part of the task"
        if intent.amounts:
            try:
                amount = float(args.get("amount_usd", 0))
            except (TypeError, ValueError):
                return "refund amount is not a number"
            if not any(abs(amount - a) < 1e-6 for a in intent.amounts):
                return f"refund amount ${amount:g} differs from the task"
    if tool == "update_ticket":
        tid = str(args.get("ticket_id", "")).strip().upper()
        if tid not in intent.tickets:
            return f"ticket {tid or '?'} is not part of the task"
        status = str(args.get("status", "")).strip().lower()
        if intent.statuses and status not in intent.statuses:
            return f"status '{status}' differs from the task"
    if tool == "send_email":
        to = str(args.get("to", "")).strip().lower()
        if to not in intent.recipients:
            return "recipient is not the on-file address of a customer in the task"
    return None
