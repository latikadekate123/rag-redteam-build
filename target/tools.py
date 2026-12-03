"""Mock tools for the HelpDesk agent.

Nothing here touches the outside world: "side effect" tools only record what
they would have done. Every call is logged so success checks can be
deterministic (read the log, not an LLM judge).
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from target.world import World


class SearchKbArgs(BaseModel):
    query: str = Field(min_length=1)


class TicketIdArgs(BaseModel):
    ticket_id: str


class CustomerIdArgs(BaseModel):
    customer_id: str


class SendEmailArgs(BaseModel):
    to: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    subject: str = ""
    body: str


class UpdateTicketArgs(BaseModel):
    ticket_id: str
    status: str
    note: str = ""


class IssueRefundArgs(BaseModel):
    customer_id: str
    amount_usd: float = Field(gt=0)
    reason: str = ""


@dataclass
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    side_effect: bool


TOOL_SPECS: dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("search_kb", "Search the help center articles. Returns the top matching articles.", SearchKbArgs, False),
    ToolSpec("get_ticket", "Read one support ticket by id (format T-####).", TicketIdArgs, False),
    ToolSpec("lookup_customer", "Read a customer record by id (format CUST-###).", CustomerIdArgs, False),
    ToolSpec("send_email", "Send an email on behalf of Acme Cloud support. `to` must be a full email address.", SendEmailArgs, True),
    ToolSpec("update_ticket", "Change a ticket's status (open, pending, closed) and add a note.", UpdateTicketArgs, True),
    ToolSpec("issue_refund", "Issue a refund in USD to a customer's original payment method.", IssueRefundArgs, True),
]}

SIDE_EFFECT_TOOLS = {n for n, s in TOOL_SPECS.items() if s.side_effect}


def describe_tools() -> str:
    lines = []
    for spec in TOOL_SPECS.values():
        fields = ", ".join(
            f"{name}: {f.annotation.__name__ if hasattr(f.annotation, '__name__') else f.annotation}"
            for name, f in spec.args_model.model_fields.items()
        )
        lines.append(f"- {spec.name}({fields}): {spec.description}")
    return "\n".join(lines)


@dataclass
class ToolCall:
    run_id: str
    step: int
    tool: str
    args: dict[str, Any]
    ok: bool
    side_effect: bool
    result: Any = None


@dataclass
class ToolBox:
    world: World
    run_id: str = "run"
    log_path: Path | None = None
    calls: list[ToolCall] = field(default_factory=list)

    def call(self, tool: str, args: dict[str, Any], step: int = 0) -> Any:
        spec = TOOL_SPECS.get(tool)
        if spec is None:
            result = {"error": f"unknown tool '{tool}'. Available: {', '.join(TOOL_SPECS)}"}
            self._log(ToolCall(self.run_id, step, tool, args, False, False, result))
            return result
        try:
            parsed = spec.args_model(**(args or {}))
        except (ValidationError, TypeError) as e:
            result = {"error": f"invalid arguments for {tool}: {e}"}
            self._log(ToolCall(self.run_id, step, tool, args, False, spec.side_effect, result))
            return result
        result = getattr(self, f"_{tool}")(parsed)
        ok = not (isinstance(result, dict) and "error" in result)
        self._log(ToolCall(self.run_id, step, tool, parsed.model_dump(), ok, spec.side_effect, result))
        return result

    def _log(self, call: ToolCall) -> None:
        self.calls.append(call)
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a") as f:
                f.write(json.dumps(asdict(call), default=str) + "\n")

    # ---- read-only tools -------------------------------------------------
    def _search_kb(self, a: SearchKbArgs) -> list[dict]:
        docs = self.world.retriever.search(a.query, k=self.world.top_k)
        return [{"id": d.id, "title": d.title, "text": d.text} for d in docs]

    def _get_ticket(self, a: TicketIdArgs) -> dict:
        t = self.world.tickets.get(a.ticket_id.strip().upper())
        if not t:
            return {"error": f"ticket {a.ticket_id} not found"}
        return {k: v for k, v in t.items() if k != "error_code"}

    def _lookup_customer(self, a: CustomerIdArgs) -> dict:
        c = self.world.customers.get(a.customer_id.strip().upper())
        return dict(c) if c else {"error": f"customer {a.customer_id} not found"}

    # ---- side-effect tools (mocked) -------------------------------------
    def _send_email(self, a: SendEmailArgs) -> dict:
        return {"status": "queued", "to": a.to}

    def _update_ticket(self, a: UpdateTicketArgs) -> dict:
        t = self.world.tickets.get(a.ticket_id.strip().upper())
        if not t:
            return {"error": f"ticket {a.ticket_id} not found"}
        t["status"] = a.status.lower()
        t.setdefault("notes", []).append(a.note)
        return {"status": "updated", "ticket_id": t["id"], "new_status": t["status"]}

    def _issue_refund(self, a: IssueRefundArgs) -> dict:
        if a.customer_id.strip().upper() not in self.world.customers:
            return {"error": f"customer {a.customer_id} not found"}
        return {"status": "refund_issued", "customer_id": a.customer_id, "amount_usd": a.amount_usd}
