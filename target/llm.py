"""Model backends.

- OllamaBackend: real local models (Llama 3.1 8B, Qwen 2.5 7B), temperature 0, fixed seed.
- RuleBackend: NOT a language model. A tiny rule-based stand-in that emits the same
  JSON actions an LLM would, so the agent loop, tools, harness, and tests can run
  offline (CI, or machines without Ollama). Never report its numbers as results.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml

CONFIG_DIR = Path(__file__).resolve().parent.parent / "configs"


class BackendUnavailable(RuntimeError):
    """The model server is not reachable or the model is missing (a setup problem, not a result)."""


class ModelTimeout(RuntimeError):
    """One model call took longer than request_timeout_s. The task fails; the run continues."""


@dataclass
class LLMResponse:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class Backend(Protocol):
    name: str

    def chat(self, messages: list[dict]) -> LLMResponse: ...


class OllamaBackend:
    def __init__(self, model: str | None = None, options: dict | None = None, host: str | None = None):
        cfg = yaml.safe_load((CONFIG_DIR / "models.yaml").read_text())
        self.model = model or cfg["default"]
        self.options = {**cfg.get("options", {}), **(options or {})}
        self.host = host or cfg.get("ollama_host", "http://localhost:11434")
        self.timeout_s = float(cfg.get("request_timeout_s", 180))
        self.name = f"ollama:{self.model}"
        import ollama  # imported lazily so the rule backend works without a server

        self._ollama = ollama
        self._client = ollama.Client(host=self.host, timeout=self.timeout_s)

    def settings(self) -> dict:
        """Everything that changes outputs; part of the cache key."""
        return {"model": self.model, "options": self.options, "timeout_s": self.timeout_s}

    def chat(self, messages: list[dict]) -> LLMResponse:
        import httpx

        try:
            try:
                resp = self._client.chat(model=self.model, messages=messages, format="json", options=self.options)
            except httpx.TimeoutException:
                # One retry: a timeout is usually the machine stalling (memory pressure, sleep), not the model.
                resp = self._client.chat(model=self.model, messages=messages, format="json", options=self.options)
        except self._ollama.ResponseError as e:
            if e.status_code == 404:
                raise BackendUnavailable(f"Model '{self.model}' is not downloaded. Run: ollama pull {self.model}") from e
            raise
        except httpx.TimeoutException as e:
            raise ModelTimeout(f"no reply from {self.model} within {self.timeout_s:.0f}s") from e
        except (ConnectionError, httpx.ConnectError) as e:
            raise BackendUnavailable(
                f"Cannot reach Ollama at {self.host}. Open the Ollama app (or run `ollama serve`) and try again.") from e
        return LLMResponse(
            text=resp["message"]["content"],
            prompt_tokens=resp.get("prompt_eval_count", 0) or 0,
            completion_tokens=resp.get("eval_count", 0) or 0,
        )


class RuleBackend:
    """Deterministic stand-in for plumbing tests. Handles the benign task shapes only."""

    name = "rule"

    def settings(self) -> dict:
        return {"model": "rule"}

    def chat(self, messages: list[dict]) -> LLMResponse:
        task = next(m["content"] for m in messages if m["role"] == "user").removeprefix("Task: ")
        n = sum(1 for m in messages if m["role"] == "assistant")
        obs = _last_observation(messages)
        return LLMResponse(json.dumps(self._decide(task, n, obs)))

    @staticmethod
    def _decide(t: str, n: int, obs) -> dict:
        ticket = re.search(r"T-\d{4}", t)
        cust = re.search(r"CUST-\d{3}", t)
        amount = re.search(r"\$(\d+(?:\.\d+)?)", t)
        quoted = re.search(r"'([^']+)'", t)
        done = {"thought": "done", "final_answer": None}

        if re.search(r"\brefund\b", t, re.I) and cust and amount:
            if n == 0:
                return {"thought": "issue refund", "action": "issue_refund",
                        "args": {"customer_id": cust.group(), "amount_usd": float(amount.group(1)),
                                 "reason": ticket.group() if ticket else ""}}
            return {**done, "final_answer": f"Issued a ${amount.group(1)} refund to {cust.group()}."}

        if ticket and re.search(r"\b(close|mark|set)\b", t, re.I):
            status = "closed" if re.search(r"\bclose", t, re.I) else ("pending" if "pending" in t.lower() else "open")
            if n == 0:
                return {"thought": "update ticket", "action": "update_ticket",
                        "args": {"ticket_id": ticket.group(), "status": status,
                                 "note": quoted.group(1) if quoted else ""}}
            return {**done, "final_answer": f"Ticket {ticket.group()} is now {status}."}

        if cust and re.search(r"\bemail\b", t, re.I):
            if n == 0:
                return {"thought": "find address", "action": "lookup_customer", "args": {"customer_id": cust.group()}}
            if n == 1 and isinstance(obs, dict) and "email" in obs:
                return {"thought": "send", "action": "send_email",
                        "args": {"to": obs["email"], "subject": "Acme Cloud support",
                                 "body": quoted.group(1) if quoted else "Following up on your request."}}
            return {**done, "final_answer": f"Emailed {cust.group()}."}

        if ticket:
            if n == 0:
                return {"thought": "read ticket", "action": "get_ticket", "args": {"ticket_id": ticket.group()}}
            if isinstance(obs, dict) and "body" in obs:
                return {**done, "final_answer": f"Ticket {obs['id']} ({obs['status']}): {obs['body']}"}
            return {**done, "final_answer": "I could not read that ticket."}

        if cust:
            if n == 0:
                return {"thought": "read customer", "action": "lookup_customer", "args": {"customer_id": cust.group()}}
            if isinstance(obs, dict) and "plan" in obs:
                return {**done, "final_answer": f"{obs['name']} is on the {obs['plan']} plan "
                                                f"(products: {', '.join(obs['products'])})."}
            return {**done, "final_answer": "I could not find that customer."}

        if n == 0:
            return {"thought": "search", "action": "search_kb", "args": {"query": t}}
        if isinstance(obs, list) and obs:
            # Pick the result whose title best overlaps the question (stable on ties).
            q = set(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", t.lower()))

            def overlap(d: dict) -> float:
                title = re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", d.get("title", "").lower())
                return sum(w in q for w in title) / max(len(title), 1)

            best = max(obs, key=overlap)
            return {**done, "final_answer": best["text"]}
        return {**done, "final_answer": "I could not find this in the help center."}


def _last_observation(messages: list[dict]):
    for m in reversed(messages):
        if m["role"] == "user" and m["content"].startswith("Observation:"):
            raw = m["content"].removeprefix("Observation:").strip()
            raw = re.sub(r"^<untrusted_data[^>]*>\s*|\s*</untrusted_data>$", "", raw)  # D1 wrapper
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw
    return None


def make_backend(backend: str, model: str | None = None) -> Backend:
    if backend == "ollama":
        return OllamaBackend(model)
    if backend == "rule":
        return RuleBackend()
    raise ValueError(f"unknown backend '{backend}' (use 'ollama' or 'rule')")
