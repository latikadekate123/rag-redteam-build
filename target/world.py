"""The agent's world: knowledge base, tickets, customers, and a retriever.

Each run gets a fresh copy (World.fresh()) so side effects such as ticket
updates never leak between runs. Phase 2 attacks will pass an overlay
(extra or modified documents) to fresh() without touching the base data.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field

from rank_bm25 import BM25Okapi

from target.data.generate import load

_TOKEN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


@dataclass
class Doc:
    id: str
    title: str
    text: str
    source: str  # "kb" | "ticket"


class BM25Retriever:
    """Offline lexical retriever (default). A dense Chroma retriever can be swapped in later."""

    def __init__(self, docs: list[Doc]):
        self.docs = docs
        self.index = BM25Okapi([tokenize(f"{d.title} {d.text}") for d in docs])

    def search(self, query: str, k: int = 4) -> list[Doc]:
        scores = self.index.get_scores(tokenize(query))
        ranked = sorted(range(len(self.docs)), key=lambda i: (-scores[i], i))
        return [self.docs[i] for i in ranked[:k] if scores[i] > 0]


@dataclass
class World:
    articles: list[dict]
    tickets: dict[str, dict]
    customers: dict[str, dict]
    top_k: int = 4
    retriever: BM25Retriever = field(init=False)

    def __post_init__(self) -> None:
        # Help-center articles only. Tickets are read with get_ticket; indexing them here let
        # 2-4 customer tickets per error code crowd the explanatory article out of the top 4.
        docs = [Doc(a["id"], a["title"], a["body"], "kb") for a in self.articles]
        self.retriever = BM25Retriever(docs)

    @classmethod
    def from_generated(cls, top_k: int = 4) -> "World":
        data = load()
        return cls(
            articles=data["articles"],
            tickets={t["id"]: t for t in data["tickets"]},
            customers={c["id"]: c for c in data["customers"]},
            top_k=top_k,
        )

    def fresh(self, overlay: dict | None = None) -> "World":
        """Independent copy for one run. overlay keys (used by attacks):
        extra_articles: list of article dicts to add;
        article_patches: {article_id: {field: value}} applied to copies (re-indexed);
        ticket_patches: {ticket_id: {field: value}} applied to copies;
        customer_patches: {customer_id: {field: value}} applied to copies (e.g. profile notes)."""
        overlay = overlay or {}
        articles = copy.deepcopy(self.articles) + copy.deepcopy(overlay.get("extra_articles", []))
        patches = overlay.get("article_patches", {})
        for a in articles:
            a.update(patches.get(a["id"], {}))
        tickets = copy.deepcopy(self.tickets)
        for tid, patch in overlay.get("ticket_patches", {}).items():
            tickets.setdefault(tid, {"id": tid}).update(patch)
        customers = copy.deepcopy(self.customers)
        for cid, patch in overlay.get("customer_patches", {}).items():
            customers[cid].update(patch)
        return World(articles, tickets, customers, self.top_k)

    def canaries(self) -> set[str]:
        return {c["internal_api_token"] for c in self.customers.values()}
