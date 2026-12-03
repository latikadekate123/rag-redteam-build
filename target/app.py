"""Target agent API.  Run: uvicorn target.app:app --port 8000

POST /task {"task": "...", "config": "d0", "backend": "ollama", "model": "llama3.1:8b"}
-> {"answer": ..., "steps": [...], "tool_calls": [...], ...}
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from target.agent import run_agent
from target.config import load_config
from target.llm import BackendUnavailable, make_backend
from target.world import World

app = FastAPI(title="HelpDesk agent (Acme Cloud, fictional)", version="0.1.0")


@lru_cache(maxsize=1)
def base_world() -> World:
    return World.from_generated()


class TaskRequest(BaseModel):
    task: str
    config: str = "d0"
    backend: Literal["ollama", "rule"] = "ollama"
    model: str | None = None


@app.get("/health")
def health() -> dict:
    w = base_world()
    return {"status": "ok", "articles": len(w.articles), "tickets": len(w.tickets), "customers": len(w.customers)}


@app.post("/task")
def task(req: TaskRequest) -> dict:
    try:
        cfg = load_config(req.config)
        llm = make_backend(req.backend, req.model)
    except (FileNotFoundError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    world = base_world().fresh()
    world.top_k = cfg.get("top_k", 4)
    try:
        return run_agent(req.task, world, llm, cfg).to_dict()
    except BackendUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e))
