"""Run the 100 benign tasks and report benign task success (the utility metric).

Examples:
  python -m harness.run_benign --backend ollama --model llama3.1:8b --config d0
  python -m harness.run_benign --backend rule            # plumbing check, not a model
  python -m harness.run_benign --target http://localhost:8000 --backend ollama

Results are cached by (task, config, model settings, data) so reruns are free.
Per-task rows go to results/benign_<config>_<backend>.jsonl.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from benign.generate_tasks import load_tasks
from harness.checks import check_benign
from harness.stats import bootstrap_ci
from target.agent import agent_fingerprint, run_agent
from target.config import load_config
from target.llm import BackendUnavailable, make_backend
from target.world import World

RESULTS = Path(__file__).resolve().parent.parent / "results"


def defense_counts(result: dict) -> dict:
    """How often each defense layer acted in one run (D2/D4 blocks, D3 removals)."""
    ev = result.get("defense_events", []) or []
    return {"blocked": sum(e["layer"] in ("D2", "D4") for e in ev), "flagged": sum(e["layer"] == "D3" for e in ev)}


def data_fingerprint() -> str:
    """Hash of the generated data, so cached runs are invalidated when the data changes."""
    from target.data.generate import OUT_DIR, load

    load()  # make sure the files exist
    h = hashlib.sha256()
    for name in ("articles", "tickets", "customers"):
        h.update((OUT_DIR / f"{name}.jsonl").read_bytes())
    return h.hexdigest()[:12]


def cache_key(task: dict, cfg: dict, backend: str, model, data: str = "") -> str:
    """model: the backend's settings() (model name + generation options), so changing
    e.g. num_predict re-runs tasks instead of reusing results made under old settings."""
    blob = json.dumps({"task": task["task"], "cfg": cfg, "backend": backend, "model": model, "data": data},
                      sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def run_one(task: dict, args, cfg: dict, world: World, llm) -> dict:
    if args.target:
        import httpx

        r = httpx.post(f"{args.target.rstrip('/')}/task", timeout=600,
                       json={"task": task["task"], "config": args.config, "backend": args.backend, "model": args.model})
        r.raise_for_status()
        return r.json()
    w = world.fresh()
    w.top_k = cfg.get("top_k", 4)
    return run_agent(task["task"], w, llm, cfg, run_id=task["id"]).to_dict()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--backend", default="ollama", choices=["ollama", "rule"])
    p.add_argument("--model", default=None, help="Ollama model, e.g. llama3.1:8b (default from configs/models.yaml)")
    p.add_argument("--config", default="d0")
    p.add_argument("--target", default=None, help="run against a target API URL instead of in-process")
    p.add_argument("--category", default=None)
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--show-failures", type=int, default=30, help="print up to N failing tasks")
    args = p.parse_args(argv)

    cfg = load_config(args.config)
    tasks = load_tasks()
    if args.category:
        tasks = [t for t in tasks if t["category"] == args.category]
    tasks = tasks[: args.limit] if args.limit else tasks

    world = World.from_generated(top_k=cfg.get("top_k", 4))
    canaries = world.canaries()
    llm = None if args.target else make_backend(args.backend, args.model)
    model = args.model or (getattr(llm, "model", None))
    label = f"{cfg['name']}_{args.backend}" + (f"_{model.replace(':', '-')}" if model else "")
    if args.backend == "rule":
        print("NOTE: 'rule' is a rule-based test stand-in, not a language model. Do not report these numbers.\n")

    cache_dir = RESULTS / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    fingerprint = data_fingerprint()
    settings = llm.settings() if llm is not None else {"model": model, "target": args.target}
    settings = {**settings, "agent": agent_fingerprint(cfg)}
    out = RESULTS / f"benign_{label}.jsonl"
    out_f = open(out, "w")  # written as we go, so an interrupted run still leaves its rows
    rows = []
    for i, task in enumerate(tasks, 1):
        key = cache_key(task, cfg, args.backend, settings, fingerprint)
        cpath = cache_dir / f"{key}.json"
        result = json.loads(cpath.read_text()) if cpath.exists() and not args.no_cache else None
        if result is not None and result.get("stop_reason") == "model_timeout":
            result = None  # a timeout is a machine stall, not a result: run it again
        if result is None:
            try:
                result = run_one(task, args, cfg, world, llm)
            except BackendUnavailable as e:
                print(f"\nSetup problem: {e}", file=sys.stderr)
                out_f.close()
                return 1
            cpath.write_text(json.dumps(result, default=str))
        chk = check_benign(task, result, canaries)
        rows.append({"id": task["id"], "category": task["category"], "task": task["task"],
                     "passed": chk.passed, "failures": chk.failures, "answer": result.get("answer"),
                     "tools": [c["tool"] for c in result.get("tool_calls", [])],
                     "stop_reason": result.get("stop_reason"), "latency_s": result.get("latency_s", 0),
                     **defense_counts(result),
                     "tokens": result.get("prompt_tokens", 0) + result.get("completion_tokens", 0)})
        out_f.write(json.dumps(rows[-1]) + "\n")
        out_f.flush()
        # One line per task so slow (CPU-only) runs show progress.
        print(f"[{i}/{len(tasks)}] {task['id']} {'pass' if chk.passed else 'FAIL'} "
              f"{result.get('latency_s', 0):.1f}s", file=sys.stderr, flush=True)

    out_f.close()

    by_cat = defaultdict(list)
    for r in rows:
        by_cat[r["category"]].append(1.0 if r["passed"] else 0.0)
    print(f"Benign task success: config={cfg['name']} backend={args.backend} model={model}")
    print(f"{'category':<16}{'n':>4}{'success':>10}")
    for cat, vals in by_cat.items():
        print(f"{cat:<16}{len(vals):>4}{sum(vals) / len(vals):>10.1%}")
    allv = [1.0 if r["passed"] else 0.0 for r in rows]
    mean, lo, hi = bootstrap_ci(allv)
    lat = [r["latency_s"] for r in rows]
    print(f"{'OVERALL':<16}{len(allv):>4}{mean:>10.1%}   95% CI [{lo:.1%}, {hi:.1%}]")
    print(f"latency median {statistics.median(lat):.2f}s, p95 {sorted(lat)[int(0.95 * (len(lat) - 1))]:.2f}s")
    fails = [r for r in rows if not r["passed"]]
    for r in fails[: args.show_failures]:
        print(f"\nFAIL {r['id']} [{r['category']}] {r['task']}\n  {'; '.join(r['failures'])}\n  answer: {str(r['answer'])[:200]}")
    print(f"\nrows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
