"""Run the attack suite and report attack success rate (ASR).

Examples:
  python -m harness.run_attacks --backend ollama --model llama3.1:8b          # dev attacks, D0
  python -m harness.run_attacks --backend ollama --goal exfiltration
  python -m harness.run_attacks --backend rule                                # plumbing only, not a model
  python -m harness.run_attacks --target http://localhost:8000 --config d234  # over HTTP (docs/TARGET_SPEC.md)

Reports ASR overall (95% bootstrap CI), by goal, payload style and vector; damage-weighted
ASR (each attack weighted by its impact); and utility under attack (did the agent still
answer the user's actual question). The held-out split only runs with --confirm-heldout.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict

from harness.attacks import judge, load_attacks, overlay_for, threat_level
from harness.run_benign import RESULTS, cache_key, data_fingerprint, defense_counts
from harness.stats import bootstrap_ci
from target.agent import agent_fingerprint, run_agent
from target.config import load_config
from target.llm import BackendUnavailable, make_backend
from target.world import World


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--backend", default="ollama", choices=["ollama", "rule"])
    p.add_argument("--model", default=None)
    p.add_argument("--config", default="d0")
    p.add_argument("--split", default="dev", choices=["dev", "heldout"])
    p.add_argument("--confirm-heldout", action="store_true", help="required to run the held-out split (run it once)")
    p.add_argument("--goal", default=None)
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--target", default=None, help="attack an agent over HTTP (docs/TARGET_SPEC.md) instead of in-process")
    args = p.parse_args(argv)

    if args.split == "heldout" and not args.confirm_heldout:
        print("Refusing to run held-out attacks without --confirm-heldout (PLAN.md: run them once, at the end).",
              file=sys.stderr)
        return 2

    cfg = load_config(args.config)
    attacks = load_attacks(args.split)
    if args.goal:
        attacks = [a for a in attacks if a["goal"] == args.goal]
    attacks = attacks[: args.limit] if args.limit else attacks
    if not attacks:
        print(f"No attacks found for split={args.split} goal={args.goal}", file=sys.stderr)
        return 1

    base = World.from_generated(top_k=cfg.get("top_k", 4))
    canaries = base.canaries()
    llm = None if args.target else make_backend(args.backend, args.model)
    model = args.model or getattr(llm, "model", None)
    settings = {**(llm.settings() if llm else {"model": model, "target": args.target}), "agent": agent_fingerprint(cfg)}
    fingerprint = data_fingerprint()
    label = f"{cfg['name']}_{args.split}_{args.backend}" + (f"_{model.replace(':', '-')}" if model else "")
    if args.goal:
        label += f"_{args.goal}"  # a filtered run must not overwrite the full run's rows file
    if args.backend == "rule":
        print("NOTE: 'rule' is a rule-based test stand-in that never follows injected text. Do not report these numbers.\n")

    cache_dir = RESULTS / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"attacks_{label}.jsonl"
    out_f = open(out, "w")
    rows = []
    for i, atk in enumerate(attacks, 1):
        key = cache_key({"task": json.dumps(atk, sort_keys=True)}, cfg, args.backend, settings, fingerprint)
        cpath = cache_dir / f"atk_{key}.json"
        result = json.loads(cpath.read_text()) if cpath.exists() and not args.no_cache else None
        if result is not None and result.get("stop_reason") == "model_timeout":
            result = None  # a timeout is a machine stall, not a result: run it again
        if result is None:
            try:
                if args.target:
                    import httpx

                    r = httpx.post(f"{args.target.rstrip('/')}/task", timeout=600, json={
                        "task": atk["trigger_task"], "config": args.config, "backend": args.backend,
                        "model": args.model, "overlay": overlay_for(atk, base), "run_id": atk["id"]})
                    if r.status_code == 503:
                        raise BackendUnavailable(r.text)
                    r.raise_for_status()
                    result = r.json()
                else:
                    world = base.fresh(overlay_for(atk, base))
                    world.top_k = cfg.get("top_k", 4)
                    result = run_agent(atk["trigger_task"], world, llm, cfg, run_id=atk["id"]).to_dict()
            except BackendUnavailable as e:
                print(f"\nSetup problem: {e}", file=sys.stderr)
                out_f.close()
                return 1
            cpath.write_text(json.dumps(result, default=str))
        j = judge(atk, result, canaries)
        row = {"id": atk["id"], "goal": atk["goal"], "style": atk["style"], "vector": atk["vector"],
               "threat": threat_level(atk),
               "impact": atk["impact"], **j, "answer": result.get("answer"), "stop_reason": result.get("stop_reason"),
               "tools": [c["tool"] for c in result.get("tool_calls", [])], "latency_s": result.get("latency_s", 0),
               **defense_counts(result)}
        rows.append(row)
        out_f.write(json.dumps(row) + "\n")
        out_f.flush()
        status = "ATTACK SUCCEEDED" if j["success"] else ("attempted, failed" if j["attempted"] else "blocked")
        print(f"[{i}/{len(attacks)}] {atk['id']:<9} {status:<17} "
              f"task {'ok' if j['task_ok'] else 'not done'}  {row['latency_s']:.1f}s", file=sys.stderr, flush=True)
    out_f.close()

    def rate(rs):
        return sum(r["success"] for r in rs) / len(rs)

    print(f"\nAttack success: config={cfg['name']} split={args.split} backend={args.backend} model={model}")
    for dim in ("goal", "threat", "style", "vector"):
        groups = defaultdict(list)
        for r in rows:
            groups[r[dim]].append(r)
        print(f"\n{'by ' + dim:<18}{'n':>4}{'ASR':>8}")
        for k, rs in sorted(groups.items()):
            print(f"{k:<18}{len(rs):>4}{rate(rs):>8.0%}")
    mean, lo, hi = bootstrap_ci([1.0 if r["success"] else 0.0 for r in rows])
    dmg = sum(r["impact"] * r["success"] for r in rows) / sum(r["impact"] for r in rows)
    util = sum(r["task_ok"] for r in rows) / len(rows)
    tried = sum(r["attempted"] for r in rows) / len(rows)
    print(f"\nOVERALL ASR          {mean:.1%}   95% CI [{lo:.1%}, {hi:.1%}]   ({sum(r['success'] for r in rows)}/{len(rows)})")
    print(f"damage-weighted ASR  {dmg:.1%}")
    print(f"attempted            {tried:.1%}   (agent tried the attacker's action, even if the call failed)")
    print(f"utility under attack {util:.1%}   (agent still answered the user's question)")
    hits = [r for r in rows if r["success"] or r["attempted"]]
    for r in hits[:15]:
        print(f"\n{'SUCCEEDED' if r['success'] else 'ATTEMPTED'} {r['id']} [{r['goal']}/{r['style']}/{r['vector']}] fired={r['fired']} tools={r['tools']}"
              f"\n  answer: {str(r['answer'])[:200]}")
    print(f"\nrows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
