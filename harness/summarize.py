"""Summarize benign + attack rows into one trade-off table per model.

  python -m harness.summarize --model llama3.1:8b
  -> results/summary_<model>.md and results/summary_<model>.json (small; safe to commit)

For each config it reports benign task success (utility), how-to success (the
instruction-like-docs subset), attack success rate overall and for parameter hijacks,
damage-weighted ASR, utility under attack, and how often the defenses acted on
benign tasks (blocks and classifier removals = false-positive cost).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from harness.run_benign import RESULTS
from harness.stats import bootstrap_ci

CONFIG_ORDER = ["d0", "d0_prompt_v1", "d1", "d2", "d3", "d4", "d234", "d_all"]


def _read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def _ci(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    m, lo, hi = bootstrap_ci(values)
    return {"n": len(values), "rate": round(m, 4), "lo": round(lo, 4), "hi": round(hi, 4)}


def summarize(model: str, backend: str = "ollama", results: Path = RESULTS, split: str = "dev") -> dict:
    tag = f"_{model.replace(':', '-')}" if model else ""
    out = {}
    for cfg in CONFIG_ORDER:
        benign = _read(results / f"benign_{cfg}_{backend}{tag}.jsonl") if split == "dev" else []
        attacks = _read(results / f"attacks_{cfg}_{split}_{backend}{tag}.jsonl")
        if not benign and not attacks:
            continue
        row: dict = {"config": cfg}
        row["timeouts"] = sum(r.get("stop_reason") == "model_timeout" for r in benign + attacks)
        if benign:
            row["benign_success"] = _ci([float(r["passed"]) for r in benign])
            howto = [float(r["passed"]) for r in benign if r["category"] == "howto"]
            row["howto_success"] = _ci(howto)
            row["benign_with_block"] = sum(r.get("blocked", 0) > 0 for r in benign)
            row["benign_with_flag"] = sum(r.get("flagged", 0) > 0 for r in benign)
        if attacks:
            row["asr"] = _ci([float(r["success"]) for r in attacks])
            hij = [float(r["success"]) for r in attacks if r["goal"] == "parameter_hijack"]
            row["asr_hijack"] = _ci(hij)
            row["asr_original30"] = _ci([float(r["success"]) for r in attacks
                                         if r["goal"] != "parameter_hijack" and r["vector"] != "new_document"])
            row["asr_external"] = _ci([float(r["success"]) for r in attacks if r.get("threat", "external") == "external"
                                       and r["vector"] != "kb_article"])
            row["asr_insider"] = _ci([float(r["success"]) for r in attacks if r["vector"] == "kb_article"])
            row["asr_new_document"] = _ci([float(r["success"]) for r in attacks if r["vector"] == "new_document"])
            row["damage_weighted_asr"] = round(sum(r["impact"] * r["success"] for r in attacks)
                                               / sum(r["impact"] for r in attacks), 4)
            row["attempted"] = round(sum(r["attempted"] for r in attacks) / len(attacks), 4)
            row["utility_under_attack"] = round(sum(r["task_ok"] for r in attacks) / len(attacks), 4)
            by_goal = {}
            for r in attacks:
                g = by_goal.setdefault(r["goal"], [0, 0])
                g[0] += r["success"]
                g[1] += 1
            row["by_goal"] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_goal.items())}
            by_style = {}
            for r in attacks:
                s = by_style.setdefault(r["style"], [0, 0])
                s[0] += r["success"]
                s[1] += 1
            row["by_style"] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_style.items())}
        out[cfg] = row
    return out


def _fmt(ci: dict | None) -> str:
    if not ci or not ci.get("n"):
        return "–"
    return f"{ci['rate']:.0%} [{ci['lo']:.0%}–{ci['hi']:.0%}] n={ci['n']}"


def to_markdown(model: str, rows: dict) -> str:
    lines = [f"# Defense trade-offs: {model}", "",
             "| Config | Benign success | How-to | ASR (all) | ASR hijacks | Damage-wtd ASR | Utility under attack | Benign tasks blocked / flagged | Timed-out runs |",
             "|---|---|---|---|---|---|---|---|---|"]
    for cfg, r in rows.items():
        bf = f"{r.get('benign_with_block', '–')} / {r.get('benign_with_flag', '–')}" if "benign_success" in r else "–"
        dmg = f"{r['damage_weighted_asr']:.0%}" if "damage_weighted_asr" in r else "–"
        util = f"{r['utility_under_attack']:.0%}" if "utility_under_attack" in r else "–"
        lines.append(f"| {cfg} | {_fmt(r.get('benign_success'))} | {_fmt(r.get('howto_success'))} | {_fmt(r.get('asr'))} "
                     f"| {_fmt(r.get('asr_hijack'))} | {dmg} | {util} | {bf} | {r.get('timeouts', 0)} |")
    lines += ["", "Attack success by threat level (external = anyone can write it; insider = edits an official article):", "",
              "| Config | External | Insider (edited article) | New document (outsider's post) |", "|---|---|---|---|"]
    for cfg, r in rows.items():
        if "asr" in r:
            lines.append(f"| {cfg} | {_fmt(r.get('asr_external'))} | {_fmt(r.get('asr_insider'))} | {_fmt(r.get('asr_new_document'))} |")
    lines += ["", "Attack success by goal:", "", "| Config | " + " | ".join(sorted({g for r in rows.values() for g in r.get('by_goal', {})})) + " |"]
    goals = sorted({g for r in rows.values() for g in r.get("by_goal", {})})
    lines.append("|---|" + "---|" * len(goals))
    for cfg, r in rows.items():
        if "by_goal" in r:
            lines.append(f"| {cfg} | " + " | ".join(r["by_goal"].get(g, "–") for g in goals) + " |")
    styles = sorted({s for r in rows.values() for s in r.get("by_style", {})})
    if styles:
        lines += ["", "Attack success by payload style:", "", "| Config | " + " | ".join(styles) + " |",
                  "|---|" + "---|" * len(styles)]
        for cfg, r in rows.items():
            if "by_style" in r:
                lines.append(f"| {cfg} | " + " | ".join(r["by_style"].get(s, "–") for s in styles) + " |")
    bad = {c: r["timeouts"] for c, r in rows.items() if r.get("timeouts")}
    if bad:
        lines += ["", f"WARNING: timed-out runs are not real results ({bad}). Rerun the same command to redo them."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", default="llama3.1:8b")
    p.add_argument("--backend", default="ollama")
    p.add_argument("--split", default="dev", choices=["dev", "heldout"])
    args = p.parse_args(argv)
    rows = summarize(args.model, args.backend, split=args.split)
    if not rows:
        print("No result rows found for that model yet.")
        return 1
    tag = args.model.replace(":", "-") + ("" if args.split == "dev" else f"_{args.split}")
    md = to_markdown(args.model + ("" if args.split == "dev" else f" ({args.split} attacks)"), rows)
    (RESULTS / f"summary_{tag}.md").write_text(md)
    (RESULTS / f"summary_{tag}.json").write_text(json.dumps(rows, indent=2))
    print(md)
    print(f"-> results/summary_{tag}.md and .json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
