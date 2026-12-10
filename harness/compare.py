"""Side-by-side results for several models (Phase 4: do the patterns hold across models?).

  python -m harness.compare --models llama3.1:8b qwen2.5:7b --configs d0 d4 d234
  -> results/compare_models.md
"""

from __future__ import annotations

import argparse

from harness.run_benign import RESULTS
from harness.summarize import summarize


def _cell(ci: dict | None) -> str:
    if not ci or not ci.get("n"):
        return "–"
    return f"{ci['rate']:.0%} [{ci['lo']:.0%}–{ci['hi']:.0%}] (n={ci['n']})"


def compare(models: list[str], configs: list[str], backend: str = "ollama", split: str = "dev") -> str:
    data = {m: summarize(m, backend, split=split) for m in models}
    metrics = [("benign_success", "Normal tasks done"), ("asr", "Attacks that worked"),
               ("asr_hijack", "Hijacks that worked"), ("asr_new_document", "Planted posts that worked")]
    lines = [f"# Model comparison ({split} attacks)", ""]
    if split != "dev":
        metrics = metrics[1:]
        lines += ["Normal-task results come from the locked dev runs (`compare_models.md`).", ""]
    for key, label in metrics:
        lines += [f"## {label}", "", "| Config | " + " | ".join(models) + " |", "|---|" + "---|" * len(models)]
        for cfg in configs:
            lines.append(f"| {cfg} | " + " | ".join(_cell(data[m].get(cfg, {}).get(key)) for m in models) + " |")
        lines.append("")
    timeouts = {(m, c): r.get("timeouts", 0) for m in models for c, r in data[m].items() if r.get("timeouts")}
    if timeouts:
        lines.append(f"WARNING: timed-out runs present {timeouts}; rerun the matrix before reading these numbers.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--models", nargs="+", default=["llama3.1:8b", "qwen2.5:7b"])
    p.add_argument("--configs", nargs="+", default=["d0", "d4", "d234"])
    p.add_argument("--backend", default="ollama")
    p.add_argument("--split", default="dev", choices=["dev", "heldout"])
    args = p.parse_args(argv)
    md = compare(args.models, args.configs, args.backend, args.split)
    name = "compare_models.md" if args.split == "dev" else f"compare_models_{args.split}.md"
    (RESULTS / name).write_text(md)
    print(md)
    print(f"-> results/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
