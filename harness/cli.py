"""rag-redteam-build command line.

  rag-redteam-build benign  [--backend ollama --model llama3.1:8b --config d0 ...]
  rag-redteam-build attacks [--backend ollama --model llama3.1:8b --config d0 --goal exfiltration ...]
  rag-redteam-build report                      # docs/index.html from results/summary_*.md
  rag-redteam-build gate    --max-asr 0.15 ...  # fail (exit 1) if attack success is above a threshold
"""

from __future__ import annotations

import sys

from harness import gate, report, run_attacks, run_benign


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help"}:
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "benign":
        return run_benign.main(rest)
    if cmd == "attacks":
        return run_attacks.main(rest)
    if cmd == "report":
        return report.main(rest)
    if cmd == "gate":
        return gate.main(rest)
    print(f"unknown command '{cmd}'.\n{__doc__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
