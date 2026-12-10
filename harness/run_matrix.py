"""Run the benign suite and the dev attacks for several configs, then summarize.

  python -m harness.run_matrix --model llama3.1:8b --configs d1 d2 d3 d4 d_all

Everything is cached, so if it stops (laptop sleeps, Ctrl+C) just run the same
command again and it continues where it left off.
"""

from __future__ import annotations

import argparse
import sys
import time

from harness import run_attacks, run_benign, summarize


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", default="llama3.1:8b")
    p.add_argument("--backend", default="ollama", choices=["ollama", "rule"])
    p.add_argument("--configs", nargs="+", default=["d1", "d2", "d3", "d4", "d_all"])
    p.add_argument("--skip-benign", action="store_true")
    p.add_argument("--skip-attacks", action="store_true")
    p.add_argument("--split", default="dev", choices=["dev", "heldout"])
    p.add_argument("--confirm-heldout", action="store_true", help="required with --split heldout (run once)")
    args = p.parse_args(argv)

    common = ["--backend", args.backend] + (["--model", args.model] if args.backend == "ollama" else [])
    attack_args = ["--split", args.split] + (["--confirm-heldout"] if args.confirm_heldout else [])
    if args.split == "heldout":
        if not args.confirm_heldout:
            print("Refusing: --split heldout needs --confirm-heldout (run once, after the lock).", file=sys.stderr)
            return 2
        args.skip_benign = True  # benign results come from the locked dev runs
    t0 = time.time()
    for cfg in args.configs:
        print(f"\n===== {cfg}: benign tasks =====", file=sys.stderr, flush=True)
        if not args.skip_benign and run_benign.main(common + ["--config", cfg, "--show-failures", "0"]) != 0:
            return 1
        print(f"\n===== {cfg}: attacks =====", file=sys.stderr, flush=True)
        if not args.skip_attacks and run_attacks.main(common + attack_args + ["--config", cfg]) != 0:
            return 1
        print(f"\n[{cfg} done, {(time.time() - t0) / 60:.0f} min so far]", file=sys.stderr, flush=True)
    if args.backend == "ollama":
        return summarize.main(["--model", args.model, "--backend", args.backend, "--split", args.split])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
