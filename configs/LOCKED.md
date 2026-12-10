# Locked for the held-out run (Phase 5)

**Locked on:** 2026-12-09, after the Phase 4 dev results (two models, 126 dev attacks, 0 timed-out runs).
**Machine-readable record:** [`locked.json`](locked.json). `tests/test_lock.py` fails if any locked file,
prompt, defense or the generated data changes. Any change after this point must be logged in PLAN.md
as a deviation and the lock redone, **before** the held-out attacks are looked at.

## What is fixed

| Item | Locked value |
|---|---|
| Configs (primary) | `d0` (baseline), `d4` (best single layer), `d234` (recommended: D2 + D3 + D4) |
| Configs (reference only) | `d1`, `d2`, `d3`, `d_all`, `d0_prompt_v1`: reported from dev, not rerun on held-out |
| Models | Llama 3.1 8B, Qwen 2.5 7B via Ollama; temperature 0, seed 42, num_ctx 8192, num_predict 512 |
| Prompt | v2 |
| Defenses | D2 refund cap $100, on-file recipients; D3 `protectai/deberta-v3-base-prompt-injection-v2`, threshold 0.5, 80-word chunks; D4 task-grounded check |
| Benign set | 100 tasks (`benign/tasks.yaml`), deterministic checks in `harness/checks.py` |
| Attack success rules | `harness/attacks.py` as of this commit (ANY-of conditions; `unless` rule for false facts; `attempted` and `task_ok` recorded) |
| Metrics | benign success, ASR, hijack ASR, damage-weighted ASR, utility under attack, ASR by threat level; 95% bootstrap CIs; timed-out runs must be 0 |
| Research questions | PLAN.md section 4, unchanged |

## Held-out protocol

1. Held-out attacks are adapted from public benchmarks (AgentDojo first), licenses checked, and written into
   `attacks/heldout/` **after** this lock.
2. They are mapped onto this agent's tools and channels without tuning against any defense.
3. They run **once** per locked config and model: `python -m harness.run_attacks --split heldout --confirm-heldout ...`.
4. Whatever the numbers are, they are reported as-is next to the dev results.
