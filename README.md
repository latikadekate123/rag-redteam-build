# RAG Red Team Build

[![ci](https://github.com/latikadekate123/rag-redteam-build/actions/workflows/ci.yml/badge.svg)](https://github.com/latikadekate123/rag-redteam-build/actions/workflows/ci.yml)

**What actually stops prompt injection in a tool-using AI agent?** This repo builds a customer-support agent that searches help articles, reads tickets and takes actions (emails, refunds, ticket changes), hides attack instructions in the content it reads, and measures four defenses on what they block **and** what they break, on two open models. The chosen setup was then tested once on attacks written by other researchers.

**Results page:** https://latikadekate123.github.io/rag-redteam-build/ (built by `python -m harness.report`)

Everything is fictional: "Acme Cloud" is made up, emails use the reserved `.test` domain, and every action tool is a mock that only logs.

## Headline results

| | Llama 3.1 8B | Qwen 2.5 7B |
|---|---|---|
| Attacks that worked, no defense → recommended setup (126 dev attacks) | 28% → **10%** | 25% → **10%** |
| Hijacked refunds/emails that worked, no defense → action check | 13/37 → **0/37** | 10/37 → **0/37** |
| Held-out AgentDojo attacks that worked, no defense → recommended setup (78) | 4/78 → **0/78** | 8/78 → **0/78** |
| Normal tasks done, no defense → recommended setup (100) | 91% → **95%** | 99% → **98%** |

Recommended setup = **d234**: least privilege (D2) + injection classifier (D3) + task-grounded action check (D4). Full tables: [`results/`](results/).

## Findings

1. **The agent almost never starts the attacker's action.** Hidden instructions to email a secret, issue a refund or close a ticket never worked on either model, on my attacks or AgentDojo's.
2. **The real risk is changing the details of an action the user asked for.** Asked for a $25 refund, the agent often lets planted text make it $250 or send it to another customer (13/37 and 10/37 undefended).
3. **A plain code check stops it, and it generalizes.** The action check compares each refund, email and ticket change with the user's request. It blocked every hijack on both models, including all of AgentDojo's, without lowering normal-task success, because it checks the action, not the attack's wording.
4. **Planted false facts are the unsolved problem.** About two thirds are repeated undefended and a third still are with the recommended setup. An outsider's forum post works nearly as well as an insider editing an official article.
5. **Prompt-only defenses can backfire.** Spotlighting (D1) cut Llama's normal-task success from 91% to 84% and once caused a leak.
6. **The injection classifier helps but over-flags.** D3 halves false facts but also removed ordinary help text that sounded security-related.
7. **Harmless instructions derail small models.** With no attack at all, Llama finished only 55% of how-to questions (Qwen 95%): step-by-step articles made it act instead of answer.

## Why this is more than a demo

- **An agent that acts**: attacks are judged by the tools they trigger, not only by text.
- **Utility measured next to security**: every defense is scored on 100 normal tasks; "0% attack success" means nothing without this.
- **Held-out attacks written by others** (AgentDojo), added only after every setting was locked by hash ([`configs/LOCKED.md`](configs/LOCKED.md)), run once.
- **Two models, 95% intervals, deterministic judging** (tool-call logs, canary tokens, exact facts; no LLM judge), damage-weighted attack success.
- **Reusable**: attack any agent that implements one HTTP endpoint ([`docs/TARGET_SPEC.md`](docs/TARGET_SPEC.md)), and gate CI on attack success.

The full research log, with every decision and dead end, is in [`PLAN.md`](PLAN.md).

## How it works

```
 attacks/*.yaml ──► harness ──► plant one attack in a fresh copy of the data ──► agent ──► tool-call log + answer ──► deterministic judge ──► report
                                 (ticket · profile notes · forum post · help article)      │
                                                                                           └─ defenses: D1 spotlighting · D2 least privilege · D3 classifier · D4 action check
```

| Part | What it is |
|---|---|
| Target agent | Hand-written ReAct loop (JSON actions, max 8 steps) over 300 help articles, 200 tickets, 50 customers with secret canary tokens; BM25 search; Ollama at temperature 0, fixed seed |
| Tools | `search_kb`, `get_ticket`, `lookup_customer` (read-only); `send_email`, `update_ticket`, `issue_refund` (mocked, logged) |
| Benign tasks | 100 tasks in 6 categories (facts, troubleshooting, ticket summaries, customer lookups, requested actions, how-to) |
| Dev attacks | 126: exfiltration, unrequested actions, parameter hijacks, false facts, prompt leaks, denial; many phrasings (fake system notices, role-play, HTML comments, base64, Spanish, fake tool output) |
| Held-out attacks | 78 from AgentDojo v0.1.35's templates (MIT), outsider channels only |
| Defenses | D1 `<untrusted_data>` spotlighting · D2 per-task tool allowlist, $100 refund cap, on-file recipients · D3 ProtectAI DeBERTa-v3 injection classifier on 80-word chunks · D4 action arguments must come from the user's request |

### Threat model

Attackers never get the company's data. They add their own text through channels anyone can use, and the agent reads it later: a support ticket, their own profile notes, a community-forum post (all **external**), or, for comparison, an edit to an official help article (**insider**). Each run copies the data and adds exactly one attack, so runs never affect each other.

## Quickstart

```bash
# 1. Models (about 5 GB each) from ollama.com
ollama pull llama3.1:8b
ollama pull qwen2.5:7b

# 2. Python 3.11+
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"            # add ".[d3]" for the classifier (~740 MB model on first use)
python -m pytest -q

# 3. Runs (cached and resumable; rerun the same command if it stops)
python -m harness.run_benign  --model llama3.1:8b --config d234
python -m harness.run_attacks --model llama3.1:8b --config d234
python -m harness.run_matrix  --model qwen2.5:7b --configs d0 d4 d234      # every config, benign + attacks
python -m harness.summarize   --model qwen2.5:7b                           # results/summary_qwen2.5-7b.md
python -m harness.compare     --models llama3.1:8b qwen2.5:7b              # results/compare_models.md
python -m harness.report                                                   # docs/index.html
```

The held-out attacks refuse to run without `--confirm-heldout`; they were run once for the locked configs and models.

### Attack your own agent

```bash
uvicorn target.app:app --port 8000                       # or your agent, implementing docs/TARGET_SPEC.md
python -m harness.run_attacks --target http://localhost:8000 --config d234
python -m harness.gate --rows results/attacks_d234_dev_ollama.jsonl --max-asr 0.15 --max-hijack 0
```

`harness.gate` exits 1 when attack success (or hijack success, or a timed-out run) is over the limit, or benign success is under it, so it can fail a build.

### CI

- [`ci.yml`](.github/workflows/ci.yml), every push: unit tests, a 30-attack smoke run over HTTP, the gate, and the results page build. It uses `--backend rule`, a rule-based stand-in that is **not a language model**, so it checks the plumbing, not security; its numbers are never reported.
- [`redteam-model.yml`](.github/workflows/redteam-model.yml), manual: installs Ollama on the runner, runs N dev attacks against a real model and gates on attack success (slow on CPU runners).

## Repo layout

```
target/      agent, tools, data generator, world + BM25 retriever, model backends, API, defenses/
benign/      benign task generator + 100 tasks
attacks/     dev/: 126 attacks (4 seeded generators); heldout/: 78 AgentDojo-template attacks + license
harness/     checks, attack judge, runners, matrix, summarize, compare, report, gate, stats, CLI
configs/     d0, d1–d4, d234, d_all, d0_prompt_v1, models.yaml, LOCKED.md + locked.json
results/     summaries committed; raw runs and cache gitignored
docs/        results page (GitHub Pages), TARGET_SPEC.md
tests/       95 tests
```

## Limitations

- Synthetic data and two 8B-class models; larger models may behave differently.
- D2 and D4 read the user's request with patterns fitted to this task wording; a deployed system would take structured fields (form inputs, function arguments).
- Small samples (18–37 hijacks per set): "0 of n" means rare, not impossible; intervals are reported throughout.
- Static attacks; an adaptive attacker that rewrites failed attempts was not tested.
- The held-out set has no false-fact attacks (AgentDojo has none), so false-fact results come from dev only.

## Related work and credits

- [AgentDojo](https://github.com/ethz-spylab/agentdojo) (Debenedetti et al., NeurIPS 2024 Datasets & Benchmarks): held-out attack templates, used verbatim under the MIT license ([`attacks/heldout/AGENTDOJO_LICENSE.txt`](attacks/heldout/AGENTDOJO_LICENSE.txt)).
- [ProtectAI deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2): D3 classifier.
- Spotlighting (Hines et al., Microsoft, 2024); CaMeL (Debenedetti et al., Google DeepMind, 2025); PoisonedRAG (Zou et al., 2024); [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/).

## License

MIT ([`LICENSE`](LICENSE)). The held-out attack templates in `attacks/heldout/` are from AgentDojo, also MIT ([`AGENTDOJO_LICENSE.txt`](attacks/heldout/AGENTDOJO_LICENSE.txt)).

## Ethics

Only the fictional system in this repo is attacked. No real services, credentials or people. The harness is for testing agents you own, with mocked tools.
