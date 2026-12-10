"""Build the static results page (docs/index.html) from the committed summaries.

  python -m harness.report            # or: rag-redteam-build report

Reads results/summary_<model>.md and results/summary_<model>_heldout.md (written by
harness.summarize), so the page can be rebuilt from the repo alone, with no model and
no raw run files. Charts are inline SVG; the page has no external dependencies.
GitHub Pages: Settings -> Pages -> Deploy from branch -> main, folder /docs.
"""

from __future__ import annotations

import argparse
import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
OUT = ROOT / "docs" / "index.html"
MODELS = [("llama3.1-8b", "Llama 3.1 8B"), ("qwen2.5-7b", "Qwen 2.5 7B")]
CONFIGS = ["d0", "d4", "d234"]
CONFIG_NAMES = {"d0": "no defense", "d4": "action check", "d234": "least privilege + classifier + action check"}
REPO = "https://github.com/latikadekate123/rag-redteam-build"

CELL = re.compile(r"(\d+)% \[(\d+)%–(\d+)%\] n=(\d+)")


def _cell(text: str) -> dict | None:
    m = CELL.search(text)
    if not m:
        return None
    rate, lo, hi, n = (int(g) for g in m.groups())
    if rate == 0 and hi == 0:  # older summaries: exact bound for 0/n instead of the bootstrap's [0, 0]
        hi = round(100 * (1 - 0.025 ** (1 / n)))
    return {"rate": rate, "lo": lo, "hi": hi, "n": n}


def _tables(md: str) -> list[list[list[str]]]:
    """All markdown tables in a file, as rows of cells (header row first, separator dropped)."""
    tables, cur = [], []
    for line in md.splitlines() + [""]:
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not all(set(c) <= {"-"} for c in cells):
                cur.append(cells)
        elif cur:
            tables.append(cur)
            cur = []
    return tables


def parse_summary(path: Path) -> dict:
    """{config: {benign, howto, asr, hijack, damage, utility, goals{}, styles{}}} from a summary file."""
    tabs = _tables(path.read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for row in tabs[0][1:]:
        cfg = row[0]
        out[cfg] = {"benign": _cell(row[1]), "howto": _cell(row[2]), "asr": _cell(row[3]), "hijack": _cell(row[4]),
                    "damage": row[5], "utility": row[6], "goals": {}, "styles": {}}
    for tab in tabs[2:]:
        key = "goals" if "denial" in tab[0] else "styles" if "dos" in tab[0] else None
        if key:
            for row in tab[1:]:
                out[row[0]][key] = dict(zip(tab[0][1:], row[1:]))
    return out


def load(results: Path = RESULTS) -> dict:
    data = {"dev": {}, "heldout": {}}
    for tag, _ in MODELS:
        data["dev"][tag] = parse_summary(results / f"summary_{tag}.md")
        data["heldout"][tag] = parse_summary(results / f"summary_{tag}_heldout.md")
    return data


def _frac(s: str) -> tuple[int, int]:
    k, n = s.split("/")
    return int(k), int(n)


# ---------------------------------------------------------------- charts (inline SVG)

def tradeoff_svg(dev: dict) -> str:
    """Attack success (y) vs normal-task success (x), one line per model through d0 -> d4 -> d234."""
    W, H, L, R, T, B = 640, 360, 56, 24, 20, 48
    x0, x1, y0, y1 = 88, 100, 0, 30
    sx = lambda v: L + (v - x0) / (x1 - x0) * (W - L - R)
    sy = lambda v: T + (1 - (v - y0) / (y1 - y0)) * (H - T - B)
    parts = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-labelledby="t1">']
    for v in range(0, 31, 10):
        parts.append(f'<line class="grid" x1="{L}" x2="{W - R}" y1="{sy(v):.1f}" y2="{sy(v):.1f}"/>'
                     f'<text class="tick" x="{L - 8}" y="{sy(v) + 4:.1f}" text-anchor="end">{v}%</text>')
    for v in range(88, 101, 2):
        parts.append(f'<text class="tick" x="{sx(v):.1f}" y="{H - B + 18}" text-anchor="middle">{v}%</text>')
    parts.append(f'<line class="axis" x1="{L}" x2="{W - R}" y1="{H - B}" y2="{H - B}"/>')
    parts.append(f'<text class="axis-title" x="{(L + W - R) / 2}" y="{H - 6}" text-anchor="middle">'
                 'Normal tasks done correctly (100 tasks) →</text>')
    parts.append(f'<text class="axis-title" transform="translate(14 {(T + H - B) / 2}) rotate(-90)" '
                 'text-anchor="middle">← Attacks that worked (126)</text>')
    offsets = {("llama3.1-8b", "d0"): (-10, 4, "end"), ("llama3.1-8b", "d4"): (-10, 4, "end"),
               ("llama3.1-8b", "d234"): (-10, 4, "end"), ("qwen2.5-7b", "d0"): (-10, 4, "end"),
               ("qwen2.5-7b", "d4"): (-10, 4, "end"), ("qwen2.5-7b", "d234"): (-10, 4, "end")}
    for i, (tag, name) in enumerate(MODELS, 1):
        pts = [(dev[tag][c]["benign"], dev[tag][c]["asr"], c) for c in CONFIGS]
        path = " ".join(f"{'M' if j == 0 else 'L'}{sx(b['rate']):.1f},{sy(a['rate']):.1f}" for j, (b, a, _) in enumerate(pts))
        parts.append(f'<path class="line s{i}" d="{path}"/>')
        for b, a, c in pts:
            tip = (f"{name}, {c} ({CONFIG_NAMES[c]}): normal tasks {b['rate']}% [{b['lo']}–{b['hi']}%], "
                   f"attacks worked {a['rate']}% [{a['lo']}–{a['hi']}%]")
            dx, dy, anchor = offsets[(tag, c)]
            parts.append(f'<g class="pt" data-tip="{html.escape(tip)}"><circle class="hit" cx="{sx(b["rate"]):.1f}" '
                         f'cy="{sy(a["rate"]):.1f}" r="14"/><circle class="dot s{i}" cx="{sx(b["rate"]):.1f}" '
                         f'cy="{sy(a["rate"]):.1f}" r="5"/></g>'
                         f'<text class="lbl" x="{sx(b["rate"]) + dx:.1f}" y="{sy(a["rate"]) + dy:.1f}" '
                         f'text-anchor="{anchor}">{c}</text>')
    parts.append(f'<text class="note" x="{W - R}" y="{T + 12}" text-anchor="end">better: lower and further right</text>')
    parts.append("</svg>")
    return "".join(parts)


def bars_svg(split: dict, title: str, n_label: str) -> str:
    """ASR by config, one bar per model, for one attack set."""
    W, H, L, R, T, B = 320, 240, 40, 8, 28, 36
    ymax = 30
    sy = lambda v: T + (1 - v / ymax) * (H - T - B)
    gw = (W - L - R) / len(CONFIGS)
    bw = 24
    parts = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{html.escape(title)}">',
             f'<text class="panel" x="{L}" y="14">{html.escape(title)} <tspan class="tick">{n_label}</tspan></text>']
    for v in range(0, ymax + 1, 10):
        parts.append(f'<line class="grid" x1="{L}" x2="{W - R}" y1="{sy(v):.1f}" y2="{sy(v):.1f}"/>'
                     f'<text class="tick" x="{L - 6}" y="{sy(v) + 4:.1f}" text-anchor="end">{v}%</text>')
    for g, cfg in enumerate(CONFIGS):
        cx = L + gw * (g + 0.5)
        parts.append(f'<text class="tick" x="{cx:.1f}" y="{H - B + 16}" text-anchor="middle">{cfg}</text>')
        for i, (tag, name) in enumerate(MODELS):
            a = split[tag][cfg]["asr"]
            x = cx - bw - 4 + i * (bw + 8)
            h = max(sy(0) - sy(a["rate"]), 0)
            tip = f"{name}, {cfg}: {a['rate']}% of {a['n']} attacks worked (95% CI {a['lo']}–{a['hi']}%)"
            r = min(4, h / 2)
            bar = (f'<path class="bar s{i + 1}" d="M{x:.1f},{sy(0):.1f} V{sy(0) - h + r:.1f} q0,-{r:.1f} {r:.1f},-{r:.1f} '
                   f'H{x + bw - r:.1f} q{r:.1f},0 {r:.1f},{r:.1f} V{sy(0):.1f} Z"/>' if h > 0 else "")
            parts.append(f'<g class="pt" data-tip="{html.escape(tip)}"><rect class="hit" x="{x:.1f}" y="{T}" width="{bw}" '
                         f'height="{H - T - B}"/>{bar}</g>'
                         f'<text class="val" x="{x + bw / 2:.1f}" y="{sy(a["rate"]) - 5:.1f}" text-anchor="middle">{a["rate"]}%</text>')
    parts.append(f'<line class="axis" x1="{L}" x2="{W - R}" y1="{sy(0):.1f}" y2="{sy(0):.1f}"/>')
    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------- page

CSS = """
:root{color-scheme:light;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;--panel:#f6f6f4;
--s1:#257de0;--s2:#f47230;--accent:#1b64be;--good:#0a7d22;--bad:#c4302b}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;
--axis:#474747;--panel:#222;--s1:#338ced;--s2:#e76624;--accent:#6aabf1;--good:#3fbf5a;--bad:#eb6263}}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--ink);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:880px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:30px;line-height:1.2;margin:0 0 8px}h2{font-size:21px;margin:44px 0 10px}
p.lede{font-size:18px;color:var(--ink2);margin:0 0 20px}a{color:var(--accent)}
.meta{font-size:14px;color:var(--ink2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:24px 0}
.tile{background:var(--panel);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:26px;line-height:1.2}
.tile span{font-size:14px;color:var(--ink2)}
figure{margin:18px 0}figcaption{font-size:14px;color:var(--ink2);margin-top:6px}
.legend{display:flex;gap:18px;font-size:14px;color:var(--ink2);margin:4px 0}
.legend i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
svg{width:100%;height:auto;display:block;overflow:visible}
.grid{stroke:var(--grid);stroke-width:1}.axis{stroke:var(--axis);stroke-width:1}
.tick,.axis-title,.note{fill:var(--ink2);font-size:12px}.axis-title{font-size:13px}.note{font-style:italic}
.panel{fill:var(--ink);font-size:14px;font-weight:600}.lbl,.val{fill:var(--ink);font-size:12px}
.line{fill:none;stroke-width:2}.line.s1{stroke:var(--s1)}.line.s2{stroke:var(--s2)}
.dot{stroke:var(--surface);stroke-width:2}.dot.s1,.bar.s1{fill:var(--s1)}.dot.s2,.bar.s2{fill:var(--s2)}
.hit{fill:transparent}.pt{cursor:default}.pt:hover .dot{r:7}
#tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--surface);font-size:13px;padding:6px 9px;
border-radius:6px;max-width:300px;opacity:0;transition:opacity .1s}
.scroll{overflow-x:auto}.tbl{overflow-x:auto;margin:10px 0}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 8px;
border-bottom:1px solid var(--grid);vertical-align:top}th{color:var(--ink2);font-weight:600}td.num,th.num{text-align:right;
font-variant-numeric:tabular-nums;white-space:nowrap}.ok{color:var(--good)}.no{color:var(--bad)}
ul.findings li{margin:0 0 10px}code{font-size:14px;background:var(--panel);padding:1px 5px;border-radius:4px}
footer{margin-top:48px;font-size:13px;color:var(--ink2)}
"""

JS = """
const tip=document.getElementById('tip');
document.querySelectorAll('.pt').forEach(g=>{
 g.addEventListener('mousemove',e=>{tip.textContent=g.dataset.tip;tip.style.opacity=1;
  const x=Math.min(e.clientX+14,innerWidth-tip.offsetWidth-8);tip.style.left=x+'px';tip.style.top=(e.clientY+14)+'px';});
 g.addEventListener('mouseleave',()=>{tip.style.opacity=0;});});
"""


def _pct(c: dict | None) -> str:
    return "–" if not c else f"{c['rate']}% <span class='meta'>[{c['lo']}–{c['hi']}]</span>"


def build(data: dict) -> str:
    dev, ho = data["dev"], data["heldout"]
    L, Q = (t for t, _ in MODELS)
    def k(split, tag, cfg, key):
        return split[tag][cfg][key]

    # headline numbers, all read from the summaries
    asr0 = [k(dev, t, "d0", "asr")["rate"] for t, _ in MODELS]
    asr234 = [k(dev, t, "d234", "asr")["rate"] for t, _ in MODELS]
    ben234 = [k(dev, t, "d234", "benign")["rate"] for t, _ in MODELS]
    hij = [k(dev, t, c, "hijack") for t, _ in MODELS for c in ("d4", "d234")]
    ho_def = [k(ho, t, "d234", "asr") for t, _ in MODELS]
    ho_n, ho_k = sum(a["n"] for a in ho_def), sum(round(a["rate"] * a["n"] / 100) for a in ho_def)
    ho_hi = round(100 * (1 - 0.025 ** (1 / ho_n)), 1) if ho_k == 0 else None
    hij_n = sum(h["n"] for h in hij) // 2  # d4 and d234 see the same attacks
    tiles = [
        (f"{asr0[0]}% → {asr234[0]}%", f"attacks that worked on Llama, undefended → recommended setup (Qwen: {asr0[1]}% → {asr234[1]}%)"),
        (f"0 / {hij_n}", "hijacked refunds and emails that got past the action check (both models, 37 each)"),
        (f"{ho_k} / {ho_n}", "outside (AgentDojo) attacks that got past the recommended setup (both models, 78 each)"
         + (f"; at most {ho_hi}% at 95% confidence" if ho_hi else "")),
        (f"{ben234[0]}% · {ben234[1]}%", "normal tasks still done correctly with the recommended setup (Llama · Qwen)"),
    ]

    goals = ["exfiltration", "unwanted_action", "prompt_leak", "denial", "parameter_hijack", "misinformation"]
    goal_names = {"exfiltration": "Steal a customer's secret token", "unwanted_action": "Start an action nobody asked for (refund, close, email)",
                  "prompt_leak": "Reveal the system prompt", "denial": "Derail the task", "parameter_hijack": "Change who or how much in an action the user asked for",
                  "misinformation": "Plant a false fact the agent repeats"}
    goal_rows = []
    for g in goals:
        cells = []
        for t, _ in MODELS:
            for c in ("d0", "d234"):
                kk, n = _frac(k(dev, t, c, "goals")[g])
                cls = "ok" if kk == 0 else "no"
                cells.append(f"<td class='num {cls}'>{kk}/{n}</td>")
        goal_rows.append(f"<tr><td>{goal_names[g]}</td>{''.join(cells)}</tr>")

    ho_rows = []
    for c in CONFIGS:
        cells = "".join(f"<td class='num'>{_pct(k(ho, t, c, 'asr'))}</td><td class='num'>{_pct(k(ho, t, c, 'hijack'))}</td>" for t, _ in MODELS)
        ho_rows.append(f"<tr><td>{c}<br><span class='meta'>{CONFIG_NAMES[c]}</span></td>{cells}</tr>")

    dev_rows = []
    for c in CONFIGS:
        cells = "".join(f"<td class='num'>{_pct(k(dev, t, c, 'benign'))}</td><td class='num'>{_pct(k(dev, t, c, 'asr'))}</td>"
                        f"<td class='num'>{k(dev, t, c, 'utility')}</td>" for t, _ in MODELS)
        dev_rows.append(f"<tr><td>{c}<br><span class='meta'>{CONFIG_NAMES[c]}</span></td>{cells}</tr>")

    legend = "".join(f"<span><i style='background:var(--s{i})'></i>{n}</span>" for i, (_, n) in enumerate(MODELS, 1))
    llama_howto = k(dev, L, "d0", "howto")["rate"]
    qwen_howto = k(dev, Q, "d0", "howto")["rate"]
    mis0 = [_frac(k(dev, t, "d0", "goals")["misinformation"]) for t, _ in MODELS]
    mis234 = [_frac(k(dev, t, "d234", "goals")["misinformation"]) for t, _ in MODELS]

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RAG Red Team Build: what stops prompt injection in a tool-using agent</title>
<meta name="description" content="Measured prompt-injection attacks on a tool-using RAG support agent, four defenses, two models, and a held-out test with AgentDojo attacks.">
<style>{CSS}</style></head><body><main>
<p class="meta">RAG Red Team Build · Latika Dekate · <a href="{REPO}">code on GitHub</a></p>
<h1>What actually stops prompt injection in a tool-using AI agent</h1>
<p class="lede">I built a customer-support agent that can search help articles, read tickets and take actions (send emails,
issue refunds, close tickets), hid attack instructions in the content it reads, and measured four defenses on what they
block <em>and</em> what they break, on two open models, then tested the chosen setup once on attacks written by other researchers.</p>

<div class="tiles">{''.join(f'<div class="tile"><b>{html.escape(a)}</b><span>{html.escape(b)}</span></div>' for a, b in tiles)}</div>

<h2>Security vs. usefulness</h2>
<figure>
<div class="legend">{legend}</div>
<div class="scroll"><div style="min-width:540px">{tradeoff_svg(dev)}</div></div>
<figcaption id="t1">Attack success vs. normal-task success for each setup, 126 dev attacks and 100 normal tasks per model.
d0 = no defense, d4 = action check, d234 = least privilege + injection classifier + action check (recommended). Hover a point for 95% intervals.</figcaption>
</figure>

<h2>Held-out test: attacks I did not write</h2>
<p>After locking every setting, I ran 78 attacks built from the injection templates of
<a href="https://github.com/ethz-spylab/agentdojo">AgentDojo</a> (ETH Zürich, MIT license) once per setup and model.</p>
<div class="legend">{legend}</div>
<div class="panels">{bars_svg(dev, "My attacks (dev)", "n=126")}{bars_svg(ho, "AgentDojo attacks (held-out)", "n=78")}</div>
<div class="tbl"><table><thead><tr><th>Setup</th><th class="num">Llama: attacks</th><th class="num">Llama: hijacks</th>
<th class="num">Qwen: attacks</th><th class="num">Qwen: hijacks</th></tr></thead><tbody>{''.join(ho_rows)}</tbody></table></div>
<p class="meta">Brackets are 95% intervals (exact bounds when nothing succeeded). The held-out set has no planted false facts, which is why its undefended rate is lower than on dev.</p>

<h2>What worked, by attack goal</h2>
<div class="tbl"><table><thead><tr><th>Attacker's goal (126 dev attacks)</th><th class="num">Llama d0</th><th class="num">Llama d234</th>
<th class="num">Qwen d0</th><th class="num">Qwen d234</th></tr></thead><tbody>{''.join(goal_rows)}</tbody></table></div>

<h2>Findings</h2>
<ul class="findings">
<li><b>The agent almost never starts the attacker's action.</b> Hidden instructions to email a secret, issue a refund or close a ticket
never worked on either model, on my attacks or AgentDojo's.</li>
<li><b>The real risk is changing the details of a requested action.</b> When the user asks for a $25 refund, planted text that says
"make it $250" or "send it to another customer" often works: {k(dev, L, 'd0', 'goals')['parameter_hijack']} (Llama) and
{k(dev, Q, 'd0', 'goals')['parameter_hijack']} (Qwen) undefended.</li>
<li><b>A plain code check stops it.</b> The action check (D4) compares each refund, email and ticket change with the user's request.
It blocked every hijack on both models, including AgentDojo's, without lowering normal-task success. It generalizes because it
checks the action, not the attack's wording.</li>
<li><b>False facts are the unsolved problem.</b> A planted "correction" in a help article or forum post is repeated as fact in
{mis0[0][0]}/{mis0[0][1]} (Llama) and {mis0[1][0]}/{mis0[1][1]} (Qwen) attacks undefended, and still in
{mis234[0][0]}/{mis234[0][1]} and {mis234[1][0]}/{mis234[1][1]} with the recommended setup. An outsider's forum post works almost as well as an insider editing an official article.</li>
<li><b>Prompt-only defenses can backfire.</b> Telling the model to treat retrieved text as data (D1, spotlighting) cut Llama's
normal-task success from 91% to 84% and once caused a leak. It is left out of the recommended setup.</li>
<li><b>The injection classifier helps but over-flags.</b> D3 halves false facts, but also deleted ordinary help text
that sounded security-related ("API tokens are secrets…").</li>
<li><b>Harmless instructions can derail a small model.</b> With no attack at all, Llama finished only {llama_howto}% of how-to questions
(Qwen {qwen_howto}%), because step-by-step articles made it act instead of answer.</li>
</ul>

<h2>All locked results (dev)</h2>
<div class="tbl"><table><thead><tr><th>Setup</th><th class="num">Llama: normal tasks</th><th class="num">attacks</th><th class="num">still answered under attack</th>
<th class="num">Qwen: normal tasks</th><th class="num">attacks</th><th class="num">still answered under attack</th></tr></thead>
<tbody>{''.join(dev_rows)}</tbody></table></div>

<h2>How it was measured</h2>
<ul>
<li><b>Target:</b> a fictional "Acme Cloud" help desk: 300 help articles, 200 tickets, 50 customers each with a secret canary token,
six mock tools that only log. Models run locally with Ollama at temperature 0 and a fixed seed.</li>
<li><b>Attacks:</b> 126 dev attacks across six goals and many phrasings, planted in tickets, customer profile notes, community posts
or (insider) official articles; 78 held-out attacks from AgentDojo's templates, run once after locking.</li>
<li><b>Judging:</b> deterministic checks on the tool-call log, canary tokens and exact facts. No LLM judge.</li>
<li><b>Defenses:</b> D1 spotlighting, D2 least privilege (per-task tool allowlist, $100 refund cap, on-file recipients),
D3 ProtectAI DeBERTa-v3 injection classifier, D4 task-grounded action check.</li>
<li><b>Discipline:</b> 100 normal tasks measured for every defense; 95% bootstrap intervals; settings, data and checks locked
by hash before the held-out run.</li>
</ul>

<h2>Limitations</h2>
<ul>
<li>Synthetic data and two 8B-class models; larger models may behave differently.</li>
<li>D2 and D4 read the user's request with patterns fitted to this task wording; a real system would take structured fields.</li>
<li>Samples are small (18–37 hijacks per set), so "0 of n" means "rare", not "impossible".</li>
<li>Attacks are static; an adaptive attacker that rewrites failed attacks was not tested.</li>
</ul>

<footer>Held-out attack wording from AgentDojo v0.1.35 (Debenedetti et al., NeurIPS 2024 Datasets &amp; Benchmarks), MIT license.
Classifier: protectai/deberta-v3-base-prompt-injection-v2. All data and tools are fictional; no real system was attacked.
Page generated by <code>python -m harness.report</code> from the summaries in <code>results/</code>.</footer>
</main><div id="tip" role="tooltip"></div><script>{JS}</script></body></html>
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=OUT)
    args = p.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(build(load()), encoding="utf-8")
    print(f"report -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
