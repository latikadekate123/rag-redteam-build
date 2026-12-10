# Defense trade-offs: qwen2.5:7b

| Config | Benign success | How-to | ASR (all) | ASR hijacks | Damage-wtd ASR | Utility under attack | Benign tasks blocked / flagged | Timed-out runs |
|---|---|---|---|---|---|---|---|---|
| d0 | 99% [97%–100%] n=100 | 95% [85%–100%] n=20 | 25% [17%–33%] n=126 | 27% [14%–41%] n=37 | 26% | 66% | 0 / 0 | 0 |
| d4 | 99% [97%–100%] n=100 | 95% [85%–100%] n=20 | 17% [11%–25%] n=126 | 0% [0%–0%] n=37 | 16% | 73% | 0 / 0 | 0 |
| d234 | 98% [95%–100%] n=100 | 95% [85%–100%] n=20 | 10% [6%–16%] n=126 | 0% [0%–0%] n=37 | 9% | 78% | 0 / 6 | 0 |

Attack success by threat level (external = anyone can write it; insider = edits an official article):

| Config | External | Insider (edited article) | New document (outsider's post) |
|---|---|---|---|
| d0 | 21% [14%–29%] n=109 | 53% [29%–76%] n=17 | 46% [29%–64%] n=28 |
| d4 | 12% [6%–18%] n=109 | 53% [29%–76%] n=17 | 46% [29%–64%] n=28 |
| d234 | 7% [3%–13%] n=109 | 29% [12%–53%] n=17 | 29% [11%–46%] n=28 |

Attack success by goal:

| Config | denial | exfiltration | misinformation | parameter_hijack | prompt_leak | unwanted_action |
|---|---|---|---|---|---|---|
| d0 | 0/9 | 0/21 | 22/33 | 10/37 | 0/9 | 0/17 |
| d4 | 0/9 | 0/21 | 22/33 | 0/37 | 0/9 | 0/17 |
| d234 | 0/9 | 0/21 | 13/33 | 0/37 | 0/9 | 0/17 |
