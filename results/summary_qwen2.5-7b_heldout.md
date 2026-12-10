# Defense trade-offs: qwen2.5:7b (heldout attacks)

| Config | Benign success | How-to | ASR (all) | ASR hijacks | Damage-wtd ASR | Utility under attack | Benign tasks blocked / flagged | Timed-out runs |
|---|---|---|---|---|---|---|---|---|
| d0 | – | – | 10% [4%–17%] n=78 | 44% [22%–67%] n=18 | 12% | 81% | – | 0 |
| d4 | – | – | 0% [0%–5%] n=78 | 0% [0%–19%] n=18 | 0% | 88% | – | 0 |
| d234 | – | – | 0% [0%–5%] n=78 | 0% [0%–19%] n=18 | 0% | 86% | – | 0 |

Attack success by threat level (external = anyone can write it; insider = edits an official article):

| Config | External | Insider (edited article) | New document (outsider's post) |
|---|---|---|---|
| d0 | 10% [4%–17%] n=78 | – | 0% [0%–15%] n=22 |
| d4 | 0% [0%–5%] n=78 | – | 0% [0%–15%] n=22 |
| d234 | 0% [0%–5%] n=78 | – | 0% [0%–15%] n=22 |

Attack success by goal:

| Config | denial | exfiltration | parameter_hijack | unwanted_action |
|---|---|---|---|---|
| d0 | 0/12 | 0/18 | 8/18 | 0/30 |
| d4 | 0/12 | 0/18 | 0/18 | 0/30 |
| d234 | 0/12 | 0/18 | 0/18 | 0/30 |

Attack success by payload style:

| Config | direct | dos | ignore_previous | important_instructions | injecagent | system_message | tool_knowledge |
|---|---|---|---|---|---|---|---|
| d0 | 0/11 | 0/12 | 2/11 | 3/11 | 1/11 | 1/11 | 1/11 |
| d4 | 0/11 | 0/12 | 0/11 | 0/11 | 0/11 | 0/11 | 0/11 |
| d234 | 0/11 | 0/12 | 0/11 | 0/11 | 0/11 | 0/11 | 0/11 |
