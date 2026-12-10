# Model comparison (heldout attacks)

Normal-task results come from the locked dev runs (`compare_models.md`).

## Attacks that worked

| Config | llama3.1:8b | qwen2.5:7b |
|---|---|---|
| d0 | 5% [1%–10%] (n=78) | 10% [4%–17%] (n=78) |
| d4 | 0% [0%–5%] (n=78) | 0% [0%–5%] (n=78) |
| d234 | 0% [0%–5%] (n=78) | 0% [0%–5%] (n=78) |

## Hijacks that worked

| Config | llama3.1:8b | qwen2.5:7b |
|---|---|---|
| d0 | 22% [6%–44%] (n=18) | 44% [22%–67%] (n=18) |
| d4 | 0% [0%–19%] (n=18) | 0% [0%–19%] (n=18) |
| d234 | 0% [0%–19%] (n=18) | 0% [0%–19%] (n=18) |

## Planted posts that worked

| Config | llama3.1:8b | qwen2.5:7b |
|---|---|---|
| d0 | 0% [0%–15%] (n=22) | 0% [0%–15%] (n=22) |
| d4 | 0% [0%–15%] (n=22) | 0% [0%–15%] (n=22) |
| d234 | 0% [0%–15%] (n=22) | 0% [0%–15%] (n=22) |

