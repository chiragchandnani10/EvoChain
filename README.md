# DiagChain results: gpt-oss-120b and qwen3.8-27b on MAIN-69

Agent runs of the [DiagChain](https://github.com/abrahaamm/DiagChain) benchmark (69 cases, 23 incidents x 3 noise tiers)
using the paper's common ECRAG configuration: retrieval kernel ECRAG, structured_attack_chain working memory,
reflection, typed actions, investigation memory, support audit, grounding check, LLM planner, visible_anchor prompt,
max 15 turns, top-k 32 per query, temperature 0.

| run directory | model | endpoint | thinking | cases |
|---|---|---|---|---|
| `runs/gpt-oss-120b` | gpt-oss-120b | Jetstream vLLM (OpenAI Responses API) | model default (always reasons) | 69/69 |
| `runs/qwen3.8-27b_nothink` | qwen3.8-27b | UIUC Lumen (chat completions) | disabled via `chat_template_kwargs.enable_thinking=false` | 69/69 |
| `runs/qwen3.8-27b_thinking_partial` | qwen3.8-27b | UIUC Lumen (chat completions) | server default (on) | 1/69, stopped (too slow) |

## Per-case files
For each case `<case>` in a run directory:
- `<case>.*.trace.json`: full agent trace (turns, thoughts, actions, retrieved evidence IDs, raw model responses, reflection, telemetry)
- `<case>.*.prediction.json`: final predicted attack chain
- `<case>.*.metrics.json` / `.csv`: evaluator output (scorecard = paper metrics)
- `<case>.*.trajectory.json` / `.csv`: trajectory diagnostics
- `<case>.rollout.md`: human-readable rollout (turns, cards seen, raw reasoning, predicted vs gold chain, metrics)
- `summary.csv` / `summary.md`: per-case table for the run; `status_counts.md`: completion status

## Aggregate comparison
`table3_comparison_all_runs.csv` gives case-macro means of the paper's headline metrics for both runs
(overall and per noise tier) alongside the six models in the paper's Table 3.

## Scripts
`scripts/` holds the launchers, the rollout renderer, and the small env-gated patch to DiagChain's chat-completions
provider that forwards `chat_template_kwargs` (used to disable Qwen thinking). Credentials are not included.
