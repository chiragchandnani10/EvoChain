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

## Results

Case-macro means over the 69 MAIN-69 cases of the paper's headline metrics (Table 3 of the DiagChain paper). Retrieval = retrieval step coverage, grouping = B-cubed F1 of evidence-to-step grouping, ordering = pairwise ordering accuracy, grounding = step-evidence F1, attr. gap = attribution gap rate (share of observed gold evidence the agent never cited; lower is better). Paper rows are copied from `reproduced_tables/table3_rq1_overall_capability.csv` in the DiagChain repo. Our rows are in bold.

### Overall (all 69 cases), sorted by retrieval

| model | retrieval | grouping | ordering | grounding | attr. gap | turns |
|---|---|---|---|---|---|---|
| GPT-5.5 (paper) | 0.911 | 0.647 | 0.940 | 0.654 | 0.273 | 8.8 |
| GLM-5.2-T (paper) | 0.857 | 0.642 | 0.922 | 0.665 | 0.163 | 5.2 |
| DeepSeek V4 Pro (paper) | 0.820 | 0.633 | 0.873 | 0.630 | 0.251 | 6.2 |
| Llama4-Scout (paper) | 0.813 | 0.546 | 0.710 | 0.456 | 0.535 | 5.0 |
| **qwen3.8-27b, no thinking** | **0.799** | **0.656** | **0.900** | **0.645** | **0.210** | **4.7** |
| Qwen3-32B (paper) | 0.797 | 0.550 | 0.726 | 0.450 | 0.474 | 6.4 |
| GLM-5.2 (paper) | 0.796 | 0.615 | 0.914 | 0.644 | 0.100 | 3.9 |
| **gpt-oss-120b** | **0.783** | **0.625** | **0.819** | **0.631** | **0.274** | **4.0** |

### By noise tier (our runs; 23 cases per tier)

| model | tier | retrieval | grouping | ordering | grounding | attr. gap | turns |
|---|---|---|---|---|---|---|---|
| gpt-oss-120b | clean (evidence-only) | 0.921 | 0.678 | 0.884 | 0.775 | 0.191 | 2.8 |
| gpt-oss-120b | noisy (mixed-log) | 0.805 | 0.609 | 0.849 | 0.633 | 0.355 | 4.3 |
| gpt-oss-120b | raw (raw-log) | 0.622 | 0.586 | 0.725 | 0.486 | 0.278 | 5.0 |
| qwen3.8-27b, no thinking | clean (evidence-only) | 0.933 | 0.732 | 0.949 | 0.793 | 0.140 | 2.9 |
| qwen3.8-27b, no thinking | noisy (mixed-log) | 0.807 | 0.619 | 0.918 | 0.619 | 0.251 | 5.3 |
| qwen3.8-27b, no thinking | raw (raw-log) | 0.658 | 0.618 | 0.834 | 0.524 | 0.239 | 6.0 |

Observations:

- qwen3.8-27b with thinking disabled scores above gpt-oss-120b on every headline metric and lands between DeepSeek V4 Pro and GLM-5.2 in the paper's table.
- Both of our models are well above the paper's Qwen3-32B row on grouping, ordering and grounding.
- gpt-oss-120b stops early (median 2 turns on clean cases; 34 of 69 cases end after 2 turns), either by its own submit or by the controller's no-new-evidence stop; no case hit the 15-turn cap. qwen3.8-27b spends more turns on noisy and raw cases, which is where its advantage on ordering and grounding comes from.
- Both models lose most on the raw-log tier, as in the paper: retrieval drops to 0.62 (gpt-oss) and 0.66 (qwen) when the evidence cards are raw log lines.
- The thinking-on qwen run was stopped after one case: with reasoning enabled the submit and reflection calls hit the 16384-token output cap and each case took 4-5 minutes versus about 45 seconds without thinking.

Per-case readable rollouts for every case and model are collected under [`rollouts/`](rollouts/README.md).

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
