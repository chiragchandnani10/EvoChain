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
| `runs/gpt-oss-120b_stream_uniform_push` | gpt-oss-120b | Jetstream vLLM | model default | 69/69, streaming delivery (uniform windows, pushed) |
| `runs/gpt-oss-120b_stream_phased_push` | gpt-oss-120b | Jetstream vLLM | model default | 69/69, streaming delivery (phased slow-start, pushed) |
| `runs/gpt-oss-120b_stream_phased_search` | gpt-oss-120b | Jetstream vLLM | model default | 69/69, streaming delivery (phased, search-only) |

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

## Streaming delivery (gpt-oss-120b only)

Direction C of the "Evolving DiagChain" plan: instead of every evidence card being searchable at turn 1, the cards of a case are released in time order over the 15-turn budget, so the agent has to form a hypothesis early and revise it as logs arrive. Everything else is unchanged from the paper configuration above (same ECRAG kernel, typed actions, reflection, support audit, grounding check, 15 turns, top-k 32, temperature 0, same scorer).

How the stream works:

- One global timeline per case is built from the card timestamps (`scripts/streaming/stream_order.py`). Six AutoLabel scenarios have an eight-hour clock offset between the container log and the packet capture; it is estimated from gold step co-membership and corrected before ordering. The agent only ever sees the resulting order, never the total card count.
- One window of cards is released per turn whether the agent acts or not. ECRAG lookups are time-gated: the retrieval index is rebuilt each turn from the cards that have arrived, so no action can reach a card before the stream delivers it.
- A new `observe` action waits for the next window. A `submit` while cards are still arriving is recorded as a checkpoint and the run continues; `submit` is final once the feed is quiet or at turn 15. Every turn the agent writes a `current_assessment` (what the attacker is doing now, which stage, what it expects next), stored in the trace.
- Three variants were run, all on gpt-oss-120b, 69 of 69 cases ok each:

| run directory | schedule | visibility | windows | cards per turn (113-card noisy case) |
|---|---|---|---|---|
| `runs/gpt-oss-120b_stream_uniform_push` | uniform | push: newest window shown in full in the prompt | 12 | 10 every turn |
| `runs/gpt-oss-120b_stream_phased_push` | phased (slide's turns 1-3 / 4-7 / 8-14, turn 15 quiet) | push | 14 | 3, 3, 3, 7, 7, 7, 7, 10, 11, 11, 11, 11, 11, 11 |
| `runs/gpt-oss-120b_stream_phased_search` | phased | search-only: cards enter the index but are never shown; the agent only reads what its own lookups return (the slide's strict "search only returns logs up to the current clock") | 14 | same as phased push |

At most 32 cards are released per turn, so every case except the two 1500-card Mordor raw cases is fully delivered (coverage at submit 0.98 overall, 0.94 on the raw tier).

### Paper headline metrics, streaming versus search-based (all 69 cases)

| gpt-oss-120b run | retrieval | grouping | ordering | grounding | attr. gap | turns |
|---|---|---|---|---|---|---|
| search-based (paper setting) | 0.783 | 0.625 | 0.819 | 0.631 | 0.274 | 4.0 |
| **stream, uniform push** | **0.987** | **0.561** | **0.880** | **0.682** | **0.380** | **12.5** |
| **stream, phased push** | **0.984** | **0.565** | **0.887** | **0.620** | **0.375** | **13.7** |
| **stream, phased search-only** | **0.715** | **0.583** | **0.859** | **0.648** | **0.211** | **14.0** |

Retrieval coverage in the two push runs is 1.0 by construction: a pushed window counts as observed, and the whole case is delivered. The search-only run is the one where retrieval again measures what the agent found by itself.

### By noise tier (23 cases per tier)

| gpt-oss-120b run | tier | retrieval | grouping | ordering | grounding | attr. gap | turns |
|---|---|---|---|---|---|---|---|
| search-based (paper setting) | clean (evidence-only) | 0.921 | 0.678 | 0.884 | 0.775 | 0.190 | 2.8 |
| stream, uniform push | clean (evidence-only) | 1.000 | 0.647 | 0.940 | 0.755 | 0.190 | 10.4 |
| stream, phased push | clean (evidence-only) | 1.000 | 0.682 | 0.912 | 0.759 | 0.149 | 12.1 |
| stream, phased search-only | clean (evidence-only) | 0.856 | 0.616 | 0.954 | 0.702 | 0.209 | 12.6 |
| search-based (paper setting) | noisy (mixed-log) | 0.805 | 0.609 | 0.849 | 0.633 | 0.355 | 4.3 |
| stream, uniform push | noisy (mixed-log) | 1.000 | 0.507 | 0.895 | 0.654 | 0.401 | 12.9 |
| stream, phased push | noisy (mixed-log) | 1.000 | 0.488 | 0.933 | 0.566 | 0.392 | 14.1 |
| stream, phased search-only | noisy (mixed-log) | 0.741 | 0.550 | 0.857 | 0.629 | 0.251 | 14.5 |
| search-based (paper setting) | raw (raw-log) | 0.622 | 0.586 | 0.725 | 0.486 | 0.278 | 5.0 |
| stream, uniform push | raw (raw-log) | 0.962 | 0.531 | 0.804 | 0.636 | 0.547 | 14.2 |
| stream, phased push | raw (raw-log) | 0.952 | 0.527 | 0.815 | 0.535 | 0.583 | 14.9 |
| stream, phased search-only | raw (raw-log) | 0.548 | 0.583 | 0.767 | 0.613 | 0.172 | 14.8 |

### Online metrics (how the agent behaves while the attack unfolds)

Computed per case from the trace by `scripts/streaming/stream_online_metrics.py` and stored as `stream_online_metrics.csv` in each run directory. Detection rate: share of gold steps that ever appeared in the agent's working chain (matched by cited evidence). Latency: turns between the last supporting card of a gold step arriving and the step appearing in the working chain. Slice recall: at each turn, the share of gold steps whose evidence had fully arrived that the working chain already covered, averaged over turns (the slide's "answer key per time slice"). Premature commitment: share of steps committed at a checkpoint submit that the final chain no longer cites. Revisions: turns on which a previously present step was dropped.

| gpt-oss-120b run | tier | detection rate | latency (turns) | slice recall | premature commit | revisions | observe | checkpoints | lookups |
|---|---|---|---|---|---|---|---|---|---|
| stream, uniform push | all | 0.627 | 0.65 | 0.733 | 0.033 | 0.6 | 0.9 | 2.4 | 8.3 |
| stream, uniform push | clean | 0.734 | 0.41 | 0.869 | 0.029 | 0.2 | 1.0 | 2.5 | 6.0 |
| stream, uniform push | noisy | 0.669 | 0.33 | 0.753 | 0.021 | 0.6 | 0.8 | 3.1 | 8.1 |
| stream, uniform push | raw | 0.479 | 1.26 | 0.584 | 0.052 | 1.0 | 0.9 | 1.7 | 10.8 |
| stream, phased push | all | 0.649 | 0.44 | 0.812 | 0.063 | 0.6 | 1.2 | 3.2 | 8.4 |
| stream, phased push | clean | 0.787 | 0.33 | 0.947 | 0.010 | 0.2 | 1.1 | 3.5 | 6.6 |
| stream, phased push | noisy | 0.665 | 0.15 | 0.838 | 0.040 | 0.6 | 1.5 | 3.7 | 7.9 |
| stream, phased push | raw | 0.495 | 0.86 | 0.651 | 0.142 | 1.1 | 1.0 | 2.3 | 10.6 |
| stream, phased search-only | all | 0.509 | 1.98 | 0.544 | 0.038 | 0.3 | 0.4 | 1.9 | 10.6 |
| stream, phased search-only | clean | 0.644 | 1.39 | 0.690 | 0.011 | 0.2 | 0.6 | 2.0 | 9.0 |
| stream, phased search-only | noisy | 0.532 | 2.55 | 0.456 | 0.021 | 0.3 | 0.4 | 1.8 | 11.2 |
| stream, phased search-only | raw | 0.351 | 2.02 | 0.484 | 0.072 | 0.4 | 0.3 | 2.0 | 11.4 |

Observations:

- Pushing the cards removes the retrieval problem and improves ordering and grounding over the search-based run (ordering 0.82 to 0.88, grounding 0.63 to 0.68 with uniform push), but grouping drops from 0.63 to 0.56: with every card in front of it, gpt-oss turns benign log lines into extra steps instead of filtering them, and attribution gap rises because it observes far more gold cards than it cites.
- The phased schedule mainly changes the clean tier, where the first turns carry one card each: grouping on clean cases rises to 0.68 and the attribution gap falls to 0.15, and the agent commits to steps faster (latency 0.44 turns versus 0.65). On noisy and raw cases the later windows are as large as before and the results are within noise of uniform push.
- Search-only is the honest streaming setting. Retrieval coverage drops to 0.72 (0.55 on raw), below the search-based run's 0.78, because the agent has to notice that new cards arrived and query for them; it spends 10.6 lookups per case doing so. Grouping (0.58) and attribution gap (0.21) are the best of the three streaming variants, and grounding (0.65) stays above the search-based run. Detection latency doubles to about 2 turns and slice recall halves, which is the cost of not seeing the feed.
- Premature commitment is low everywhere (1 to 6 percent of checkpointed steps are later dropped; up to 14 percent on raw cases with phased push). The agent rarely flips its story; it mostly adds steps as cards arrive.
- Streaming uses the full turn budget (12 to 14 turns on average versus 4 for the search-based run), because the feed keeps delivering and submits during the feed are only checkpoints.

Example of the live assessment, python-demo (clean, 45 cards), phased push run:

| turn | new cards | action | current assessment |
|---|---|---|---|
| 1 | 1 | observe | Attacker may be scanning or establishing a connection between internal hosts; awaiting additional logs to determine intent and subsequent actions. |
| 2 | 2 | expand_entity | The attacker appears to be establishing internal communication, possibly for lateral movement or C2. I expect to see authentication attempts, command execution, or file accesses in subsequent logs. |
| 3 | 2 | expand_entity | Attacker appears to be communicating between two internal hosts; next I expect to see evidence of authentication, command execution, or data access that clarifies the intent of this traffic. |
| 4 | 3 | expand_entity | The attacker appears to be moving laterally, delivering data to a compromised Python web app (S2) and then using an admin account to execute dynamic code within that app (S3). Expect further evidence of file writes, credential access, or outbound exfiltration. |
| 5 | 3 | checkpoint_submit | The attacker has successfully logged in as admin, executed malicious Python code that created a flag file, indicating remote code execution and a potential persistence foothold; no further activity is observed, so the attack may be concluding. |
| 6 | 3 | observe | The attacker has moved from remote code execution and creating a marker file to harvesting credential data by reading /etc/passwd, indicating progression toward credential theft and potential privilege escalation. |
| 7 | 3 | inspect_evidence | Attacker has established a C2 channel, executed malicious Python code to create a flag file for persistence, then harvested credential data by reading /etc/passwd; expect possible exfiltration or further lateral movement evidence next. |
| 8 | 4 | checkpoint_submit | The attacker has moved from establishing network connectivity to executing malicious Python code, persisting via a flag file, harvesting credential data, and later performing additional directory‑change commands. Expect possible further file manipulation or da |
| 9 | 4 | observe | The attacker, using the admin account, is executing malicious Python code inside the web app to enumerate the environment, create a marker file, harvest /etc/passwd, and further explore the filesystem. I expect additional logs in upcoming windows that may corr |
| 10 | 4 | checkpoint_submit | The attacker has escalated from initial code execution to credential harvesting (reading /etc/passwd and SSH private keys) and is now exfiltrating data via a sendto syscall. Expect possible cleanup or further lateral movement evidence in subsequent logs. |
| 11 | 4 | observe | The attacker is in the discovery phase, enumerating directories and extracting credential files. Next we may see further data collection or cleanup actions before the session ends. |
| 12 | 4 | expand_entity | The attacker is actively executing Python code within the compromised app, performing discovery, credential harvesting, and exfiltration. I am gathering more admin and python logs to solidify the weakly‑supported steps before final submission. |
| 13 | 4 | checkpoint_submit | The attacker is finalizing data collection by reading an additional file (important_data.txt) after directory enumeration and credential harvesting; next we would expect further exfiltration or cleanup, but no further evidence observed yet. |
| 14 | 4 | submit | The attacker is actively enumerating the host filesystem, harvesting credentials, and exfiltrating data. After reading the important data file, the next likely steps are further data exfiltration or lateral movement using the stolen SSH keys. |

Per-case rollouts with the full live-assessment table for every turn are under [`rollouts/`](rollouts/README.md) (`rollouts/gpt-oss-120b_stream_*`). `table3_comparison_gptoss_streaming.csv` has the aggregate numbers above; `scripts/streaming/` has the code (`diagchain_streaming_mode.patch` against DiagChain's agent, `stream_order.py`, the launchers, the metrics scripts, the unit tests and the precomputed stream orders).

## Targeted Case Edits: Claude Haiku 5.5 and Claude Sonnet 5.5

All ten required conditions from `handoff/HANDOFF.md` on the `nalin/targeted-edits` branch, 108 runs per model, run on 2026-12-06 against the Anthropic API. Every run finished with status `ok` and passes the handoff completion check. The qwen3-14b and qwen3-8b runs of the same conditions are in `runs/qwen3-14b_*` and `runs/qwen3-8b_*`.

Conditions: `ORIG-base` and `ORIG-rerun` are the 16 unedited cases run twice; `NM-light` / `NM-heavy` add 2 / 8 near-miss copies of each targeted proof card; `RAND-8` adds 8 random benign lines per targeted step (control); `CLK-light` / `CLK-heavy` floor timestamps to 1 / 10 minutes. The streamed conditions deliver the same cases with the phased, search-only schedule (phases 3,4,7; weights 1,2,3; window cap 32).

Settings: the paper settings (ECRAG, top-k 32, 15 turns, `visible_anchor` prompt, reflection agent, typed actions, investigation memory, support audit, grounding check), with two differences forced by the API:
- **Temperature is not 0.** The Anthropic API rejects the `temperature` field for these models, so it is not sent and the models run at their default. `ORIG-base` against `ORIG-rerun` shows the resulting run-to-run variation.
- **Thinking is off**, sent as `{"type": "disabled"}` for Haiku 5.5 and `{"type": "between_tools"}` for Sonnet 5.5 (which rejects `disabled`).

Both need `scripts/claude_provider_thinking_temperature.patch`, applied to DiagChain after the streaming and kimi patches. The launchers used are in `scripts/targeted_edits_claude_launchers/`.

Case-macro means of the headline metrics (attr. gap: lower is better). The last column is the same model's `ORIG-base` restricted to the cases of that condition, since the edited conditions cover 11 (NM, RAND) or 5 (CLK) of the 16 cases.

**claude-haiku-5.5**

| Delivery | Condition | Cases | Retrieval | Grouping | Ordering | Grounding | Attr. gap | ORIG-base on the same cases (same five metrics) |
|---|---|---|---|---|---|---|---|---|
| static | ORIG-base | 16 | 0.802 | 0.679 | 0.970 | 0.682 | 0.085 | - |
| static | ORIG-rerun | 16 | 0.879 | 0.679 | 0.951 | 0.651 | 0.124 | 0.802 / 0.679 / 0.970 / 0.682 / 0.085 |
| static | NM-light | 11 | 0.764 | 0.582 | 0.951 | 0.536 | 0.087 | 0.760 / 0.614 / 0.965 / 0.609 / 0.089 |
| static | NM-heavy | 11 | 0.731 | 0.593 | 0.960 | 0.592 | 0.130 | 0.760 / 0.614 / 0.965 / 0.609 / 0.089 |
| static | RAND-8 | 11 | 0.821 | 0.659 | 0.951 | 0.653 | 0.211 | 0.760 / 0.614 / 0.965 / 0.609 / 0.089 |
| static | CLK-light | 5 | 0.956 | 0.844 | 0.901 | 0.888 | 0.036 | 0.893 / 0.823 / 0.981 / 0.844 / 0.076 |
| static | CLK-heavy | 5 | 0.956 | 0.810 | 0.955 | 0.843 | 0.127 | 0.893 / 0.823 / 0.981 / 0.844 / 0.076 |
| streamed | ORIG-base | 11 | 0.907 | 0.568 | 0.966 | 0.656 | 0.098 | - |
| streamed | NM-heavy | 11 | 0.881 | 0.592 | 0.965 | 0.614 | 0.136 | 0.907 / 0.568 / 0.966 / 0.656 / 0.098 |
| streamed | RAND-8 | 11 | 0.957 | 0.518 | 0.884 | 0.644 | 0.138 | 0.907 / 0.568 / 0.966 / 0.656 / 0.098 |

**claude-sonnet-5.5**

| Delivery | Condition | Cases | Retrieval | Grouping | Ordering | Grounding | Attr. gap | ORIG-base on the same cases (same five metrics) |
|---|---|---|---|---|---|---|---|---|
| static | ORIG-base | 16 | 0.912 | 0.744 | 0.985 | 0.741 | 0.152 | - |
| static | ORIG-rerun | 16 | 0.942 | 0.738 | 0.979 | 0.748 | 0.172 | 0.912 / 0.744 / 0.985 / 0.741 / 0.152 |
| static | NM-light | 11 | 0.874 | 0.670 | 0.993 | 0.659 | 0.276 | 0.880 / 0.671 / 0.991 / 0.654 / 0.220 |
| static | NM-heavy | 11 | 0.818 | 0.624 | 0.949 | 0.611 | 0.321 | 0.880 / 0.671 / 0.991 / 0.654 / 0.220 |
| static | RAND-8 | 11 | 0.840 | 0.655 | 0.996 | 0.623 | 0.274 | 0.880 / 0.671 / 0.991 / 0.654 / 0.220 |
| static | CLK-light | 5 | 0.937 | 0.857 | 0.953 | 0.892 | 0.000 | 0.982 / 0.906 / 0.972 / 0.930 / 0.000 |
| static | CLK-heavy | 5 | 0.964 | 0.902 | 0.914 | 0.912 | 0.022 | 0.982 / 0.906 / 0.972 / 0.930 / 0.000 |
| streamed | ORIG-base | 11 | 0.931 | 0.630 | 0.989 | 0.608 | 0.283 | - |
| streamed | NM-heavy | 11 | 0.914 | 0.592 | 0.989 | 0.602 | 0.307 | 0.931 / 0.630 / 0.989 / 0.608 / 0.283 |
| streamed | RAND-8 | 11 | 0.942 | 0.687 | 0.992 | 0.682 | 0.392 | 0.931 / 0.630 / 0.989 / 0.608 / 0.283 |

These are whole-case averages from one run per condition. They are not the per-targeted-step analysis the handoff describes, and differences of the size of the `ORIG-base` / `ORIG-rerun` gap should not be read as effects. `targeted_edits_summary_claude.csv` has the same numbers; `scripts/summarize_targeted_edit_runs.py` produces both.

Token cost measured from the traces: about $2.66 for Haiku 5.5 and about $54 for Sonnet 5.5 (streamed conditions are roughly four to five times the cost of static ones per case).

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
