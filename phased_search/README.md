# gpt-oss-120b, phased search-only streaming run

All numbers from `runs/gpt-oss-120b_stream_phased_search` (69 cases) with the static baseline from `runs/gpt-oss-120b`. Files: `summary_by_tier.csv`, `summary_by_dataset.csv`, `per_case.csv`, `tables.tex`.

**Final-chain scores, gpt-oss-120b: static DiagChain baseline vs. phased search-only streaming (69 cases, 23 per tier). Streaming: 14 windows released in time order over turns 1--14 with weights 1:2:3 for turns 1--3 / 4--7 / 8--14, at most 32 cards per turn; released cards enter the search index only.**

| Run | Retrieval | Grouping | Ordering | Grounding | Attr. gap ↓ | Turns |
|---|---|---|---|---|---|---|
| static baseline, all | 0.783 | 0.625 | 0.819 | 0.631 | 0.274 | 4.0 |
| phased search-only, all | 0.715 | 0.583 | 0.859 | 0.648 | 0.211 | 14.0 |
| static baseline, clean | 0.921 | 0.678 | 0.884 | 0.775 | 0.190 | 2.8 |
| phased search-only, clean | 0.856 | 0.616 | 0.954 | 0.702 | 0.209 | 12.6 |
| static baseline, noisy | 0.805 | 0.609 | 0.849 | 0.633 | 0.355 | 4.3 |
| phased search-only, noisy | 0.741 | 0.550 | 0.857 | 0.629 | 0.251 | 14.5 |
| static baseline, raw | 0.622 | 0.586 | 0.725 | 0.486 | 0.278 | 5.0 |
| phased search-only, raw | 0.548 | 0.583 | 0.767 | 0.613 | 0.172 | 14.8 |

**Online metrics of the phased search-only run. Detection rate: share of gold steps that ever appear in a working chain. Latency: turns from a step's evidence having fully arrived to the agent first citing it. Slice recall: per-turn recall of the gold steps whose evidence has arrived, averaged over turns. Premature commit: steps committed at a checkpoint submit that the final chain no longer cites. Cards arrived: share of the case's cards released by the final submit.**

| Tier | Detection rate | Latency (turns) | Slice recall | Premature commit | Revision turns | Distinct drafts | Cards arrived |
|---|---|---|---|---|---|---|---|
| all | 0.509 | 1.98 | 0.544 | 0.038 | 0.3 | 5.0 | 0.980 |
| clean | 0.644 | 1.39 | 0.690 | 0.011 | 0.2 | 4.9 | 1.000 |
| noisy | 0.532 | 2.55 | 0.456 | 0.021 | 0.3 | 5.0 | 1.000 |
| raw | 0.351 | 2.02 | 0.484 | 0.072 | 0.4 | 5.1 | 0.939 |

**When gold evidence arrives and how often the agent redrafts: static baseline vs. phased search-only streaming (same definitions as the baseline revision table).**

| Run | Gold seen, 1st search | Gold seen, end | Share from 1st search | Distinct drafts |
|---|---|---|---|---|
| gpt-oss static, clean | 0.78 | 0.83 | 95% | 1.0 |
| gpt-oss static, noisy | 0.55 | 0.61 | 93% | 1.7 |
| gpt-oss static, raw | 0.37 | 0.47 | 74% | 1.3 |
| gpt-oss phased search, clean | 0.12 | 0.80 | 16% | 4.9 |
| gpt-oss phased search, noisy | 0.02 | 0.60 | 4% | 5.0 |
| gpt-oss phased search, raw | 0.06 | 0.46 | 19% | 5.1 |

**Turn usage and termination in the phased search-only run (means per case; termination counts are cases).**

| Tier | Turns | Lookups | Observe | Checkpoints | Final submit | Hit turn 15 | Stall stop |
|---|---|---|---|---|---|---|---|
| all | 14.0 | 10.6 | 0.4 | 1.9 | 46 | 21 | 2 |
| clean | 12.6 | 9.0 | 0.6 | 2.0 | 18 | 3 | 2 |
| noisy | 14.5 | 11.2 | 0.4 | 1.8 | 18 | 5 | 0 |
| raw | 14.8 | 11.4 | 0.3 | 2.0 | 10 | 13 | 0 |

**Phased search-only final scores by source dataset (all tiers), with the static baseline for the same cases in the right block.**

| Dataset | n | Retrieval | Grouping | Ordering | Grounding | Attr. gap ↓ | Ret. (static) | Grp. (static) | Ord. (static) | Grd. (static) | Gap (static) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| autolabel | 39 | 0.830 | 0.604 | 0.962 | 0.607 | 0.201 | 0.753 | 0.651 | 0.847 | 0.498 | 0.224 |
| excytin | 24 | 0.599 | 0.583 | 0.766 | 0.713 | 0.193 | 0.836 | 0.645 | 0.839 | 0.900 | 0.300 |
| mordor-apt29 | 6 | 0.428 | 0.448 | 0.563 | 0.653 | 0.342 | 0.766 | 0.372 | 0.559 | 0.423 | 0.496 |
