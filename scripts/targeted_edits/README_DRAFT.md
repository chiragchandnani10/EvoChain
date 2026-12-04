# targeted_edits

Builds and checks the Targeted Case Edits conditions on DiagChain cases. Run
from `diagchain_results/scripts/` with `DIAGCHAIN_BENCHMARK` pointing at
`DiagChain/attack_chain_generation/chain_reconstruction_benchmark`.

- labels.py       1.1 step labeler (E1-E4/OK), plus near-miss copy columns for edited cases
- query_log.py    1.3 logged searches
- eligibility.py  1.2 eligible steps and 1.4 case choice
- targets.py      targets.csv: near-miss, coarse-clocks targets and controls
- donors.py       benign donor pool (noisy sibling background / raw tier) with attack-token exclusion
- generator.py    insert, renumber, remap, rebuild docs and graph, checks, manifests
- near_miss.py    NM-light / NM-heavy (EVO-20)
- rand_control.py RAND-2 / RAND-8, lines shown in the case's own format (EVO-21)
- clocks.py       CLK-light / CLK-heavy (EVO-24)
- lookalike.py    look-alike logs, search-only analysis (EVO-19)
- realism.py      record-realism checks for any build, and the similarity check (EVO-22, EVO-28)
- replay.py       replay check of the model-run conditions (EVO-26); x86_64 only for exact numbers
- handoff.py      launchers, expected runs, stream orders, build fingerprint, completion check (EVO-31)

    python -m targeted_edits.generator --cases ../targeted_edits_out/selected_cases.csv \
        --conditions NM-light,NM-heavy,RAND-2,RAND-8,CLK-light,CLK-heavy
    python -m targeted_edits.replay        # -> ../targeted_edits_out/replay_report.csv
    python -m targeted_edits.lookalike     # -> ../targeted_edits_out/lookalike_search_only.csv
    python -m targeted_edits.realism       # -> ../targeted_edits_out/similarity.csv
    python -m targeted_edits.handoff make  # -> ../handoff/ (see handoff/HANDOFF.md)
    python -m pytest -q targeted_edits/tests
