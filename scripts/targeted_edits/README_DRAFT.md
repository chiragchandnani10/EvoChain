# targeted_edits (draft from the planning session, Dec 3)

Untested-on-your-runs prototype of tickets 1.1-4.2. Drop this folder into
attack_chain_generation/chain_reconstruction_benchmark/ and run from there.

- labels.py      1.1 step labeler (vendored stage_for_step); also --rq2-step-outcomes for the paper's labels
- query_log.py   1.3 query log (effective_query handles empty_result_fallback)
- eligibility.py 1.2 eligible steps (`steps`) and 1.4 case selection (`select`)
- donors.py      raw-tier donor pool + attack-token exclusion
- generator.py   2.2-2.4 insert, renumber, remap, rebuild docs/graph, manifests
- edits.py       3.1-3.3 look-alike, decoy, random control; builds all conditions
- replay.py      4.2 replay check

Known state: edits.py was mid-change (look-alike feasibility targeting) when
work stopped; check it parses and runs before trusting it. No pytest suite yet (3.6).

Example:
  python -m targeted_edits.labels --run-dir runs/gpt-oss-120b --model gpt-oss-120b \
      --run-dir runs/qwen3.8-27b_nothink --model qwen3.8-27b --out work/te/step_labels.csv
  python -m targeted_edits.query_log --run-dir ... --model ... --out work/te/query_log.csv
  python -m targeted_edits.eligibility steps --labels work/te/step_labels.csv --query-log work/te/query_log.csv --out work/te/eligible_steps.csv
  python -m targeted_edits.eligibility select --eligible work/te/eligible_steps.csv --out work/te/selected_cases.csv
  python -m targeted_edits.edits --selected work/te/selected_cases.csv --eligible work/te/eligible_steps.csv \
      --query-log work/te/query_log.csv --out-root data/mutations/targeted_edits_20261204 --noop
  python -m targeted_edits.replay --out-root data/mutations/targeted_edits_20261204
