#!/usr/bin/env bash
# DiagChain MAIN-69 in STREAMING delivery mode, PHASED schedule, SEARCH-ONLY visibility (the strict
# "Direction C" variant): cards enter the time-gated search index in time order over 14 windows
# (turns 1-3 weight 1, 4-7 weight 2, 8-14 weight 3, at most 32 per turn) but are never shown to the
# agent; it only sees what its own typed ECRAG lookups return. Jetstream gpt-oss-120b, paper settings.
# Usage: ./run_stream_phased_search_gptoss.sh [extra args, e.g. --case-limit 1, --noise-tier clean, --resume]
set -euo pipefail
cd "$(dirname "$0")"
B=attack_chain_generation/chain_reconstruction_benchmark
exec .venv/bin/python $B/run_agentic_experiment_matrix.py \
  --manifest $B/data/main_experiment_manifest.json \
  --retrieval-kernels ECRAG \
  --working-memory-modes structured_attack_chain \
  --agent-methods reflection \
  --action-mode typed \
  --investigation-memory \
  --support-audit \
  --grounding-check \
  --planner llm \
  --provider openai \
  --model gpt-oss-120b \
  --prompt-profile visible_anchor \
  --max-turns 15 \
  --top-k-per-query 32 \
  --temperature 0 \
  --stream --stream-schedule phased --stream-phases 3,4,7 --stream-phase-weights 1,2,3 --stream-window-cap 32 \
  --stream-visibility search \
  --output-dir work/stream_phased_search_jetstream_gptoss120b \
  "$@"
