#!/usr/bin/env bash
# Run DiagChain MAIN-69 with our agent (Jetstream gpt-oss-120b) using the paper's common ECRAG configuration.
# Usage: ./run_our_agent.sh [extra args, e.g. --case-limit 1 or --resume]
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
  --output-dir work/jetstream_gptoss120b \
  "$@"
