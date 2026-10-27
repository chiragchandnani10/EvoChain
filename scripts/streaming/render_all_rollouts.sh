#!/usr/bin/env bash
# Render a markdown rollout for every completed case in a run directory.
# Usage: ./render_all_rollouts.sh [run_dir]   (default: work/jetstream_gptoss120b)
set -euo pipefail
cd "$(dirname "$0")"
RUN=${1:-work/jetstream_gptoss120b}
D=attack_chain_generation/chain_reconstruction_benchmark/data
for tr in "$RUN"/*.trace.json; do
  P=${tr%.trace.json}; case=$(basename "$P" | sed "s/\.AGENTIC_.*//")
  .venv/bin/python render_rollout.py "$P" "$D/ground_truth/$case.gt.json" "$RUN/$case.rollout.md" "$D/incidents/$case.input.json" >/dev/null
  echo "rendered $RUN/$case.rollout.md"
done
