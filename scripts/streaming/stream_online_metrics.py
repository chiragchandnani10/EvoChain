"""Online (per-turn) metrics for streaming-mode DiagChain runs.

For every case in a run directory this reads the trace (stream_events, per-turn controller
responses) and the gold chain, and computes:

- detection latency per gold step: turns between the first turn at which all of the step's
  supporting cards had arrived and the first turn at which the agent's working chain contained a
  step citing that evidence (matched by largest evidence overlap);
- detection rate: share of gold steps ever detected in a working chain during the run;
- early detections: gold steps detected before all their evidence had arrived (partial evidence);
- revisions: turns on which a previously present working-chain step (by cited-evidence signature)
  disappeared;
- assessment coverage: share of turns with a non-empty current_assessment;
- stream coverage at submit, windows delivered, counts of observe / checkpoint_submit turns.

Usage: python stream_online_metrics.py <run_dir> [--gt-dir DIR] [--out CSV]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DEFAULT_GT_DIR = ROOT / "attack_chain_generation/chain_reconstruction_benchmark/data/ground_truth"


def parse_working_chain(raw: str) -> list[dict[str, Any]] | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.S)
        if not match:
            return None
        try:
            data = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None
    if not isinstance(data, dict):
        return None
    chain = data.get("working_chain")
    if isinstance(chain, dict):
        steps = chain.get("attack_chain")
    else:
        steps = data.get("attack_chain")
    if not isinstance(steps, list):
        return None
    return [s for s in steps if isinstance(s, dict)]


def step_evidence(step: dict[str, Any]) -> set[str]:
    raw = step.get("supporting_evidence") or step.get("evidence") or []
    if isinstance(raw, str):
        raw = [raw]
    return {str(x) for x in raw if str(x).strip()}


def analyze_case(trace: dict[str, Any], gold: dict[str, Any]) -> dict[str, Any]:
    events = trace.get("stream_events") or []
    meta = (trace.get("final_metadata") or {}).get("stream") or {}
    turns = trace.get("turns") or []
    arrival_turn: dict[str, int] = {}
    for event in events:
        for eid in event.get("new_evidence_ids") or []:
            arrival_turn.setdefault(str(eid), int(event["turn"]))

    chains_by_turn: dict[int, list[dict[str, Any]]] = {}
    for record in trace.get("raw_responses") or []:
        if not isinstance(record, dict) or record.get("phase") not in (None, "controller"):
            continue
        turn = record.get("turn")
        if turn is None:
            continue
        chain = parse_working_chain(str(record.get("raw") or ""))
        if chain is not None:
            chains_by_turn[int(turn)] = chain  # the last controller response of a turn wins (json repair)

    gold_steps = sorted(gold.get("attack_chain", []), key=lambda s: int(s.get("order") or 0))
    gold_ev = {str(s.get("step_id")): step_evidence(s) for s in gold_steps}
    max_turn = max([int(t.get("turn") or 0) for t in turns] + [0])

    detected_turn: dict[str, int] = {}
    partial_turn: dict[str, int] = {}
    for turn in sorted(chains_by_turn):
        for pred in chains_by_turn[turn]:
            ev = step_evidence(pred)
            if not ev:
                continue
            best, best_overlap = None, 0
            for gid, gev in gold_ev.items():
                overlap = len(ev & gev)
                if overlap > best_overlap:
                    best, best_overlap = gid, overlap
            if best is None:
                continue
            detected_turn.setdefault(best, turn)
            if ev & gold_ev[best] and not (gold_ev[best] <= set(arrival_turn)):
                partial_turn.setdefault(best, turn)

    latencies: list[int] = []
    early = 0
    available_turn: dict[str, int | None] = {}
    for gid, gev in gold_ev.items():
        present = [arrival_turn[e] for e in gev if e in arrival_turn]
        full = max(present) if present and len(present) == len(gev) else None
        available_turn[gid] = full
        if gid in detected_turn and full is not None:
            lat = detected_turn[gid] - full
            if lat < 0:
                early += 1
                lat = 0
            latencies.append(lat)

    # A step is retracted when no step in the next chain shares any of its cited evidence
    # (growing a step's evidence list is a refinement, not a retraction).
    signatures_prev: list[set[str]] = []
    revisions = 0
    for turn in sorted(chains_by_turn):
        sigs = [step_evidence(p) for p in chains_by_turn[turn] if step_evidence(p)]
        if any(not any(old & new for new in sigs) for old in signatures_prev):
            revisions += 1
        signatures_prev = sigs

    action_types = [str(t.get("action_type") or "") for t in turns]
    assessments = [str(e.get("current_assessment") or "") for e in events]
    detected_final = 0
    final_chain = chains_by_turn.get(max(chains_by_turn)) if chains_by_turn else None
    if final_chain:
        for gid, gev in gold_ev.items():
            if any(step_evidence(p) & gev for p in final_chain):
                detected_final += 1

    # Premature commitment (slide "Direction C"): steps the agent committed to at a checkpoint submit
    # that no step of its final chain still cites (by evidence overlap).
    final_sigs = [step_evidence(p) for p in (final_chain or []) if step_evidence(p)]
    checkpoint_turns = [int(t.get("turn") or 0) for t in turns if t.get("action_type") == "checkpoint_submit"]
    committed = 0
    abandoned = 0
    for turn in checkpoint_turns:
        for pred in chains_by_turn.get(turn, []):
            sig = step_evidence(pred)
            if not sig:
                continue
            committed += 1
            if not any(sig & fs for fs in final_sigs):
                abandoned += 1

    # Per-slice recall: at each turn, the share of gold steps whose evidence had fully arrived that the
    # working chain of that turn already covers (the "answer key per time slice" of the slide).
    slice_recalls: list[float] = []
    for turn in sorted(chains_by_turn):
        arrived_steps = [gid for gid, full in available_turn.items() if full is not None and full <= turn]
        if not arrived_steps:
            continue
        sigs = [step_evidence(p) for p in chains_by_turn[turn] if step_evidence(p)]
        hit = sum(1 for gid in arrived_steps if any(sig & gold_ev[gid] for sig in sigs))
        slice_recalls.append(hit / len(arrived_steps))

    return {
        "gold_steps": len(gold_ev),
        "gold_steps_fully_delivered": sum(1 for v in available_turn.values() if v is not None),
        "detected_steps": len(detected_turn),
        "detection_rate": (len(detected_turn) / len(gold_ev)) if gold_ev else None,
        "detected_in_final_working_chain": detected_final,
        "mean_detection_latency_turns": statistics.mean(latencies) if latencies else None,
        "median_detection_latency_turns": statistics.median(latencies) if latencies else None,
        "max_detection_latency_turns": max(latencies) if latencies else None,
        "early_detections_before_full_evidence": early,
        "revision_turns": revisions,
        "turns_used": max_turn,
        "observe_turns": action_types.count("observe"),
        "checkpoint_submit_turns": action_types.count("checkpoint_submit"),
        "lookup_turns": sum(1 for a in action_types if a in {"query_evidence", "expand_entity", "inspect_evidence", "check_ordering", "support_gate_repair"}),
        "assessment_coverage": (sum(1 for a in assessments if a.strip()) / len(assessments)) if assessments else None,
        "checkpoint_committed_steps": committed,
        "premature_commitments": abandoned,
        "premature_commitment_rate": (abandoned / committed) if committed else None,
        "mean_slice_recall": statistics.mean(slice_recalls) if slice_recalls else None,
        "stream_schedule": meta.get("schedule") or "uniform",
        "stream_visibility": meta.get("visibility") or "push",
        "windows_delivered": meta.get("windows_delivered"),
        "windows_total": meta.get("windows_total"),
        "window_size": meta.get("window_size"),
        "coverage_at_submit": meta.get("coverage_at_submit"),
        "stream_exhausted": meta.get("stream_exhausted"),
        "termination_reason": (trace.get("final_metadata") or {}).get("termination_reason"),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--gt-dir", type=Path, default=DEFAULT_GT_DIR)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    out = args.out or (args.run_dir / "stream_online_metrics.csv")
    rows: list[dict[str, Any]] = []
    for trace_path in sorted(args.run_dir.glob("*.trace.json")):
        case = re.sub(r"\.AGENTIC_.*$", "", trace_path.name.replace(".trace.json", ""))
        gt_path = args.gt_dir / f"{case}.gt.json"
        if not gt_path.exists():
            print(f"skip {case}: no ground truth at {gt_path}")
            continue
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        if not ((trace.get("final_metadata") or {}).get("stream") or {}).get("enabled"):
            print(f"skip {case}: not a streaming trace")
            continue
        gold = json.loads(gt_path.read_text(encoding="utf-8"))
        row = {"case": case, "noise_tier": gold.get("noise_tier"), "dataset": gold.get("dataset"), **analyze_case(trace, gold)}
        rows.append(row)
    if not rows:
        raise SystemExit("no streaming traces found")
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    def mean(key: str, subset: list[dict[str, Any]]) -> float | None:
        vals = [float(r[key]) for r in subset if r.get(key) is not None]
        return statistics.mean(vals) if vals else None

    print(f"WROTE {out} ({len(rows)} cases)")
    for tier in ["all", "clean", "noisy", "raw"]:
        subset = rows if tier == "all" else [r for r in rows if r.get("noise_tier") == tier]
        if not subset:
            continue
        print(
            f"{tier:5s} n={len(subset):2d} detection_rate={mean('detection_rate', subset):.3f} "
            f"mean_latency_turns={mean('mean_detection_latency_turns', subset) or 0:.2f} "
            f"coverage_at_submit={mean('coverage_at_submit', subset):.3f} "
            f"turns={mean('turns_used', subset):.1f} observe={mean('observe_turns', subset):.1f} "
            f"checkpoints={mean('checkpoint_submit_turns', subset):.1f} lookups={mean('lookup_turns', subset):.1f} "
            f"revisions={mean('revision_turns', subset):.1f} "
            f"premature_commit_rate={(mean('premature_commitment_rate', subset) or 0):.3f} "
            f"slice_recall={(mean('mean_slice_recall', subset) or 0):.3f}"
        )


if __name__ == "__main__":
    main()
