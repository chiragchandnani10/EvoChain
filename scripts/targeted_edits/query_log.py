"""Ticket 1.3 - query log.

One row per retrieval the agent made, read from the trace's observations.
The replay check (4.2) re-sends ``effective_query`` to ECRAG on the edited case.

    python -m targeted_edits.query_log --run-dir runs/gpt-oss-120b --model gpt-oss-120b \
        --out work/targeted_edits/query_log.csv

``effective_query`` is the text ECRAG actually ranked: the fallback query when the
first search came back empty (mode ``empty_result_fallback``), else ``query_intent``.
Typed actions (inspect / expand / ordering) are logged but not replayable.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Any

from .common import add_benchmark_arg, set_benchmark_dir, Manifest, as_evidence_ids, load_json, parse_listish, read_csv, resolve_path, write_csv

REPLAYABLE_MODES = {"step_query_evidence_centric_expand_rerank", "empty_result_fallback"}
FIELDS = [
    "model", "case", "noise_tier", "obs_index", "turn", "kernel", "mode", "replayable",
    "first_search_empty", "query_intent", "effective_query", "returned_ids", "n_returned",
]


def rows_from_trace(trace: dict[str, Any], *, model: str, case: str, noise_tier: str = "") -> list[dict[str, Any]]:
    rows = []
    for i, obs in enumerate(trace.get("observations", []) or []):
        if not isinstance(obs, dict):
            continue
        note = parse_listish(obs.get("retrieval_note"))
        note = note if isinstance(note, dict) else {}
        mode = str(note.get("mode") or "")
        intent = str(obs.get("query_intent") or "")
        effective = str(note.get("fallback_query") or intent) if mode == "empty_result_fallback" else intent
        returned = as_evidence_ids(obs.get("selected_evidence_ids") or note.get("selected_evidence_ids"))
        rows.append({
            "model": model,
            "case": case,
            "noise_tier": noise_tier,
            "obs_index": i,
            "turn": obs.get("turn"),
            "kernel": obs.get("kernel") or note.get("kernel"),
            "mode": mode,
            "replayable": mode in REPLAYABLE_MODES and bool(effective.strip()),
            "first_search_empty": mode == "empty_result_fallback",
            "query_intent": intent,
            "effective_query": effective,
            "returned_ids": returned,
            "n_returned": len(returned),
        })
    return rows


def log_run_dir(run_dir: Path, model: str, manifest: Manifest | None = None) -> list[dict[str, Any]]:
    out = []
    for row in read_csv(run_dir / "summary.csv"):
        case = row.get("benchmark_case_id") or row.get("case")
        if manifest is not None and case not in manifest.by_case:
            continue
        path = resolve_path(row.get("trace"), run_dir)
        if path is None:
            continue
        out.extend(rows_from_trace(load_json(path), model=model, case=case, noise_tier=row.get("noise_tier", "")))
    return out


def sanity_report(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts used to check the '48 empty first searches' observation."""
    first = {}
    for r in rows:
        key = (r["model"], r["case"])
        if key not in first:
            first[key] = r
    return {
        "observations": len(rows),
        "replayable": sum(1 for r in rows if r["replayable"]),
        "modes": dict(Counter(r["mode"] for r in rows)),
        "runs": len(first),
        "runs_first_search_empty": sum(1 for r in first.values() if r["first_search_empty"]),
        "first_search_empty_by_model": dict(Counter(k[0] for k, r in first.items() if r["first_search_empty"])),
    }


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run-dir", action="append", required=True, type=Path)
    ap.add_argument("--model", action="append", required=True)
    ap.add_argument("--manifest", default=None, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    manifest = Manifest(args.manifest)
    rows = []
    for run_dir, model in zip(args.run_dir, args.model, strict=True):
        rows.extend(log_run_dir(run_dir, model, manifest))
    write_csv(args.out, rows, FIELDS)
    print(sanity_report(rows))
    print(f"wrote {len(rows)} observations -> {args.out}")


if __name__ == "__main__":
    main()
