"""Replay check (EVO-26): no LLM, seconds per case. Run on x86_64 only.

Re-sends the logged searches (1.3; any tier of the same incident) that find a
step's proof on the unedited case to ECRAG (top 32) on each edited case, and
checks the edit did what it was built to do:

  near-miss  target : a copy aimed at the step is in the top 32 alongside the
                      proof for >= half of those searches (fails if the copies
                      never show up, or push the proof out)
  coarse clocks     : the proof never drops out (only IDs and times changed)
  random control    : no pass or fail; the same numbers are recorded
  non-targeted step : the proof stays for >= half of the searches (no spillover)

Look-alike logs are their own search-only experiment (lookalike.py).

    python -m targeted_edits.replay [--out ../targeted_edits_out/replay_report.csv]
"""
from __future__ import annotations

import argparse
import platform
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from .common import (
    TOP_K, Manifest, add_benchmark_arg, benchmark_dir, load_json, read_csv, resolve_path, set_benchmark_dir,
    sorted_steps, step_evidence_ids, write_csv,
)

CONDITIONS = ["NM-light", "NM-heavy", "RAND-2", "RAND-8", "CLK-light", "CLK-heavy"]
FIELDS = [
    "case", "condition", "step_id", "role", "searches_before", "proof_after", "copy_alongside",
    "copy_without_proof", "same_results", "passed", "platform",
]


@lru_cache(maxsize=64)
def _state(input_path: str, docs_path: str, graph_path: str):
    from run_chain_reconstruction_paper_systems import build_state
    return build_state(Path(input_path), Path(docs_path), Path(graph_path))


def state_for(row: dict[str, Any]):
    return _state(*(str(resolve_path(row[k])) for k in ("input", "retrieval_docs", "input_graph")))


@lru_cache(maxsize=200_000)
def _ids(key: tuple, query: str, top_k: int) -> tuple[str, ...]:
    from evidence_centric_rag import retrieve_for_step, sort_ids_chronological
    st = _state(*key)
    return tuple(sort_ids_chronological([e for e, _ in retrieve_for_step(query, st, top_k=top_k, expand=True)], st))


def ecrag_ids(st, query: str, top_k: int = TOP_K) -> list[str]:
    """Exactly what PaperRetrievalKernel('ECRAG').query returns as selected ids."""
    from evidence_centric_rag import retrieve_for_step, sort_ids_chronological
    return sort_ids_chronological([e for e, _ in retrieve_for_step(query, st, top_k=top_k, expand=True)], st)


def _key(row: dict[str, Any]) -> tuple:
    return tuple(str(resolve_path(row[k])) for k in ("input", "retrieval_docs", "input_graph"))


def step_roles(condition: str, case: str) -> dict[str, str]:
    from .targets import load_targets

    edit = "CLK" if condition.startswith("CLK") else "NM"
    return {t["step_id"]: role for role in ("target", "control") for t in load_targets(edit=edit, case=case, role=role)}


def check_step(condition: str, role: str, searches: list[str], orig_key: tuple, var_key: tuple,
               proof: set[str], new_proof: set[str], copies: set[str], id_map: dict[str, str]) -> dict[str, Any]:
    before = [q for q in searches if set(_ids(orig_key, q, TOP_K)) & proof]
    after = alongside = without = same = 0
    for q in before:
        got = set(_ids(var_key, q, TOP_K))
        has_proof, has_copy = bool(got & new_proof), bool(got & copies)
        after += has_proof
        alongside += has_proof and has_copy
        without += has_copy and not has_proof
        same += {id_map.get(e) for e in _ids(orig_key, q, TOP_K)} == got
    n = len(before)
    if not n:
        passed = ""
    elif condition.startswith("RAND"):
        passed = ""
    elif role == "control":
        passed = after * 2 >= n
    elif condition.startswith("NM"):
        passed = alongside * 2 >= n
    elif condition.startswith("CLK"):
        passed = after == n
    else:
        passed = ""
    return {"searches_before": n, "proof_after": after, "copy_alongside": alongside if copies else "",
            "copy_without_proof": without if copies else "", "same_results": same, "passed": passed}


def replay(out_dir: Path, manifest: Manifest, conditions: list[str] = CONDITIONS) -> list[dict[str, Any]]:
    from .lookalike import logged_searches

    query_log = read_csv(Path(__file__).resolve().parents[2] / "targeted_edits_out" / "query_log.csv")
    rows = []
    for cond in conditions:
        for vrow in load_json(out_dir / f"{cond}_manifest.json")["incidents"]:
            case = vrow["original_benchmark_case_id"]
            meta = load_json(resolve_path(vrow["build_meta"]))
            id_map = meta["id_map"]
            gt = load_json(manifest.path_of(case, "ground_truth"))
            searches = logged_searches(manifest, case, query_log)
            by_step: dict[str, set[str]] = defaultdict(set)
            for a in meta["added"]:
                if a.get("target_step"):
                    by_step[a["target_step"]].add(a["evidence_id"])
            roles = step_roles(cond, case)
            for step in sorted_steps(gt):
                sid = str(step["step_id"])
                if sid not in roles:
                    continue
                proof = step_evidence_ids(step)
                res = check_step(cond, roles[sid], searches, _key(manifest.row(case)), _key(vrow), proof,
                                 {id_map[e] for e in proof}, by_step.get(sid, set()), id_map)
                rows.append({"case": case, "condition": cond, "step_id": sid, "role": roles[sid], **res,
                             "platform": platform.machine()})
    return rows


def summarize(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    agg: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        a = agg[f"{r['condition']}/{r['role']}"]
        a["steps"] += 1
        a["testable"] += bool(r["searches_before"])
        a["passed"] += r["passed"] is True
        a["failed"] += r["passed"] is False
        a["searches"] += r["searches_before"]
        a["proof_after"] += r["proof_after"]
        a["copy_alongside"] += r["copy_alongside"] or 0
    return {k: dict(v) for k, v in sorted(agg.items())}


def main(argv: list[str] | None = None) -> None:
    import json

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", type=Path, default=None, help="built conditions (default <benchmark>/data/mutations/targeted_edits)")
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[2] / "targeted_edits_out" / "replay_report.csv")
    ap.add_argument("--conditions", default=",".join(CONDITIONS))
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    out_dir = args.out_dir or benchmark_dir() / "data" / "mutations" / "targeted_edits"
    rows = replay(out_dir, Manifest(), args.conditions.split(","))
    write_csv(args.out, rows, FIELDS)
    summary = summarize(rows)
    (args.out.with_suffix(".summary.json")).write_text(json.dumps(summary, indent=2))
    for k, v in summary.items():
        print(f"{k:22} {v}")
    print(f"-> {args.out} ({platform.machine()})")


if __name__ == "__main__":
    main()
