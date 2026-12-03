"""Ticket 4.2 - replay check (no LLM, ~seconds).

Re-sends each step's logged queries to ECRAG (top 32) on the original case
and on every variant, and checks the edit did what it was built to do:

  LA pass : proof drops out of the top 32 for >= 50% of the queries that found it,
            AND a precise query (the proof card's own text) still finds it.
  SD pass : for >= 50% of those queries a decoy aimed at the step is in the
            top 32 AND the proof is still there.
  control : non-targeted eligible steps should keep their proof (spillover).
  RAND    : how often random insertions alone push a targeted proof out.

    python -m targeted_edits.replay --out-root data/mutations/targeted_edits_20261203 \
        --out replay_report.csv [--min-frac 0.5]
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from .common import TOP_K, add_benchmark_arg, set_benchmark_dir, Manifest, load_json, resolve_path, write_csv, write_json

FIELDS = [
    "case", "condition", "step_id", "role", "n_queries", "proof_ids", "orig_found",
    "variant_found", "pushed_frac", "decoy_with_proof_frac", "precise_found", "n_inserted", "passed",
]


@lru_cache(maxsize=64)
def _state(input_path: str, docs_path: str, graph_path: str):
    from run_chain_reconstruction_paper_systems import build_state
    return build_state(Path(input_path), Path(docs_path), Path(graph_path))


def state_for(row: dict[str, Any]):
    return _state(*(str(resolve_path(row[k])) for k in ("input", "retrieval_docs", "input_graph")))


def ecrag_ids(st, query: str, top_k: int = TOP_K) -> list[str]:
    """Exactly what PaperRetrievalKernel('ECRAG').query returns as selected ids."""
    from evidence_centric_rag import retrieve_for_step, sort_ids_chronological
    return sort_ids_chronological([e for e, _ in retrieve_for_step(query, st, top_k=top_k, expand=True)], st)


def check_step(
    st_orig, st_var, target: dict[str, Any], orig_proof: list[str], added: list[dict[str, Any]],
    *, condition: str, min_frac: float,
) -> dict[str, Any]:
    proof = set(target["proof_ids"])                 # variant ids
    oproof = set(orig_proof)                         # original ids
    decoys = {a["evidence_id"] for a in added if a["target_step"] == str(target["step_id"])}
    qs = [q["query"] for q in target["queries"]]
    found_orig, pushed, decoy_ok = 0, 0, 0
    for q in qs:
        if not set(ecrag_ids(st_orig, q)) & oproof:
            continue
        found_orig += 1
        got = set(ecrag_ids(st_var, q))
        if not got & proof:
            pushed += 1
        elif got & decoys:
            decoy_ok += 1
    precise = None
    if proof:
        first = sorted(proof)[0]
        text = str(st_var.cards_by_id[first].get("content") or "")
        precise = bool(set(ecrag_ids(st_var, text)) & proof)
    pushed_frac = pushed / found_orig if found_orig else None
    decoy_frac = decoy_ok / found_orig if found_orig else None
    role = target["role"]
    if role == "target" and condition.startswith("LA"):
        passed = pushed_frac is not None and pushed_frac >= min_frac and bool(precise)
    elif role == "target" and condition.startswith("SD"):
        passed = decoy_frac is not None and decoy_frac >= min_frac
    elif role == "control":
        passed = pushed_frac is None or pushed_frac < min_frac      # no spillover
    else:
        passed = ""                                                # RAND probes are descriptive
    return {
        "step_id": target["step_id"], "role": role, "n_queries": len(qs),
        "proof_ids": sorted(proof), "orig_found": found_orig,
        "variant_found": found_orig - pushed, "pushed_frac": _r(pushed_frac),
        "decoy_with_proof_frac": _r(decoy_frac), "precise_found": precise,
        "n_inserted": target.get("n_inserted", 0), "passed": passed,
    }


def _r(x):
    return "" if x is None else round(x, 3)


def replay(out_root: Path, *, min_frac: float = 0.5) -> list[dict[str, Any]]:
    orig = Manifest(out_root / "Original_manifest.json")
    allm = Manifest(out_root / "all_conditions_manifest.json")
    rows = []
    for vrow in allm.rows:
        cond = vrow["targeted_edit_condition"]
        case = vrow["original_benchmark_case_id"]
        targets = load_json(vrow["targets"]) if vrow.get("targets") else []
        if not targets:
            continue
        inv = {new: old for old, new in load_json(vrow["id_map"]).items()}
        added = load_json(vrow["added_cards"])
        st_o, st_v = state_for(orig.row(case)), state_for(vrow)
        for t in targets:
            res = check_step(st_o, st_v, t, [inv[e] for e in t["proof_ids"]], added,
                             condition=cond, min_frac=min_frac)
            rows.append({"case": case, "condition": cond, **res})
    return rows


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    agg: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: {"n": 0, "testable": 0, "passed": 0})
    for r in rows:
        a = agg[(r["condition"], r["role"])]
        a["n"] += 1
        a["testable"] += bool(r["orig_found"])
        a["passed"] += r["passed"] is True
    return {f"{c}/{role}": v for (c, role), v in sorted(agg.items())}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-root", required=True, type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--min-frac", type=float, default=0.5)
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    rows = replay(args.out_root, min_frac=args.min_frac)
    out = args.out or args.out_root / "replay_report.csv"
    write_csv(out, rows, ["case", "condition"] + [f for f in FIELDS if f not in ("case", "condition")])
    summary = summarize(rows)
    write_json(out.with_suffix(".summary.json"), summary)
    for k, v in summary.items():
        print(f"{k:28} {v}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
