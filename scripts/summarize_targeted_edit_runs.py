#!/usr/bin/env python3
"""Case-macro means of the paper's headline metrics for the Targeted Case Edits runs.

Reads `runs/<model>_edit_<condition>/summary.csv` (static) and
`runs/<model>_stream_phased_search_edit_<condition>/summary.csv` (streamed), which the
DiagChain runner writes, and averages the five headline metrics over the cases of each
condition. Each edited condition also gets the mean of the same model's ORIG-base on
the same cases (`base_*` columns), because the edited conditions cover a subset of the
16 original cases (11 for NM/RAND, 5 for CLK).

This is a whole-case first look. It is not the per-targeted-step analysis described in
handoff/HANDOFF.md on the nalin/targeted-edits branch.

Usage (from the repo root):
    python scripts/summarize_targeted_edit_runs.py \
        --models claude-haiku-5.5 claude-sonnet-5.5 \
        --out targeted_edits_summary_claude.csv
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

METRICS = [
    ("retrieval", "retrieval_step_coverage"),
    ("grouping", "grouping_bcubed_f1"),
    ("ordering", "ordering_pairwise_accuracy"),
    ("grounding", "grounding_step_evidence_f1"),
    ("attr_gap", "attribution_gap_rate"),
]
CONDITIONS = ["ORIG-base", "ORIG-rerun", "NM-light", "NM-heavy", "RAND-2", "RAND-8", "CLK-light", "CLK-heavy"]
DELIVERY = [("static", "_edit_"), ("streamed", "_stream_phased_search_edit_")]


def case_key(row: dict[str, str]) -> str:
    """Case id without the condition and system suffixes, so edited cases match their originals."""
    parts = row["case"].split(".")
    return ".".join(parts[:2]) if parts[0].startswith("excytin") else parts[0]


def mean(rows: list[dict[str, str]], column: str) -> float | None:
    values = [float(r[column]) for r in rows if r.get(column) not in ("", "None", None)]
    return sum(values) / len(values) if values else None


def load(path: Path) -> list[dict[str, str]]:
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))


def summarize(runs_root: Path, models: list[str]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for model in models:
        for delivery, infix in DELIVERY:
            base_path = runs_root / f"{model}{infix}ORIG-base" / "summary.csv"
            base = {case_key(r): r for r in load(base_path)} if base_path.exists() else {}
            for cond in CONDITIONS:
                path = runs_root / f"{model}{infix}{cond}" / "summary.csv"
                if not path.exists():
                    continue
                rows = load(path)
                same = [base[case_key(r)] for r in rows if case_key(r) in base]
                rec: dict[str, object] = {
                    "model": model,
                    "delivery": delivery,
                    "condition": cond,
                    "n_cases": len(rows),
                    "n_ok": sum(r["status"].startswith("ok") for r in rows),
                }
                for short, col in METRICS:
                    rec[short] = mean(rows, col)
                rec["base_n_cases"] = len(same)
                for short, col in METRICS:
                    rec[f"base_{short}"] = mean(same, col)
                out.append(rec)
    return out


def fmt(v: object) -> str:
    return f"{v:.3f}" if isinstance(v, float) else ("" if v is None else str(v))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs-root", type=Path, default=Path("runs"))
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    recs = summarize(args.runs_root, args.models)
    if not recs:
        raise SystemExit("no runs found")
    with args.out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(recs[0]))
        w.writeheader()
        for r in recs:
            w.writerow({k: fmt(v) for k, v in r.items()})

    shorts = [s for s, _ in METRICS]
    for model in args.models:
        print(f"\n**{model}**\n")
        print("| Delivery | Condition | Cases | Retrieval | Grouping | Ordering | Grounding | Attr. gap | ORIG-base on the same cases (same five metrics) |")
        print("|---|---|---|---|---|---|---|---|---|")
        for r in recs:
            if r["model"] != model:
                continue
            same = " / ".join(fmt(r[f"base_{s}"]) for s in shorts) if r["condition"] != "ORIG-base" else "-"
            print(f"| {r['delivery']} | {r['condition']} | {r['n_cases']} | " + " | ".join(fmt(r[s]) for s in shorts) + f" | {same} |")


if __name__ == "__main__":
    main()
