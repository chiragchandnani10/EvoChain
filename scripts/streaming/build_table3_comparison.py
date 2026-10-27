"""Aggregate the paper's headline metrics for one or more agent runs and place them next to Table 3.

Usage: python build_table3_comparison.py --run LABEL=work/dir [--run LABEL=work/dir ...] --out table.csv
Each run directory must contain summary.csv from run_agentic_experiment_matrix.py. Rows with status
ok or ok_cached are used. Output: one row per run and tier (all/clean/noisy/raw) plus the six paper models.
"""
from __future__ import annotations

import argparse
import csv
import statistics
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
PAPER = ROOT / "reproduced_tables/table3_rq1_overall_capability.csv"
METRICS = [
    "retrieval_step_coverage",
    "grouping_bcubed_f1",
    "ordering_pairwise_accuracy",
    "grounding_step_evidence_f1",
    "attribution_gap_rate",
]


def mean_of(rows: list[dict[str, Any]], key: str) -> float | None:
    vals = []
    for row in rows:
        try:
            vals.append(float(row[key]))
        except (KeyError, TypeError, ValueError):
            continue
    return statistics.mean(vals) if vals else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="append", required=True, help="LABEL=run_dir")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    out_rows: list[dict[str, Any]] = []
    for spec in args.run:
        label, _, run_dir = spec.partition("=")
        with open(Path(run_dir) / "summary.csv", newline="", encoding="utf-8") as fh:
            rows = [r for r in csv.DictReader(fh) if r.get("status") in {"ok", "ok_cached"}]
        for tier in ["all", "clean", "noisy", "raw"]:
            subset = rows if tier == "all" else [r for r in rows if r.get("noise_tier") == tier]
            if not subset:
                continue
            row: dict[str, Any] = {"model": label, "tier": tier, "cases": len(subset)}
            for key in METRICS:
                row[f"{key}_mean"] = round(mean_of(subset, key) or 0.0, 4)
            row["turns_used_mean"] = round(mean_of(subset, "turns_used") or 0.0, 4)
            cov = mean_of(subset, "stream_coverage_at_submit")
            row["stream_coverage_at_submit_mean"] = round(cov, 4) if cov is not None else ""
            out_rows.append(row)

    with open(PAPER, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            row = {"model": f"{r['paper_model']} (paper)", "tier": "all", "cases": int(r["cases"])}
            for key in METRICS:
                row[f"{key}_mean"] = round(float(r[key]), 4)
            row["turns_used_mean"] = ""
            row["stream_coverage_at_submit_mean"] = ""
            out_rows.append(row)

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        writer.writeheader()
        writer.writerows(out_rows)
    print(f"WROTE {args.out}")
    for row in out_rows:
        print(
            f"{row['model'][:34]:34s} {row['tier']:5s} n={row['cases']:2d} "
            + " ".join(f"{row[f'{k}_mean']:.3f}" for k in METRICS)
            + (f" turns={row['turns_used_mean']}" if row["turns_used_mean"] != "" else "")
            + (f" cov={row['stream_coverage_at_submit_mean']}" if row["stream_coverage_at_submit_mean"] != "" else "")
        )


if __name__ == "__main__":
    main()
