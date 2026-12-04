#!/usr/bin/env python3
"""Where do inserted cards land in streaming mode? (O3; EVO-20 streaming runs)

For each edited case, builds the streaming delivery order (stream_order.py, with
the edited case's answer key, as the runner does) and the phased release
windows (14 windows, weights 1/2/3, cap 32: run_stream_phased_gptoss.sh), and
reports for every near-miss copy the window of the copy and of the proof card
it was made from. A copy is only a fair rule-out in streaming if the model gets
it around the same time as the real card.

Also checks the edit doesn't reorder the original cards among themselves.

    python streaming/stream_edits.py [--conditions NM-light,NM-heavy,RAND-8] [--out ../targeted_edits_out/stream_edits.csv]
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stream_order import build_stream_order  # noqa: E402

PHASES, WEIGHTS, CAP = "3,4,7", "1,2,3", 32
FIELDS = ["condition", "case", "evidence_id", "target_step", "anchor_id", "position", "anchor_position",
          "window", "anchor_window", "window_gap", "other_step_cards_between", "delivered", "anchor_delivered"]


def plan_stream_windows(n: int, *, cap: int = CAP, phases: str = PHASES, weights: str = WEIGHTS) -> list[int]:
    """Vendored from diagchain_streaming_mode.patch (phased schedule)."""
    cap = max(1, int(cap))
    if n <= 0:
        return []
    counts = [int(x) for x in phases.split(",")]
    wts = [float(x) for x in weights.split(",")]
    per_window = [w for c, w in zip(counts, wts) for _ in range(c)]
    total = len(per_window)
    if n <= total:
        return [1] * n
    tw = sum(per_window)
    targets = [n * w / tw for w in per_window]
    sizes = [min(cap, max(1, math.floor(t))) for t in targets]
    while sum(sizes) > n:
        i = max(range(total), key=lambda k: (sizes[k], k))
        sizes[i] -= 1
    left = n - sum(sizes)
    while left > 0:
        open_w = [i for i in range(total) if sizes[i] < cap]
        if not open_w:
            break
        i = max(open_w, key=lambda k: (targets[k] - sizes[k], k))
        sizes[i] += 1
        left -= 1
    return sizes


def windows_for(order: list[str]) -> dict[str, int | None]:
    """Window index of each card (None: past the cap, never delivered)."""
    out: dict[str, int | None] = {e: None for e in order}
    pos = 0
    for w, size in enumerate(plan_stream_windows(len(order))):
        for e in order[pos:pos + size]:
            out[e] = w
        pos += size
    return out


def _load(root: Path, rel: str) -> Any:
    p = Path(rel)
    return json.loads((p if p.is_absolute() else root / p).read_text(encoding="utf-8"))


def check_case(root: Path, vrow: dict[str, Any], orig_row: dict[str, Any]) -> tuple[list[dict], dict[str, Any]]:
    inc, gt = _load(root, vrow["input"]), _load(root, vrow["ground_truth"])
    meta = _load(root, vrow["build_meta"])
    id_map = meta["id_map"]
    order = build_stream_order(inc, gt)["order"]
    pos = {e: i for i, e in enumerate(order)}
    win = windows_for(order)
    step_of: dict[str, set[str]] = {}
    for st in gt.get("attack_chain", []):
        for e in st.get("supporting_evidence", []) or []:
            step_of.setdefault(str(e), set()).add(str(st.get("step_id")))
    rows = []
    for a in meta["added"]:
        anchor = a.get("provenance", {}).get("anchor_evidence_id")
        aid = id_map.get(anchor) if anchor else None
        e = a["evidence_id"]
        gap = (win[e] - win[aid]) if aid and win[e] is not None and win[aid] is not None else ""
        between = ""
        if aid:
            lo, hi = sorted((pos[e], pos[aid]))
            between = sum(1 for x in order[lo + 1:hi] if step_of.get(x) and a.get("target_step") not in step_of[x])
        rows.append({"condition": vrow["targeted_edit_condition"], "case": vrow["original_benchmark_case_id"],
                     "evidence_id": e, "target_step": a.get("target_step", ""), "anchor_id": aid or "",
                     "position": pos[e], "anchor_position": pos.get(aid, "") if aid else "",
                     "window": win[e], "anchor_window": win.get(aid, "") if aid else "", "window_gap": gap, "other_step_cards_between": between,
                     "delivered": win[e] is not None, "anchor_delivered": (win[aid] is not None) if aid else ""})
    # original cards keep their relative order?
    o_inc, o_gt = _load(root, orig_row["input"]), _load(root, orig_row["ground_truth"])
    o_order = [id_map[e] for e in build_stream_order(o_inc, o_gt)["order"]]
    kept = [e for e in order if e in set(o_order)]
    case = {"condition": vrow["targeted_edit_condition"], "case": vrow["original_benchmark_case_id"],
            "n_cards": len(order), "original_order_kept": kept == o_order,
            "undelivered": sum(w is None for w in win.values())}
    return rows, case


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--benchmark-dir", type=Path, default=Path(os.environ.get("DIAGCHAIN_BENCHMARK", ".")))
    ap.add_argument("--conditions", default="NM-light,NM-heavy,RAND-2,RAND-8")
    ap.add_argument("--out", type=Path, default=HERE.parents[1] / "targeted_edits_out" / "stream_edits.csv")
    args = ap.parse_args(argv)
    bench = args.benchmark_dir.resolve()
    root = bench.parents[1]  # manifest paths are relative to the DiagChain checkout
    edits = bench / "data" / "mutations" / "targeted_edits"
    main_rows = {r["benchmark_case_id"]: r for r in _load(bench, "data/main_experiment_manifest.json")["incidents"]}
    all_rows, cases = [], []
    for cond in args.conditions.split(","):
        for vrow in _load(edits, f"{cond}_manifest.json")["incidents"]:
            rows, case = check_case(root, vrow, main_rows[vrow["original_benchmark_case_id"]])
            all_rows += rows
            cases.append(case)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(all_rows)
    for cond in args.conditions.split(","):
        rs = [r for r in all_rows if r["condition"] == cond]
        gaps = Counter(r["window_gap"] for r in rs if r["window_gap"] != "")
        btw = [r["other_step_cards_between"] for r in rs if r["other_step_cards_between"] != ""]
        cs = [c for c in cases if c["condition"] == cond]
        print(f"{cond}: {len(rs)} added, window gap to source card {dict(sorted(gaps.items()))}, "
              f"undelivered added {sum(not r['delivered'] for r in rs)}, "
              f"copies with another step's card between them and their source {sum(b > 0 for b in btw)}/{len(btw)}, "
              f"cases keeping original order {sum(c['original_order_kept'] for c in cs)}/{len(cs)}")
    print(f"-> {args.out}")


if __name__ == "__main__":
    main()
