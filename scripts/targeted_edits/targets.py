"""Shared target list (EVO-20, EVO-21, EVO-24).

Near-miss copies and the random-logs control must use the same targeted steps,
so the control's count (2 or 8 per targeted step) matches by construction.
This module picks them once and writes ``targeted_edits_out/targets.csv``.

* Near-miss copies (``NM``): steps strictly eligible in both models (not E1 or
  E2) **whose proof cards carry an attack detail that near_miss.RULES can make
  harmless**; every other one in gold order, at most 4 per case, spread across
  the chain. All other eligible steps stay untouched as spillover controls.
* Coarse clocks (``CLK``): a whole-case edit; every step that is OK in both
  models is a target (E4 is checked last, so only those can become E4). A case
  is kept only if rounding can hide a neighbouring pair of its targets
  (``clocks.hideable``); AutoLabel order is carried by shared log files' lines.

    python -m targeted_edits.targets --selected ../targeted_edits_out/selected_cases.csv \
        --eligible ../targeted_edits_out/eligible_steps.csv --out ../targeted_edits_out/targets.csv
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from .common import read_csv, split_ids, write_csv

RESULTS_REPO = Path(__file__).resolve().parents[2]
DEFAULT_TARGETS = RESULTS_REPO / "targeted_edits_out" / "targets.csv"
NM_FRACTION = 0.5
NM_MAX_TARGETS = 4


def _truthy(v: Any) -> bool:
    return v is True or str(v).lower() == "true"


def pick_targets(steps: list[dict[str, Any]], fraction: float = NM_FRACTION,
                 max_targets: int | None = NM_MAX_TARGETS) -> tuple[list, list]:
    """Every other eligible step (gold order), capped and spread over the chain."""
    steps = sorted(steps, key=lambda r: int(r["gold_index"]))
    if not steps:
        return [], []
    stride = max(1, round(1 / fraction)) if fraction > 0 else len(steps) + 1
    targets = [s for i, s in enumerate(steps) if i % stride == 0]
    if max_targets is not None and len(targets) > max_targets:
        idx = [round(i * (len(targets) - 1) / max(1, max_targets - 1)) for i in range(max_targets)]
        targets = [targets[i] for i in sorted(set(idx))]
    controls = [s for s in steps if s not in targets]
    return targets, controls


def distinct_anchors(steps: list[dict[str, Any]], key_of: Callable[[dict[str, Any]], frozenset[str]]) -> list[dict[str, Any]]:
    """Drop a step whose copies would be made from exactly the cards of an earlier
    step (gold order): they would be copies of the same events again. It stays a
    control. (Added Dec 4 while trying mordor-apt29, whose steps share proof;
    the selected cases share none, so their targets are unchanged.)"""
    seen: set[frozenset[str]] = set()
    out = []
    for r in sorted(steps, key=lambda r: int(r["gold_index"])):
        key = key_of(r)
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def build_targets(selected: list[dict[str, str]], eligible: list[dict[str, str]],
                  rewritable: Callable[[str, dict[str, Any]], bool],
                  hideable: Callable[[str, list[str]], bool],
                  anchor_ids: Callable[[str, dict[str, Any]], frozenset[str]] | None = None) -> list[dict[str, Any]]:
    by_case: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in eligible:
        by_case[r["case"]].append(r)
    out: list[dict[str, Any]] = []
    for sel in selected:
        case, edits = sel["case"], set(str(sel.get("edits") or "").split("+"))
        rows = by_case[case]
        labels = lambda r: [v for k, v in r.items() if k.startswith("label_")]  # noqa: E731
        if "NM" in edits:
            elig = [r for r in rows if _truthy(r["sd_eligible_all"])]
            key_of = (lambda r, c=case: anchor_ids(c, r)) if anchor_ids else (lambda r: frozenset(split_ids(r["proof_ids"])))
            targets, _ = pick_targets(distinct_anchors([r for r in elig if rewritable(case, r)], key_of))
            controls = [r for r in elig if r not in targets]
            for role, group in (("target", targets), ("control", controls)):
                out += [_row(case, "NM", role, r) for r in group]
        if "CLK" in edits:
            ok = [r for r in rows if all(v == "OK" for v in labels(r))]
            if ok and hideable(case, [r["step_id"] for r in ok]):
                out += [_row(case, "CLK", "target", r) for r in ok]
    return out


def _row(case: str, edit: str, role: str, r: dict[str, str]) -> dict[str, Any]:
    return {"case": case, "edit": edit, "role": role, "step_id": r["step_id"], "gold_index": int(r["gold_index"]),
            "proof_ids": split_ids(r["proof_ids"]), "attack_step": r["attack_step"]}


def load_targets(path: Path | str = DEFAULT_TARGETS, *, edit: str, case: str | None = None,
                 role: str = "target") -> list[dict[str, str]]:
    return [r for r in read_csv(path) if r["edit"] == edit and r["role"] == role and (case is None or r["case"] == case)]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selected", type=Path, default=RESULTS_REPO / "targeted_edits_out" / "selected_cases.csv")
    ap.add_argument("--eligible", type=Path, default=RESULTS_REPO / "targeted_edits_out" / "eligible_steps.csv")
    ap.add_argument("--out", type=Path, default=DEFAULT_TARGETS)
    ap.add_argument("--benchmark-dir", default=None, help="DiagChain benchmark dir (else $DIAGCHAIN_BENCHMARK)")
    args = ap.parse_args(argv)
    from .common import Manifest, set_benchmark_dir
    from .clocks import hideable
    from .near_miss import anchor_ids, rewritable

    set_benchmark_dir(args.benchmark_dir)
    rows = build_targets(read_csv(args.selected), read_csv(args.eligible), rewritable(Manifest()), hideable(Manifest()),
                         anchor_ids(Manifest()))
    write_csv(args.out, rows)
    count = lambda e, role: sum(r["edit"] == e and r["role"] == role for r in rows)  # noqa: E731
    print(f"near-miss targets={count('NM', 'target')} controls={count('NM', 'control')}, "
          f"clocks targets={count('CLK', 'target')} -> {args.out}")


if __name__ == "__main__":
    main()
