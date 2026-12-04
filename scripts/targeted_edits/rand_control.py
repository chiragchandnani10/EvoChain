"""Random-logs control (EVO-21): RAND-8 and RAND-2.

Inserts real benign lines (see donors.py for the sources) drawn at random, with
no matching on search terms, host or time. The count matches near-miss copies
for the case: 8 (RAND-8, run in 5.4) or 2 (RAND-2, built for 5.4b) per
near-miss targeted step, from the shared targets.csv.

One shuffled order per case (fixed seed), so RAND-2's lines are the first
quarter of RAND-8's: light and heavy differ only in how many lines are added.
"""
from __future__ import annotations

import random
from typing import Any

from .donors import build_pool
from .generator import PLANNERS, AddedCard
from .targets import DEFAULT_TARGETS, load_targets

SEED = 562
PER_TARGET = {"RAND-8": 8, "RAND-2": 2}


def draw(case: str, donors: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    if n > len(donors):
        raise ValueError(f"{case}: needs {n} donor lines, pool has {len(donors)}")
    order = list(range(len(donors)))
    random.Random(f"{SEED}:{case}").shuffle(order)
    return [donors[i] for i in order[:n]]


def plan_rand(case: str, row: dict[str, Any], incident: dict[str, Any], gt: dict[str, Any], *,
              condition: str, context: dict[str, Any]) -> dict[str, Any]:
    if condition not in PER_TARGET:
        raise ValueError(f"unknown random-control condition {condition!r} (known: {sorted(PER_TARGET)})")
    targets = load_targets(context.get("targets") or DEFAULT_TARGETS, edit="NM", case=case)
    if not targets:
        raise ValueError(f"{case}: no near-miss targets, so no matched random control")
    pool = build_pool(context["manifest"], case)
    n = PER_TARGET[condition] * len(targets)
    picked = draw(case, pool.donors, n)
    added = [
        AddedCard(
            card={k: v for k, v in card.items() if k != "evidence_id"},
            edit="RAND",
            provenance={"source_case": pool.source_case, "source_kind": pool.source_kind,
                        "source_evidence_id": card["evidence_id"]},
        )
        for card in picked
    ]
    return {"added": added, "meta": {
        "matched_to": "NM", "per_target": PER_TARGET[condition], "n_targets": len(targets),
        "target_steps": [t["step_id"] for t in targets], "seed": SEED,
        "donor_source": pool.source_case, "donor_source_kind": pool.source_kind,
        "pool_size": len(pool.donors), "pool_rejected": pool.rejected,
    }}


PLANNERS["RAND"] = plan_rand
