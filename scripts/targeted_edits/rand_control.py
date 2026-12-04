"""Random-logs control (EVO-21): RAND-8 and RAND-2.

Inserts real benign lines (see donors.py for the sources) drawn at random, with
no matching on search terms, host or time. The count matches near-miss copies
for the case: 8 (RAND-8, run in 5.4) or 2 (RAND-2, built for 5.4b) per
near-miss targeted step, from the shared targets.csv.

One shuffled order per case (fixed seed), so RAND-2's lines are the first
quarter of RAND-8's: light and heavy differ only in how many lines are added.

Reshaping (decided Dec 3): DiagChain wrote AutoLabel background lines with a
different field set from attack lines (sysdig background has evt.category,
evt.rawres, proc.exepath and lacks container.id and evt.num; packet background
adds frame.time and TCP ports). Unchanged, a model could ignore our random
lines by their fields alone. So each JSON line is shown with a field set that
the case's own cards of that log file use: extra fields are dropped,
``container.id`` is filled with the file's single container, and ``evt.num`` is
placed between its neighbours by line. Every value kept is the donor's own.
Kibana web logs: DiagChain re-wrote background lines as spaced, sorted-key JSON
while attack lines keep Kibana's compact form and key order; where the case's
own lines of a file are compact, a donor line is rewritten compactly with the
case's top-level key order (nested objects keep the donor's order).
A line that cannot be reshaped (it lacks a field the case's format needs) is
not used. Plain-text lines and files the case doesn't have are left as they are.
"""
from __future__ import annotations

import json
import random
import re
from collections import defaultdict
from typing import Any

from .donors import build_pool, origin_file
from .near_miss import _partial_json_fields
from .generator import PLANNERS, AddedCard
from .targets import DEFAULT_TARGETS, load_targets

SEED = 562
PER_TARGET = {"RAND-8": 8, "RAND-2": 2}


FILLABLE = ("container.id", "evt.num")


class Shapes:
    """Field sets, containers and (line, evt.num) points of the case's own cards, per log file."""

    def __init__(self, cards: list[dict[str, Any]]):
        self.keysets: dict[str, set[frozenset]] = defaultdict(set)
        self.containers: dict[str, set[str]] = defaultdict(set)
        self.nums: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.compact_order: dict[str, list[str]] = {}
        for c in cards:
            d = _compact(c["content"])
            if d is not None:
                order = self.compact_order.setdefault(origin_file(c), [])
                order += [k for k in d if k not in order]
        for c in cards:
            d = _json(c["content"])
            if d is None:
                continue
            f = origin_file(c)
            self.keysets[f].add(frozenset(d))
            if "container.id" in d:
                self.containers[f].add(str(d["container.id"]))
            if "evt.num" in d and isinstance(c.get("line"), int):
                self.nums[f].append((c["line"], int(d["evt.num"])))

    def evt_num(self, f: str, line: int, taken: set[int]) -> int | None:
        pts = sorted(self.nums.get(f, []))
        if len(pts) < 2:
            return None
        below = [p for p in pts if p[0] < line][-1:] or pts[:1]
        above = [p for p in pts if p[0] > line][:1] or pts[-1:]
        (l1, n1), (l2, n2) = (below[0], above[0]) if below[0] != above[0] else (pts[-2], pts[-1])
        guess = round(n1 + (line - l1) * (n2 - n1) / (l2 - l1))
        for step in range(0, 10_000):
            for cand in (guess + step, guess - step):
                if cand > 0 and cand not in taken:
                    return cand
        return None


def _json(text: str) -> dict[str, Any] | None:
    if not str(text or "").startswith("{"):
        return None
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return None
    return d if isinstance(d, dict) and json.dumps(d, sort_keys=True) == text else None


_COMPACT_START = re.compile(r'^\{"[^"]+":(?! )')


def _compact(text: str) -> dict[str, Any] | None:
    """Fields, in order, of a compact JSON line as Kibana writes it (no space after
    ':'). DiagChain cut some of these off without a marker, so only the visible
    fields are read."""
    text = str(text or "")
    if not _COMPACT_START.match(text):
        return None
    return _partial_json_fields(text) or None


def recompact(card: dict[str, Any], shapes: Shapes) -> tuple[dict[str, Any], dict[str, Any]] | None:
    order = shapes.compact_order.get(origin_file(card))
    d = _json(card["content"])
    if not order or d is None:
        return None
    from build_reconstruction_benchmark import extract_timestamp

    keys = [k for k in order if k in d] + [k for k in d if k not in order]
    out = dict(card)
    out["content"] = json.dumps({k: d[k] for k in keys}, separators=(",", ":"), ensure_ascii=False)
    out["timestamp"] = extract_timestamp(out["content"])
    return out, {"reshaped": True, "dropped_fields": [], "filled": {}, "recompacted": True}


def reshape(card: dict[str, Any], shapes: Shapes, taken_nums: dict[str, set[int]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The donor shown in the case's own format for its file; None if it can't be."""
    from build_reconstruction_benchmark import extract_timestamp

    r = recompact(card, shapes)
    if r is not None:
        return r
    d = _json(card["content"])
    f = origin_file(card)
    if d is None or f not in shapes.keysets:
        return dict(card), {"reshaped": False}
    if frozenset(d) in shapes.keysets[f]:
        return dict(card), {"reshaped": False}
    # Prefer the case's field set that keeps the most donor fields and needs no other filling.
    best = None
    for ks in sorted(shapes.keysets[f], key=lambda k: (-len(k & set(d)), sorted(k))):
        missing = ks - set(d)
        if missing <= set(FILLABLE):
            best = ks
            break
    if best is None:
        return None
    new = {k: d[k] for k in best if k in d}
    filled: dict[str, Any] = {}
    if "container.id" in best - set(d):
        if len(shapes.containers[f]) != 1:
            return None
        new["container.id"] = filled["container.id"] = next(iter(shapes.containers[f]))
    if "evt.num" in best - set(d):
        if not isinstance(card.get("line"), int):
            return None
        n = shapes.evt_num(f, card["line"], taken_nums[f])
        if n is None:
            return None
        new["evt.num"] = filled["evt.num"] = n
        taken_nums[f].add(n)
    out = dict(card)
    out["content"] = json.dumps(new, sort_keys=True)
    out["timestamp"] = extract_timestamp(out["content"])
    return out, {"reshaped": True, "dropped_fields": sorted(set(d) - best), "filled": filled}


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
    # Reshape the whole pool in its seeded order (independent of n), so RAND-2's
    # lines stay the first quarter of RAND-8's.
    shapes = Shapes(incident["evidence_cards"])
    taken = defaultdict(set)
    for c in incident["evidence_cards"]:
        d = _json(c["content"])
        if d and "evt.num" in d:
            taken[origin_file(c)].add(int(d["evt.num"]))
    usable, unusable = [], 0
    for card in draw(case, pool.donors, len(pool.donors)):
        r = reshape(card, shapes, taken)
        if r is None:
            unusable += 1
            continue
        usable.append(r)
        if len(usable) == n:
            break
    if len(usable) < n:
        raise ValueError(f"{case}: needs {n} donor lines that fit the case's format, found {len(usable)}")
    added = [
        AddedCard(
            card={k: v for k, v in card.items() if k not in ("evidence_id", "extracted_clues")},
            edit="RAND",
            provenance={"source_case": pool.source_case, "source_kind": pool.source_kind,
                        "source_evidence_id": card["evidence_id"], **shape},
        )
        for card, shape in usable
    ]
    return {"added": added, "meta": {
        "matched_to": "NM", "per_target": PER_TARGET[condition], "n_targets": len(targets),
        "target_steps": [t["step_id"] for t in targets], "seed": SEED,
        "donor_source": pool.source_case, "donor_source_kind": pool.source_kind,
        "pool_size": len(pool.donors), "pool_rejected": pool.rejected,
        "skipped_cannot_reshape": unusable, "n_reshaped": sum(a.provenance["reshaped"] for a in added),
    }}


PLANNERS["RAND"] = plan_rand
