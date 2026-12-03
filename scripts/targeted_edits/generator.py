"""Tickets 2.1-2.6 - variant generator.

Takes an original case plus a list of donor cards to insert and writes a
complete benchmark case in the layout of data/mutations/*:

    <out_root>/<COND>/incidents/<slug>.<COND>.input.json
                     /ground_truth/<slug>.<COND>.gt.json
                     /retrieval_docs/<slug>.<COND>.docs.jsonl
                     /retrieval_graphs/<slug>.<COND>.input_graph.json
                     /meta/<slug>.<COND>.{id_map,added_cards}.json

Placement: existing cards keep their order. Each donor goes right after the
nearest earlier raw-tier line that is already in the case (donors that share an
anchor stay in raw order). All cards are then renumbered E0001.. in list order
and every old id in the input and gold chain is remapped. With no donors the
output is identical to the original (the no-op test, 2.6).
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .common import workspace_dir, card_key, case_slug, format_eid, load_json, remap_ids, workspace_relative, write_json
from .donors import DonorPool


@dataclass
class Insertion:
    card: dict[str, Any]          # donor card as it appears in the raw tier
    edit: str                     # LA | SD | RAND
    target_step: str = ""         # gold step id the donor aims at ("" for RAND)
    score: float = 0.0            # ranking score that picked it


def place_and_renumber(
    case_cards: list[dict[str, Any]],
    insertions: list[Insertion],
    pool: DonorPool,
) -> tuple[list[dict[str, Any]], dict[str, str], list[dict[str, Any]]]:
    """Return (new_cards, id_map old->new for original cards, added-card records)."""
    width = max(4, max((len(c["evidence_id"]) - 1 for c in case_cards), default=4))
    case_pos = [pool.position(c) for c in case_cards]

    # anchor index (into case_cards) for each insertion; -1 = before everything
    attached: dict[int, list[Insertion]] = {}
    seen_keys: set[tuple] = {card_key(c) for c in case_cards}
    for ins in insertions:
        key = card_key(ins.card)
        if key in seen_keys:
            raise ValueError(f"donor already present in case: {ins.card.get('evidence_id')}")
        seen_keys.add(key)
        rp = pool.position(ins.card)
        if rp is None:
            raise ValueError("donor is not a raw-tier card")
        anchor, best = -1, -1
        for i, cp in enumerate(case_pos):
            if cp is not None and cp < rp and cp > best:
                anchor, best = i, cp
        attached.setdefault(anchor, []).append(ins)
    for group in attached.values():
        group.sort(key=lambda ins: pool.position(ins.card))

    ordered: list[tuple[str, Any]] = [("ins", ins) for ins in attached.get(-1, [])]
    for i, card in enumerate(case_cards):
        ordered.append(("orig", card))
        ordered.extend(("ins", ins) for ins in attached.get(i, []))

    # Source handles (SRC001..) are derived from the sorted set of origins, so a
    # donor with a new origin string would renumber the handles of existing
    # cards. Pin every card's handle in that case; new origins get new handles.
    from build_reconstruction_benchmark import build_source_handle_map, source_key
    handles = build_source_handle_map(case_cards)
    pin = any(source_key(ins.card) not in handles for ins in insertions)
    if pin:
        for ins in insertions:
            key = source_key(ins.card)
            if key not in handles:
                handles[key] = f"SRC{len(handles) + 1:03d}"

    new_cards, id_map, added = [], {}, []
    for n, (kind, item) in enumerate(ordered, start=1):
        new_id = format_eid(n, width)
        if kind == "orig":
            id_map[item["evidence_id"]] = new_id
            card = copy.deepcopy(item)
        else:
            card = copy.deepcopy(item.card)
            added.append({
                "evidence_id": new_id,
                "edit": item.edit,
                "target_step": item.target_step,
                "score": round(float(item.score), 4),
                "raw_case": pool.raw_case,
                "raw_evidence_id": item.card.get("evidence_id"),
                "raw_position": pool.position(item.card),
                "origin": item.card.get("origin"),
                "line": item.card.get("line"),
                "content": item.card.get("content"),
            })
        card["evidence_id"] = new_id
        if pin:
            card["source_handle"] = card.get("source_handle") or handles[source_key(card)]
        new_cards.append(card)
    return new_cards, id_map, added


def build_variant_objects(
    incident: dict[str, Any],
    gt: dict[str, Any],
    insertions: list[Insertion],
    pool: DonorPool,
    *,
    variant_case_id: str,
    condition: str,
) -> tuple[dict, dict, dict[str, str], list[dict]]:
    cards, id_map, added = place_and_renumber(incident["evidence_cards"], insertions, pool)
    inc = remap_ids({k: v for k, v in incident.items() if k != "evidence_cards"}, id_map)
    inc["evidence_cards"] = cards
    new_gt = remap_ids(copy.deepcopy(gt), id_map)
    if condition != "ORIG":
        for obj in (inc, new_gt):
            original_id = obj.get("benchmark_case_id")
            obj["benchmark_case_id"] = variant_case_id
            obj["incident_id"] = variant_case_id
            obj["targeted_edit_condition"] = condition
            obj["original_benchmark_case_id"] = original_id
    return inc, new_gt, id_map, added


def write_variant(
    out_root: Path,
    condition: str,
    manifest_row: dict[str, Any],
    incident: dict[str, Any],
    gt: dict[str, Any],
    insertions: list[Insertion],
    pool: DonorPool,
    *,
    targets: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write one variant case and return its manifest row."""
    from build_input_graphs import build_one  # benchmark module, on sys.path via common

    orig_case = str(manifest_row["benchmark_case_id"])
    variant_case = f"{orig_case}.{condition}"
    slug = case_slug(variant_case)
    inc, new_gt, id_map, added = build_variant_objects(
        incident, gt, insertions, pool, variant_case_id=variant_case, condition=condition
    )
    base = out_root / condition
    paths = {
        "input": base / "incidents" / f"{slug}.input.json",
        "ground_truth": base / "ground_truth" / f"{slug}.gt.json",
        "retrieval_docs": base / "retrieval_docs" / f"{slug}.docs.jsonl",
        "input_graph": base / "retrieval_graphs" / f"{slug}.input_graph.json",
    }
    for p in paths.values():
        p.parent.mkdir(parents=True, exist_ok=True)
    write_json(paths["input"], inc)
    write_json(paths["ground_truth"], new_gt)
    build_one(paths["input"], paths["input_graph"], docs_path=paths["retrieval_docs"],
              refresh_clues=False, write_normalized_input=False)
    meta = base / "meta"
    write_json(meta / f"{slug}.id_map.json", id_map)
    write_json(meta / f"{slug}.added_cards.json", added)
    if targets is not None:
        write_json(meta / f"{slug}.targets.json", targets)

    row = copy.deepcopy(manifest_row)
    for field, p in paths.items():
        row[field] = workspace_relative(p) if p.resolve().is_relative_to(workspace_dir().resolve()) else str(p)
    n_added = len(added)
    row.update({
        "benchmark_case_id": variant_case,
        "incident_id": variant_case,
        "oracle_prediction": "",
        "n_evidence_cards": len(inc["evidence_cards"]),
        "n_background_cards": int(manifest_row.get("n_background_cards") or 0) + n_added,
        "targeted_edit_condition": condition,
        "original_benchmark_case_id": orig_case,
        "n_added_cards": n_added,
        "id_map": str(meta / f"{slug}.id_map.json"),
        "added_cards": str(meta / f"{slug}.added_cards.json"),
    })
    return row
