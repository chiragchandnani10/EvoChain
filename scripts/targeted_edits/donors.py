"""Donor pool: real, harmless records taken from the same incident's raw tier.

Every inserted card is a real log line that the clean / noisy case left out.
Nothing is synthesized, so inserted cards look exactly like the incident's own
logs. A donor is rejected when it
  * is already in the case (same origin, line and content),
  * is cited by the gold chain of any tier of the incident,
  * (optional, off by default) comes from a log file / table the case does not
    already contain - excytin clean/noisy cases have no same-table donors left, or
  * contains a rare token that also appears in the case's gold proof cards
    (payloads, attacker file names, one-off URLs). Rare = present in at most
    ``rare_df`` raw cards. This keeps unlabeled attack activity out.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .common import Manifest, card_key, load_json, resolve_path, sorted_steps, step_evidence_ids

_TOKEN_RE = re.compile(r"[A-Za-z0-9_./\-]{4,}")
_HAS_ALPHA = re.compile(r"[A-Za-z]")
# Tokens that are rare by construction and say nothing about the attack.
_BORING = re.compile(r"^(\d[\d:.\-T]*Z?|[0-9a-f]{8,}|0x[0-9a-f]+)$", re.IGNORECASE)


def origin_file(card: dict[str, Any]) -> str:
    """Log file a card came from (drops per-record suffixes like '#node=36')."""
    return str(card.get("origin") or "").split("#", 1)[0]


def content_tokens(text: str) -> set[str]:
    return {t.lower().strip("./-") for t in _TOKEN_RE.findall(text or "") if _HAS_ALPHA.search(t)}


@dataclass
class DonorPool:
    case: str
    source_incident_id: str
    raw_case: str
    raw_cards: list[dict[str, Any]]                 # raw tier in raw order
    raw_pos: dict[tuple, int]                       # card_key -> raw position
    donors: list[dict[str, Any]]                    # accepted donor cards (raw order)
    rejected: dict[str, int] = field(default_factory=dict)
    attack_tokens: set[str] = field(default_factory=set)

    def position(self, card: dict[str, Any]) -> int | None:
        return self.raw_pos.get(card_key(card))


def gold_keys_for_incident(manifest: Manifest, source_incident_id: str) -> set[tuple]:
    """card_keys of every gold-cited card in any tier of the incident."""
    keys: set[tuple] = set()
    for row in manifest.rows:
        if row.get("source_incident_id") != source_incident_id:
            continue
        inc = load_json(resolve_path(row["input"]))
        gt = load_json(resolve_path(row["ground_truth"]))
        cards = {c["evidence_id"]: c for c in inc.get("evidence_cards", [])}
        proof = set()
        for step in sorted_steps(gt):
            proof |= step_evidence_ids(step)
        for edge in gt.get("causal_edges", []) or []:
            if isinstance(edge, dict):
                proof |= step_evidence_ids(edge)
        keys |= {card_key(cards[e]) for e in proof if e in cards}
    return keys


def attack_tokens(gold_cards: list[dict[str, Any]], raw_cards: list[dict[str, Any]], *, rare_df: int) -> set[str]:
    df: dict[str, int] = {}
    for card in raw_cards:
        for tok in content_tokens(str(card.get("content") or "")):
            df[tok] = df.get(tok, 0) + 1
    toks = set()
    for card in gold_cards:
        for tok in content_tokens(str(card.get("content") or "")):
            if df.get(tok, 0) <= rare_df and not _BORING.match(tok):
                toks.add(tok)
    return toks


def build_pool(
    manifest: Manifest,
    case: str,
    incident: dict[str, Any],
    gt: dict[str, Any],
    *,
    rare_df: int | None = None,
    same_origin_only: bool = False,
) -> DonorPool:
    row = manifest.row(case)
    if row.get("noise_tier") == "raw":
        raise ValueError(f"{case}: raw-tier cases have no donors (every raw line is already in the case)")
    src = str(row.get("source_incident_id"))
    raw_row = manifest.tier_row(src, "raw")
    if raw_row is None:
        raise ValueError(f"{case}: no raw tier for {src}")
    raw_cards = load_json(resolve_path(raw_row["input"]))["evidence_cards"]
    raw_pos = {card_key(c): i for i, c in enumerate(raw_cards)}

    case_cards = incident["evidence_cards"]
    case_keys = {card_key(c) for c in case_cards}
    by_id = {c["evidence_id"]: c for c in case_cards}
    proof_ids = set().union(*[step_evidence_ids(s) for s in sorted_steps(gt)]) if sorted_steps(gt) else set()
    gold_cards = [by_id[e] for e in proof_ids if e in by_id]
    if rare_df is None:
        rare_df = max(2, len(raw_cards) // 100)
    toks = attack_tokens(gold_cards, raw_cards, rare_df=rare_df)
    gold_keys = gold_keys_for_incident(manifest, src)

    case_origins = {origin_file(c) for c in case_cards}
    donors, rejected = [], {"in_case": 0, "gold_any_tier": 0, "attack_token": 0, "other_origin": 0}
    for card in raw_cards:
        key = card_key(card)
        if key in case_keys:
            rejected["in_case"] += 1
        elif key in gold_keys:
            rejected["gold_any_tier"] += 1
        elif same_origin_only and origin_file(card) not in case_origins:
            rejected["other_origin"] += 1
        elif content_tokens(str(card.get("content") or "")) & toks:
            rejected["attack_token"] += 1
        else:
            donors.append(card)
    return DonorPool(case, src, str(raw_row["benchmark_case_id"]), raw_cards, raw_pos, donors, rejected, toks)
