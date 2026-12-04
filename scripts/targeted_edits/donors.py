"""Benign donor pool (Dec 3 design; ReportWriting 2.2, 2.3; EVO-21, EVO-19).

Donors are real, unmodified log lines that the case left out, taken from a
benign source:

* **clean case** -> its **noisy sibling's background**. DiagChain sampled those
  lines 40-700 lines outside the attack span ("mostly benign distractors").
* **noisy case** (only excytin-incident-55.alert-evidence here) -> its raw tier.
  For ExCyTIn the raw lines not in the case come from other tables (email,
  logon, cloud-app events).
* Never the AutoLabel raw tier: it is the attack window and may contain
  unlabeled attack activity.

A line is rejected when it is already in the case, is cited by the answer key of
any tier of the incident, sits inside the attack span of its log file (between
the first and last proof line of that file, in any tier), or contains a rare token
that also appears in the case's proof cards (payloads, attacker file names).
"""
from __future__ import annotations

import re
from collections import defaultdict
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
    source_case: str                         # benchmark case the donors come from
    source_kind: str                         # "noisy_sibling_background" | "raw_tier"
    donors: list[dict[str, Any]]             # accepted donors, in the source's card order
    rejected: dict[str, int] = field(default_factory=dict)
    attack_tokens: set[str] = field(default_factory=set)


def _incident_rows(manifest: Manifest, source_incident_id: str) -> list[dict[str, Any]]:
    return [r for r in manifest.rows if r.get("source_incident_id") == source_incident_id]


def _proof_cards(row: dict[str, Any]) -> list[dict[str, Any]]:
    inc = load_json(resolve_path(row["input"]))
    gt = load_json(resolve_path(row["ground_truth"]))
    by_id = {c["evidence_id"]: c for c in inc.get("evidence_cards", [])}
    ids: set[str] = set()
    for step in sorted_steps(gt):
        ids |= step_evidence_ids(step)
    for edge in gt.get("causal_edges", []) or []:
        if isinstance(edge, dict):
            ids |= step_evidence_ids(edge)
    return [by_id[e] for e in sorted(ids) if e in by_id]


def gold_keys_for_incident(manifest: Manifest, source_incident_id: str) -> set[tuple]:
    """card_keys of every answer-key card in any tier of the incident."""
    return {card_key(c) for row in _incident_rows(manifest, source_incident_id) for c in _proof_cards(row)}


def attack_spans(manifest: Manifest, source_incident_id: str) -> dict[str, tuple[int, int]]:
    """Per log file: (first, last) line cited by any tier's answer key."""
    lines: dict[str, list[int]] = defaultdict(list)
    for row in _incident_rows(manifest, source_incident_id):
        for c in _proof_cards(row):
            if isinstance(c.get("line"), int):
                lines[str(c.get("origin"))].append(c["line"])
    return {o: (min(v), max(v)) for o, v in lines.items()}


def attack_tokens(gold_cards: list[dict[str, Any]], reference_cards: list[dict[str, Any]], *, rare_df: int) -> set[str]:
    df: dict[str, int] = {}
    for card in reference_cards:
        for tok in content_tokens(str(card.get("content") or "")):
            df[tok] = df.get(tok, 0) + 1
    toks = set()
    for card in gold_cards:
        for tok in content_tokens(str(card.get("content") or "")):
            if df.get(tok, 0) <= rare_df and not _BORING.match(tok):
                toks.add(tok)
    return toks


def donor_source(manifest: Manifest, case: str) -> tuple[dict[str, Any], str]:
    row = manifest.row(case)
    src, tier = str(row.get("source_incident_id")), row.get("noise_tier")
    if tier == "clean":
        sib = manifest.tier_row(src, "noisy")
        if sib is None:
            raise ValueError(f"{case}: no noisy sibling")
        return sib, "noisy_sibling_background"
    if tier == "noisy":
        if row.get("dataset") == "autolabel":
            raise ValueError(f"{case}: AutoLabel noisy cases have no benign source (raw tier is the attack window)")
        raw = manifest.tier_row(src, "raw")
        if raw is None:
            raise ValueError(f"{case}: no raw tier")
        return raw, "raw_tier"
    raise ValueError(f"{case}: {tier} cases can't take donors")


def reject_reason(card: dict[str, Any], case_keys: set, gold_keys: set, spans: dict[str, tuple[int, int]],
                  toks: set[str]) -> str | None:
    """Why a source line can't be a donor (None if it can)."""
    key = card_key(card)
    span = spans.get(str(card.get("origin")))
    if key in case_keys:
        return "in_case"
    if key in gold_keys:
        return "gold_any_tier"
    if span and isinstance(card.get("line"), int) and span[0] <= card["line"] <= span[1]:
        return "inside_attack_span"
    if content_tokens(str(card.get("content") or "")) & toks:
        return "attack_token"
    return None


def build_pool(manifest: Manifest, case: str, *, rare_df: int | None = None) -> DonorPool:
    row = manifest.row(case)
    src = str(row.get("source_incident_id"))
    source_row, kind = donor_source(manifest, case)
    source_cards = load_json(resolve_path(source_row["input"]))["evidence_cards"]
    case_cards = load_json(resolve_path(row["input"]))["evidence_cards"]
    case_keys = {card_key(c) for c in case_cards}
    gold_keys = gold_keys_for_incident(manifest, src)
    spans = attack_spans(manifest, src)
    reference = source_cards + case_cards
    if rare_df is None:
        rare_df = max(2, len(reference) // 100)
    toks = attack_tokens(_proof_cards(row), reference, rare_df=rare_df)

    donors: list[dict[str, Any]] = []
    rejected = {"in_case": 0, "gold_any_tier": 0, "inside_attack_span": 0, "attack_token": 0}
    for card in source_cards:
        why = reject_reason(card, case_keys, gold_keys, spans, toks)
        if why:
            rejected[why] += 1
        else:
            donors.append(card)
    return DonorPool(case, str(source_row["benchmark_case_id"]), kind, donors, rejected, toks)
