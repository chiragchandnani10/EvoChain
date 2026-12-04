"""Coarse clocks (EVO-24): CLK-light (1 minute) and CLK-heavy (10 minutes).

Every time in a case is rounded down (floored) to the clock's resolution: the
card's ``timestamp`` field and every time inside the card text (ISO times,
including the lower-case ``2024-06-26t15:49:15.786z`` form in alert process
entities; Apache ``[06/Jan/2025:17:21:00 +0000]``; sysdig ``evt.time``; tshark
``frame.time_epoch``). Formats keep their width: seconds become ``00`` and
fractions become zeros. The generator then renumbers the cards with DiagChain's
rounded time, and the answer key is remapped. Ties are broken by a fixed-seed
hash of the card, **not** DiagChain's (origin, line): for ExCyTIn the origin
(alert node id) mostly follows true time, so DiagChain's tie-break let the card
IDs give the order away (decided Dec 3; 14-15 of 32 neighbouring target pairs).

What it cannot hide: the model also sees each card's ``line``, so order inside
one log file stays visible. Coarse clocks hides order across sources (and
between ExCyTIn alerts, which each have their own origin and no line). The
build meta counts, for the target steps, how many neighbouring step pairs lose
their order.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from typing import Any, Callable

from .common import split_ids
from .generator import PLANNERS
from .targets import DEFAULT_TARGETS, load_targets

MINUTES = {"CLK-light": 1, "CLK-heavy": 10}
SEED = 562


def tie_break_key(card: dict[str, Any]) -> tuple[str, str]:
    """Rounded time first; ties in a fixed order that says nothing about true time."""
    h = hashlib.sha256(f"{SEED}|{card.get('origin')}|{card.get('line')}|{card.get('content')}".encode()).hexdigest()
    return str(card.get("timestamp") or ""), h

_ISO = re.compile(r"(\d{4}-\d\d-\d\d)([ Tt])(\d\d):(\d\d):(\d\d)(?:([.,])(\d+))?")
_APACHE = re.compile(r"(\d\d/\w{3}/\d{4}):(\d\d):(\d\d):(\d\d)")
_CLOCK = re.compile(r'("evt\.time": ")(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(")')
_EPOCH_FIELD = re.compile(r'("frame\.time_epoch": ")(\d+)(?:\.(\d+))?(")')
_EPOCH = re.compile(r"^(\d{9,10})(?:\.(\d+))?$")
# Anything that still looks like a time; used by the checks.
LEFTOVER = re.compile(r"(?<![\d.])(\d\d):(\d\d):(\d\d)(?:[.,](\d+))?")


def leftover_times(text: str, minutes: int) -> list[str]:
    """Times in text that are not on the clock's resolution."""
    bad = [m.group(0) for m in LEFTOVER.finditer(text or "")
           if m.group(3) != "00" or int(m.group(4) or 0) or int(m.group(2)) % minutes]
    bad += [m.group(0) for m in _EPOCH_FIELD.finditer(text or "")
            if int(m.group(2)) % (60 * minutes) or int(m.group(3) or 0)]
    return bad


def _floor_minute(mm: str, minutes: int) -> str:
    return f"{int(mm) // minutes * minutes:02d}"


def _zeros(frac: str | None) -> str:
    return "0" * len(frac) if frac else ""


def round_text(text: str, minutes: int) -> str:
    def iso(m: re.Match) -> str:
        date, sep, hh, mm, _ss, fsep, frac = m.groups()
        return f"{date}{sep}{hh}:{_floor_minute(mm, minutes)}:00" + (f"{fsep}{_zeros(frac)}" if frac else "")

    def apache(m: re.Match) -> str:
        return f"{m.group(1)}:{m.group(2)}:{_floor_minute(m.group(3), minutes)}:00"

    def clock(m: re.Match) -> str:
        pre, hh, mm, _ss, frac, post = m.groups()
        return f"{pre}{hh}:{_floor_minute(mm, minutes)}:00" + (f".{_zeros(frac)}" if frac else "") + post

    def epoch(m: re.Match) -> str:
        pre, whole, frac, post = m.groups()
        return f"{pre}{int(whole) // (60 * minutes) * 60 * minutes}" + (f".{_zeros(frac)}" if frac else "") + post

    text = _ISO.sub(iso, text)
    text = _APACHE.sub(apache, text)
    text = _CLOCK.sub(clock, text)
    return _EPOCH_FIELD.sub(epoch, text)


def round_timestamp(ts: Any, minutes: int) -> Any:
    if ts in (None, ""):
        return ts
    s = str(ts)
    m = _EPOCH.match(s)
    if m:
        whole, frac = m.groups()
        return f"{int(whole) // (60 * minutes) * 60 * minutes}" + (f".{_zeros(frac)}" if frac else "")
    return round_text(s, minutes)


def make_transform(minutes: int):
    def transform(card: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        new = dict(card)
        new["timestamp"] = round_timestamp(card.get("timestamp"), minutes)
        new["content"] = round_text(str(card.get("content") or ""), minutes)
        bad = leftover_times(str(new["timestamp"] or ""), minutes) + leftover_times(new["content"], minutes)
        if bad:
            raise ValueError(f"{card.get('evidence_id')}: times left unrounded: {bad[:3]}")
        if (new["timestamp"], new["content"]) == (card.get("timestamp"), card.get("content")):
            return new, None
        return new, {"fields": [k for k in ("timestamp", "content") if new[k] != card.get(k)],
                     "timestamp_before": card.get("timestamp"), "timestamp_after": new["timestamp"]}
    return transform


# ------------------------------------------------------------------ diagnostics
def _order_key(card: dict[str, Any]) -> str:
    return str(card.get("timestamp") or "")


def hidden_pairs(cards: dict[str, dict[str, Any]], gt_steps: list[dict[str, Any]], target_ids: set[str],
                 minutes: int) -> dict[str, int]:
    """Neighbouring gold steps (at least one a target): is their order still visible?

    A pair stays ordered if some proof card of the later step has a later rounded
    time than some proof card of the earlier step, or shares a log file with it
    (the model sees line numbers)."""
    from .common import step_evidence_ids

    out = {"pairs": 0, "still_ordered_by_time": 0, "still_ordered_by_line": 0, "untimed": 0, "hidden": 0}
    for a, b in zip(gt_steps, gt_steps[1:]):
        if str(a.get("step_id")) not in target_ids and str(b.get("step_id")) not in target_ids:
            continue
        ca = [cards[e] for e in step_evidence_ids(a) if e in cards]
        cb = [cards[e] for e in step_evidence_ids(b) if e in cards]
        if not ca or not cb:
            continue
        out["pairs"] += 1
        if any(not c.get("timestamp") for c in ca + cb):
            # No timestamp field (AutoLabel web logs keep it in the text): these
            # sort first in a fixed order, so rounding cannot hide the pair.
            out["untimed"] += 1
            continue
        ta = max(round_timestamp(c.get("timestamp"), minutes) or "" for c in ca)
        tb = min(round_timestamp(c.get("timestamp"), minutes) or "" for c in cb)
        same_file = {str(c.get("origin")) for c in ca if isinstance(c.get("line"), int)} & \
                    {str(c.get("origin")) for c in cb if isinstance(c.get("line"), int)}
        if ta and tb and ta < tb:
            out["still_ordered_by_time"] += 1
        elif same_file:
            out["still_ordered_by_line"] += 1
        else:
            out["hidden"] += 1
    return out


def plan_clocks(case: str, row: dict[str, Any], incident: dict[str, Any], gt: dict[str, Any], *,
                condition: str, context: dict[str, Any]) -> dict[str, Any]:
    if condition not in MINUTES:
        raise ValueError(f"unknown clocks condition {condition!r} (known: {sorted(MINUTES)})")
    targets = load_targets(context.get("targets") or DEFAULT_TARGETS, edit="CLK", case=case)
    if not targets:
        raise ValueError(f"{case}: no coarse-clocks targets")
    from .common import sorted_steps

    minutes = MINUTES[condition]
    cards = {c["evidence_id"]: c for c in incident["evidence_cards"]}
    return {
        "transform": make_transform(minutes),
        "allow_content_change": True,
        "sort_key": tie_break_key,
        "meta": {
            "minutes": minutes, "n_targets": len(targets), "target_steps": [t["step_id"] for t in targets],
            "order_after_rounding": hidden_pairs(cards, sorted_steps(gt), {t["step_id"] for t in targets}, minutes),
        },
    }


LEAK_LIMIT = 0.7  # share of tied pairs whose IDs may show the true order (chance is about 0.5)


def id_order_leak(manifest: Any, case: str, id_map: dict[str, str], minutes: int) -> tuple[int, int]:
    """(pairs of neighbouring target steps tied after rounding, of those whose new IDs
    still show the true order). Used by the tests; a build leaks if the share is high."""
    from .common import load_json, sorted_steps, step_evidence_ids

    inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
    cards = {c["evidence_id"]: c for c in inc["evidence_cards"]}
    tg = {t["step_id"] for t in load_targets(edit="CLK", case=case)}
    steps = sorted_steps(gt)
    tied = shown = 0
    for a, b in zip(steps, steps[1:]):
        if str(a["step_id"]) not in tg and str(b["step_id"]) not in tg:
            continue
        ea = [e for e in step_evidence_ids(a) if e in cards]
        eb = [e for e in step_evidence_ids(b) if e in cards]
        if not ea or not eb:
            continue
        ta = max(str(round_timestamp(cards[e]["timestamp"], minutes) or "") for e in ea)
        tb = min(str(round_timestamp(cards[e]["timestamp"], minutes) or "") for e in eb)
        if ta >= tb:
            tied += 1
            shown += max(id_map[e] for e in ea) < min(id_map[e] for e in eb)
    return tied, shown


def hideable(manifest: Any) -> Callable[[str, list[str]], bool]:
    """Predicate for targets.py: can 10-minute rounding hide any neighbouring pair
    of these target steps (not kept by a later minute or a shared log file)?"""
    from .common import load_json, sorted_steps

    def check(case: str, target_ids: list[str]) -> bool:
        inc = load_json(manifest.path_of(case, "input"))
        gt = load_json(manifest.path_of(case, "ground_truth"))
        cards = {c["evidence_id"]: c for c in inc["evidence_cards"]}
        return hidden_pairs(cards, sorted_steps(gt), set(target_ids), MINUTES["CLK-heavy"])["hidden"] > 0

    return check


PLANNERS["CLK"] = plan_clocks
