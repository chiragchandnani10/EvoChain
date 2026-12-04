"""Record-realism checks for built cases (EVO-22, EVO-28).

Every inserted or changed card is compared with the real cards of the same log
file: the case's own cards when the case has that file (what the model sees
next to it), else the cards of every tier of the incident:

* fields: a sysdig/tshark JSON card (``json.dumps(sort_keys=True)``) has a key
  set the reference cards of that file have; Kibana-style compact JSON varies by
  record type in real logs and is only checked when cut off;
* JSON style: spaced sorted-key vs compact Kibana-style, as the reference cards;
* timestamp format: the same digit pattern as a reference card of that file;
* length: within the range of every tier's cards of that file (20% slack);
* no two cards of a file share a line or a record counter (``evt.num``,
  ``frame.number``);
* time order within a file: walking a file by line number, time should not go
  backwards. Some source files already do (python-demo's app log mixes two
  days), so only inversions that involve an inserted card are counted.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any

from .common import Manifest, load_json
from .donors import origin_file
from .near_miss import _incident_cards, _partial_json_fields, counter_of, order_time

SLACK = 0.2


def keyset(content: str) -> frozenset[str] | None:
    """Key set of a sysdig/tshark-style JSON line (sorted keys, default separators)."""
    text = str(content or "")
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None  # cut off at 1200 characters: the key set is incomplete
    if not isinstance(obj, dict) or json.dumps(obj, sort_keys=True) != text:
        return None
    return frozenset(obj)


def json_style(content: str) -> str | None:
    text = str(content or "")
    if re.match(r'^\{"[^"]+":(?! )', text):
        return "compact"  # read from the start: DiagChain cut some lines off unmarked
    if not text.startswith("{") or text.endswith("[truncated]"):
        return None
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    if json.dumps(d, separators=(",", ":"), ensure_ascii=False) == text:
        return "compact"
    if json.dumps(d, sort_keys=True) == text:
        return "sorted"
    return "other"


def ts_shape(card: dict[str, Any]) -> str:
    return re.sub(r"\d", "9", str(card.get("timestamp")))


def profiles(manifest: Manifest, case: str) -> dict[str, dict[str, Any]]:
    """Per log file: field sets and timestamp formats of the case's own cards (all
    tiers if the case lacks the file), and lengths of every tier's cards. A clean
    case holds only attack lines, so its own lengths say nothing about benign ones."""
    own = load_json(manifest.path_of(case, "input"))["evidence_cards"]
    tiers = _incident_cards(manifest, case)
    own_files = {origin_file(c) for c in own}
    out: dict[str, dict[str, Any]] = defaultdict(lambda: {"keysets": set(), "lengths": [], "ts": set(), "styles": set()})
    for c in own + [c for c in tiers if origin_file(c) not in own_files]:
        p = out[origin_file(c)]
        ks = keyset(c["content"])
        if ks is not None:
            p["keysets"].add(ks)
        p["ts"].add(ts_shape(c))
        if json_style(c["content"]):
            p["styles"].add(json_style(c["content"]))
    for c in tiers:
        out[origin_file(c)]["lengths"].append(len(str(c["content"])))
    return dict(out)


def check_cards(manifest: Manifest, case: str, cards: list[dict[str, Any]], new_ids: set[str]) -> dict[str, Any]:
    """Realism problems for the cards in ``new_ids`` (inserted or changed) of a built case."""
    prof = profiles(manifest, case)
    problems: list[str] = []
    for c in cards:
        if c["evidence_id"] not in new_ids:
            continue
        p = prof.get(origin_file(c))
        if p is None:
            problems.append(f"{c['evidence_id']}: no real cards from {origin_file(c)}")
            continue
        ks = keyset(c["content"])
        if ks is not None and p["keysets"] and ks not in p["keysets"]:
            problems.append(f"{c['evidence_id']}: fields {sorted(ks)} not seen in {origin_file(c)}")
        st = json_style(c["content"])
        if st and p["styles"] and st not in p["styles"]:
            problems.append(f"{c['evidence_id']}: {st} JSON, but {origin_file(c)} is {sorted(p['styles'])}")
        if ts_shape(c) not in p["ts"]:
            problems.append(f"{c['evidence_id']}: timestamp {c.get('timestamp')!r} not in a format of {origin_file(c)}")
        if ks is None and str(c["content"]).startswith("{") and str(c["content"]).endswith("[truncated]"):
            # cut-off JSON: its visible keys must start like a real record's
            seen = list(_partial_json_fields(str(c["content"])))
            if seen and p["keysets"] and not any(set(seen) <= k for k in p["keysets"]):
                problems.append(f"{c['evidence_id']}: fields {seen} not seen in {origin_file(c)}")
        n = len(str(c["content"]))
        lo, hi = min(p["lengths"]), max(p["lengths"])
        if not (lo * (1 - SLACK) <= n <= hi * (1 + SLACK)):
            problems.append(f"{c['evidence_id']}: length {n} outside {lo}..{hi} of {origin_file(c)}")

    lines: dict[tuple, list[str]] = defaultdict(list)
    counters: dict[tuple, list[str]] = defaultdict(list)
    for c in cards:
        if isinstance(c.get("line"), int):
            lines[(str(c["origin"]), c["line"])].append(c["evidence_id"])
        if counter_of(c) is not None:
            counters[(origin_file(c), counter_of(c))].append(c["evidence_id"])
    problems += [f"line {k[1]} of {k[0]} shared by {v}" for k, v in lines.items() if len(v) > 1]
    problems += [f"record counter {k[1]} of {k[0]} shared by {v}" for k, v in counters.items() if len(v) > 1]

    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in cards:
        if isinstance(c.get("line"), int) and order_time(c):
            by_file[str(c["origin"])].append(c)
    inversions_new = inversions_old = 0
    inverted: set[str] = set()
    for rows in by_file.values():
        rows.sort(key=lambda c: c["line"])
        for a, b in zip(rows, rows[1:]):
            if order_time(b) < order_time(a):
                if {a["evidence_id"], b["evidence_id"]} & new_ids:
                    inversions_new += 1
                    inverted |= {a["evidence_id"], b["evidence_id"]} & new_ids
                else:
                    inversions_old += 1
    return {"problems": problems, "time_inversions_with_new_cards": inversions_new,
            "time_inversions_already_in_source": inversions_old, "inverted_new_cards": sorted(inverted)}
