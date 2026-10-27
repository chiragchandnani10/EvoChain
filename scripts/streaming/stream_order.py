#!/usr/bin/env python3
"""Build a single time-ordered delivery sequence of evidence cards for streaming mode.

Why this exists
---------------
The benchmark's "chronological" helpers order cards per source file by line number.
Streaming delivery needs one global timeline across sources (web log, packet capture,
syscall trace, alert tables, ...). Sources do not always share a clock: in several
AutoLabel scenarios the sysdig container clock is a whole number of hours away from
the web/packet clocks. This module

1. parses a timestamp for every card (timestamp field, else content, else interpolation
   from neighbouring lines of the same source),
2. estimates per-source clock offsets so that evidence of the same reference step lands
   close together (only timezone-like offsets, multiples of 30 minutes, are applied),
3. emits the delivery order plus a report with gold-order concordance.

The offsets are per-source constants (effectively timezone settings) and nothing else
from the ground truth is used. The agent only ever sees the delivery order.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[1]
DEFAULT_OUT_DIR = ROOT / "data" / "stream_orders"
STREAM_ORDER_VERSION = "stream_order_v1"

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
APACHE_CLF = re.compile(r"\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\]")
ISO_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?"
)
EPOCH_RE = re.compile(r"^\d{9,13}(?:\.\d+)?$")
TIME_ONLY_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?$")
CONTENT_TIME_KEYS = [
    "evt.datetime",
    "frame.time_epoch",
    "TimeGenerated",
    "Timestamp",
    "@timestamp",
    "timestamp",
    "ActivityDateTime",
    "EventTime",
    "time",
    "evt.time",
]


def evidence_number(evidence_id: str) -> int:
    match = re.search(r"(\d+)$", str(evidence_id))
    return int(match.group(1)) if match else 10**9


def _parse_timestamp_value(value: Any) -> tuple[float | None, bool]:
    """Return (epoch_seconds, time_only). time_only means only HH:MM:SS was available."""
    if value is None:
        return None, False
    text = str(value).strip()
    if not text or text.lower() in {"none", "null", "nan"}:
        return None, False
    if EPOCH_RE.match(text):
        epoch = float(text)
        if epoch > 1e12:
            epoch /= 1000.0
        return epoch, False
    match = ISO_RE.search(text)
    if match:
        year, month, day, hour, minute, second, frac, tz = match.groups()
        micro = int((frac or "0")[:6].ljust(6, "0"))
        dt = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), micro, tzinfo=timezone.utc)
        epoch = dt.timestamp()
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            digits = tz[1:].replace(":", "")
            epoch -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
        return epoch, False
    match = APACHE_CLF.search(text)
    if match:
        day, mon, year, hour, minute, second, sign, tzh, tzm = match.groups()
        dt = datetime(int(year), MONTHS[mon], int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
        epoch = dt.timestamp()
        epoch -= (1 if sign == "+" else -1) * (int(tzh) * 3600 + int(tzm) * 60)
        return epoch, False
    match = TIME_ONLY_RE.match(text)
    if match:
        hour, minute, second, frac = match.groups()
        micro = int((frac or "0")[:6].ljust(6, "0"))
        return int(hour) * 3600 + int(minute) * 60 + int(second) + micro / 1e6, True
    return None, False


def parse_card_epoch(card: dict[str, Any]) -> tuple[float | None, bool, str]:
    """Return (epoch, time_only, source_of_timestamp)."""
    epoch, time_only = _parse_timestamp_value(card.get("timestamp"))
    if epoch is not None:
        return epoch, time_only, "timestamp_field"
    content = str(card.get("content") or "")
    stripped = content.strip()
    if stripped.startswith("{"):
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            record = None
        if isinstance(record, dict):
            for key in CONTENT_TIME_KEYS:
                if key in record and record[key] not in (None, ""):
                    epoch, time_only = _parse_timestamp_value(record[key])
                    if epoch is not None:
                        return epoch, time_only, f"content:{key}"
    epoch, time_only = _parse_timestamp_value(content)
    if epoch is not None:
        return epoch, time_only, "content:regex"
    return None, False, "none"


def source_key(card: dict[str, Any]) -> str:
    return str(card.get("origin") or card.get("source_handle") or card.get("source_type") or "unknown")


def _round_timezone_like(offset: float) -> tuple[float, str]:
    """Apply only offsets that look like clock/timezone misconfiguration."""
    if abs(offset) < 300:
        return 0.0, "negligible"
    nearest_half_hour = round(offset / 1800.0) * 1800.0
    if abs(nearest_half_hour) >= 1800 and abs(offset - nearest_half_hour) <= 600:
        return float(nearest_half_hour), "timezone_like_applied"
    return 0.0, "non_timezone_skew_ignored"


def build_stream_order(incident_input: dict[str, Any], ground_truth: dict[str, Any] | None = None) -> dict[str, Any]:
    cards = [card for card in incident_input.get("evidence_cards", []) if isinstance(card, dict)]
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for card in cards:
        by_source[source_key(card)].append(card)
    for items in by_source.values():
        items.sort(key=lambda c: (int(c.get("line")) if isinstance(c.get("line"), int) else 10**9, evidence_number(str(c.get("evidence_id")))))

    raw_epoch: dict[str, float | None] = {}
    time_only_ids: set[str] = set()
    ts_source: dict[str, str] = {}
    for card in cards:
        eid = str(card.get("evidence_id"))
        epoch, time_only, how = parse_card_epoch(card)
        raw_epoch[eid] = epoch
        ts_source[eid] = how
        if time_only and epoch is not None:
            time_only_ids.add(eid)

    dated = [e for eid, e in raw_epoch.items() if e is not None and eid not in time_only_ids]
    reference_day = math.floor(statistics.median(dated) / 86400.0) * 86400.0 if dated else 0.0
    reference_epoch = statistics.median(dated) if dated else None
    for eid in time_only_ids:
        candidate = reference_day + float(raw_epoch[eid] or 0.0)
        if reference_epoch is not None:
            for shift in (-86400.0, 86400.0):
                if abs(candidate + shift - reference_epoch) < abs(candidate - reference_epoch):
                    candidate += shift
        raw_epoch[eid] = candidate

    inferred_ids: list[str] = []
    for source, items in by_source.items():
        known = [(idx, raw_epoch[str(c.get("evidence_id"))]) for idx, c in enumerate(items) if raw_epoch[str(c.get("evidence_id"))] is not None]
        if not known:
            continue
        for idx, card in enumerate(items):
            eid = str(card.get("evidence_id"))
            if raw_epoch[eid] is not None:
                continue
            before = [(i, e) for i, e in known if i < idx]
            after = [(i, e) for i, e in known if i > idx]
            if before and after:
                (i0, e0), (i1, e1) = before[-1], after[0]
                raw_epoch[eid] = e0 + (e1 - e0) * (idx - i0) / max(1, (i1 - i0))
            elif before:
                raw_epoch[eid] = before[-1][1]
            else:
                raw_epoch[eid] = after[0][1]
            inferred_ids.append(eid)
            ts_source[eid] = "interpolated_same_source"

    source_offsets: dict[str, float] = {source: 0.0 for source in by_source}
    offset_notes: dict[str, str] = {source: "reference_or_unlinked" for source in by_source}
    pair_diffs: dict[tuple[str, str], list[float]] = defaultdict(list)
    if ground_truth:
        src_of = {str(c.get("evidence_id")): source_key(c) for c in cards}
        step_meds: list[dict[str, float]] = []
        for step in sorted(ground_truth.get("attack_chain", []), key=lambda s: int(s.get("order") or 0)):
            per_source: dict[str, list[float]] = defaultdict(list)
            for eid in step.get("supporting_evidence", []) or []:
                eid = str(eid)
                if eid in src_of and raw_epoch.get(eid) is not None:
                    per_source[src_of[eid]].append(float(raw_epoch[eid]))
            step_meds.append({s: statistics.median(v) for s, v in per_source.items() if v})
        # Pass 1: sources that support the same reference step must agree in time.
        for meds in step_meds:
            sources = sorted(meds)
            for i, a in enumerate(sources):
                for b in sources[i + 1 :]:
                    pair_diffs[(a, b)].append(meds[a] - meds[b])
                    pair_diffs[(b, a)].append(meds[b] - meds[a])
        # Pass 2: sources that only appear in adjacent reference steps (step i -> step i+1).
        adjacent_diffs: dict[tuple[str, str], list[float]] = defaultdict(list)
        for meds_a, meds_b in zip(step_meds, step_meds[1:]):
            for a, med_a in meds_a.items():
                for b, med_b in meds_b.items():
                    if a != b:
                        adjacent_diffs[(a, b)].append(med_a - med_b)
                        adjacent_diffs[(b, a)].append(med_b - med_a)
        reference = max(by_source, key=lambda s: len(by_source[s]))
        offset_notes[reference] = "reference"
        visited = {reference}

        def link(pairs: dict[tuple[str, str], list[float]], label: str) -> None:
            frontier = list(visited)
            while frontier:
                a = frontier.pop(0)
                for (x, b), diffs in pairs.items():
                    if x != a or b in visited:
                        continue
                    # epoch_b + offset_b should match epoch_a + offset_a
                    raw_offset = source_offsets[a] + statistics.median(diffs)
                    applied, note = _round_timezone_like(raw_offset)
                    source_offsets[b] = applied
                    offset_notes[b] = f"{note} (raw {raw_offset:+.0f}s via {len(diffs)} {label})"
                    visited.add(b)
                    frontier.append(b)

        if pair_diffs:
            link(pair_diffs, "step co-occurrences")
        if adjacent_diffs and len(visited) < len(by_source):
            link(adjacent_diffs, "adjacent-step links")

    adj_epoch: dict[str, float | None] = {}
    for card in cards:
        eid = str(card.get("evidence_id"))
        epoch = raw_epoch[eid]
        adj_epoch[eid] = None if epoch is None else epoch + source_offsets[source_key(card)]

    known_adj = [e for e in adj_epoch.values() if e is not None]
    lo, hi = (min(known_adj), max(known_adj)) if known_adj else (0.0, 0.0)
    unplaced_ids: list[str] = []
    for source, items in by_source.items():
        if any(adj_epoch[str(c.get("evidence_id"))] is not None for c in items):
            continue
        n = len(items)
        for idx, card in enumerate(items):
            eid = str(card.get("evidence_id"))
            frac = idx / max(1, n - 1) if n > 1 else 0.5
            adj_epoch[eid] = lo + frac * (hi - lo)
            unplaced_ids.append(eid)
            ts_source[eid] = "rank_placed_no_timestamps_in_source"

    def sort_key(card: dict[str, Any]) -> tuple[float, str, int, int]:
        eid = str(card.get("evidence_id"))
        line = int(card.get("line")) if isinstance(card.get("line"), int) else 10**9
        return (float(adj_epoch[eid] or 0.0), source_key(card), line, evidence_number(eid))

    order = [str(c.get("evidence_id")) for c in sorted(cards, key=sort_key)]

    report: dict[str, Any] = {
        "n_cards": len(cards),
        "n_sources": len(by_source),
        "timestamp_from_field": sum(1 for v in ts_source.values() if v == "timestamp_field"),
        "timestamp_from_content": sum(1 for v in ts_source.values() if v.startswith("content:")),
        "time_only_dated": len(time_only_ids),
        "interpolated": len(inferred_ids),
        "rank_placed": len(unplaced_ids),
        "applied_offsets": {s: o for s, o in source_offsets.items() if o},
    }
    if ground_truth:
        report.update(_gold_concordance(ground_truth, raw_epoch, adj_epoch))
    return {
        "version": STREAM_ORDER_VERSION,
        "benchmark_case_id": incident_input.get("benchmark_case_id") or incident_input.get("incident_id"),
        "incident_id": incident_input.get("incident_id"),
        "order": order,
        "epoch_adjusted": {eid: adj_epoch[eid] for eid in order},
        "timestamp_source": ts_source,
        "source_offsets_sec": source_offsets,
        "source_offset_notes": offset_notes,
        "report": report,
    }


def _gold_concordance(ground_truth: dict[str, Any], raw_epoch: dict[str, float | None], adj_epoch: dict[str, float | None]) -> dict[str, Any]:
    steps = sorted(ground_truth.get("attack_chain", []), key=lambda s: int(s.get("order") or 0))

    def medians(epochs: dict[str, float | None]) -> list[float | None]:
        out: list[float | None] = []
        for step in steps:
            vals = [float(epochs[str(e)]) for e in step.get("supporting_evidence", []) or [] if epochs.get(str(e)) is not None]
            out.append(statistics.median(vals) if vals else None)
        return out

    def concordance(meds: list[float | None]) -> tuple[float | None, float | None]:
        adjacent = [(a, b) for a, b in zip(meds, meds[1:]) if a is not None and b is not None]
        all_pairs = [(meds[i], meds[j]) for i in range(len(meds)) for j in range(i + 1, len(meds)) if meds[i] is not None and meds[j] is not None]
        adj_score = sum(1 for a, b in adjacent if a <= b) / len(adjacent) if adjacent else None
        all_score = sum(1 for a, b in all_pairs if a <= b) / len(all_pairs) if all_pairs else None
        return adj_score, all_score

    raw_adj, raw_all = concordance(medians(raw_epoch))
    fix_adj, fix_all = concordance(medians(adj_epoch))
    return {
        "gold_steps": len(steps),
        "gold_adjacent_concordance_raw": raw_adj,
        "gold_adjacent_concordance_adjusted": fix_adj,
        "gold_allpairs_concordance_raw": raw_all,
        "gold_allpairs_concordance_adjusted": fix_all,
    }


def stream_order_path(out_dir: Path, case_id: str) -> Path:
    return Path(out_dir) / f"{case_id}.stream_order.json"


def load_stream_order(out_dir: Path | str | None, incident_input: dict[str, Any]) -> dict[str, Any] | None:
    if not out_dir:
        return None
    case_id = str(incident_input.get("benchmark_case_id") or incident_input.get("incident_id") or "")
    path = stream_order_path(Path(out_dir), case_id)
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    ids = {str(c.get("evidence_id")) for c in incident_input.get("evidence_cards", []) if isinstance(c, dict)}
    if set(data.get("order", [])) != ids:
        return None
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description="Precompute streaming delivery order for benchmark cases.")
    parser.add_argument("--manifest", type=Path, default=ROOT / "data/main_experiment_manifest.json")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--no-ground-truth", action="store_true", help="Do not use reference labels for clock-offset estimation.")
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for entry in manifest.get("incidents", []):
        incident_input = json.loads((WORKSPACE / entry["input"]).read_text(encoding="utf-8"))
        ground_truth = None
        if not args.no_ground_truth and entry.get("ground_truth"):
            ground_truth = json.loads((WORKSPACE / entry["ground_truth"]).read_text(encoding="utf-8"))
        data = build_stream_order(incident_input, ground_truth)
        case_id = str(data["benchmark_case_id"])
        path = stream_order_path(args.out_dir, case_id)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        report = data["report"]
        rows.append(
            {
                "case": case_id,
                "noise_tier": incident_input.get("noise_tier"),
                "dataset": incident_input.get("dataset"),
                **{k: v for k, v in report.items() if k != "applied_offsets"},
                "applied_offsets": json.dumps(report.get("applied_offsets", {})),
                "offset_notes": json.dumps({s: n for s, n in data["source_offset_notes"].items() if "applied" in n or "ignored" in n}),
            }
        )
        print(
            f"{case_id}: {report['n_cards']} cards, {report['n_sources']} sources, offsets={report.get('applied_offsets') or '{}'}, "
            f"gold adjacent concordance raw={report.get('gold_adjacent_concordance_raw')} adjusted={report.get('gold_adjacent_concordance_adjusted')}"
        )
    if rows:
        with open(args.out_dir / "stream_order_report.csv", "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"WROTE {args.out_dir / 'stream_order_report.csv'}")


if __name__ == "__main__":
    main()
