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


# ------------------------------------------------------------------ similarity (EVO-28)
SIM_QUANTILE = 0.99


def similarity(manifest: Manifest, case: str, cards: list[dict[str, Any]], new_ids: set[str]) -> list[dict[str, Any]]:
    """How close is each added card to the closest real card of the case, against
    how close real lines of the same log file are to their closest other real
    line? The reference is every distinct line of that file in any tier of the
    incident, so it includes the file's natural near-twins (retries, repeated
    requests, syscall bursts). Character 3-5-gram TF-IDF cosine.

    ``closer_than_every_real_twin``: closer to a real card than any real line of
    the file is to its nearest twin (the ticket's rule). ``closer_than_real_q99``:
    closer than 99% of them (reported, not a failure). Near-miss copies are close
    copies by design; this asks whether they are closer than the file's own twins.
    """
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity

    ref: dict[str, list[str]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    for c in _incident_cards(manifest, case):
        key = (origin_file(c), str(c.get("content") or ""))
        if key not in seen:
            seen.add(key)
            ref[key[0]].append(key[1])
    real = [c for c in cards if c["evidence_id"] not in new_ids]
    added = [c for c in cards if c["evidence_id"] in new_ids]
    if not added:
        return []
    texts = [t for ts in ref.values() for t in ts] + [str(c["content"]) for c in cards]
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True).fit(texts)
    real_x = vec.transform([str(c["content"]) for c in real])
    twin: dict[str, np.ndarray] = {}
    for f, ts in ref.items():
        if len(ts) >= 2:
            s = cosine_similarity(vec.transform(ts))
            np.fill_diagonal(s, -1)
            twin[f] = s.max(axis=1)
    out = []
    sims = cosine_similarity(vec.transform([str(c["content"]) for c in added]), real_x)
    for c, row in zip(added, sims):
        j = int(row.argmax())
        r = twin.get(origin_file(c))
        out.append({"evidence_id": c["evidence_id"], "file": origin_file(c), "nearest_real_id": real[j]["evidence_id"],
                    "similarity": round(float(row[j]), 4),
                    "real_twin_q99": round(float(np.quantile(r, SIM_QUANTILE)), 4) if r is not None else None,
                    "real_twin_max": round(float(r.max()), 4) if r is not None else None,
                    "real_twins_less_similar": round(float((r < row[j]).mean()), 3) if r is not None else None,
                    "n_reference_lines": len(ref.get(origin_file(c), [])),
                    "closer_than_real_q99": bool(r is not None and row[j] > np.quantile(r, SIM_QUANTILE)),
                    "closer_than_every_real_twin": bool(r is not None and row[j] > r.max())})
    return out


def similarity_report(conditions: tuple[str, ...] = ("NM-light", "NM-heavy", "RAND-2", "RAND-8")) -> list[dict[str, Any]]:
    from .common import benchmark_dir, resolve_path
    manifest = Manifest()
    rows = []
    for cond in conditions:
        for v in load_json(benchmark_dir() / "data" / "mutations" / "targeted_edits" / f"{cond}_manifest.json")["incidents"]:
            meta = load_json(resolve_path(v["build_meta"]))
            cards = load_json(resolve_path(v["input"]))["evidence_cards"]
            case = v["original_benchmark_case_id"]
            rows += [{"condition": cond, "case": case, **r}
                     for r in similarity(manifest, case, cards, {a["evidence_id"] for a in meta["added"]})]
    return rows


def main() -> None:
    """python -m targeted_edits.realism  -> ../targeted_edits_out/similarity.csv"""
    import statistics
    from pathlib import Path

    from .common import set_benchmark_dir, write_csv
    set_benchmark_dir()
    rows = similarity_report()
    out = Path(__file__).resolve().parents[2] / "targeted_edits_out" / "similarity.csv"
    write_csv(out, rows, list(rows[0]))
    for cond in dict.fromkeys(r["condition"] for r in rows):
        rs = [r for r in rows if r["condition"] == cond]
        print(f"{cond}: {len(rs)} added; median share of real twins less similar "
              f"{statistics.median(r['real_twins_less_similar'] for r in rs):.2f}; "
              f"past the 99th percentile {sum(r['closer_than_real_q99'] for r in rs)}; "
              f"closer than every real twin {sum(r['closer_than_every_real_twin'] for r in rs)}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
