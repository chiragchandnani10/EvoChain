"""Record realism of every built condition, and the EVO-22 known-bad inputs."""
from __future__ import annotations

import copy
import json
import shutil
from collections import defaultdict

import pytest

from targeted_edits import near_miss
from targeted_edits.common import benchmark_dir, load_json, read_csv
from targeted_edits.generator import build_condition, cases_for, load_planners, variant_paths
from targeted_edits.near_miss import Ledger, Rule, _incident_cards, order_time, plan_step
from targeted_edits.realism import check_cards
from targeted_edits.targets import load_targets

from .conftest import RESULTS_REPO

SELECTED = read_csv(RESULTS_REPO / "targeted_edits_out" / "selected_cases.csv")
CONDITIONS = ["NM-light", "NM-heavy", "RAND-8", "RAND-2", "CLK-light", "CLK-heavy"]
load_planners()


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_realism"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def built(manifest, out_dir):
    for cond in CONDITIONS:
        build_condition(cond, cases_for(cond, SELECTED), manifest, out_dir)
    return out_dir


def _report(manifest, out_dir, cond, case):
    meta = load_json(variant_paths(out_dir, cond, case)["meta"])
    cards = load_json(variant_paths(out_dir, cond, case)["input"])["evidence_cards"]
    new = {a["evidence_id"] for a in meta["added"]} | {c["evidence_id"] for c in meta["changed"]}
    return meta, cards, check_cards(manifest, case, cards, new)


@pytest.mark.parametrize("cond", CONDITIONS)
def test_fields_formats_lengths_and_record_ids(manifest, built, cond):
    """Fields and timestamp format match the case's own cards of the file; lengths are
    within real lines of that file; no shared line or record counter within a file."""
    for case in cases_for(cond, SELECTED):
        _, _, rep = _report(manifest, built, cond, case)
        assert rep["problems"] == [], (cond, case, rep["problems"][:3])


@pytest.mark.parametrize("cond", ["NM-light", "NM-heavy"])
def test_near_miss_time_order_breaks_only_at_flagged_copies(manifest, built, cond):
    total = 0
    for case in cases_for(cond, SELECTED):
        meta, cards, _ = _report(manifest, built, cond, case)
        added = {a["evidence_id"]: a for a in meta["added"]}
        flagged = {e for e, a in added.items() if a["provenance"]["line_in_time_order"] is False}
        by_file = defaultdict(list)
        for c in cards:
            if isinstance(c.get("line"), int) and order_time(c):
                by_file[c["origin"]].append(c)
        for rows in by_file.values():
            rows.sort(key=lambda c: c["line"])
            for a, b in zip(rows, rows[1:]):
                if order_time(b) < order_time(a) and {a["evidence_id"], b["evidence_id"]} & set(added):
                    total += 1
                    assert {a["evidence_id"], b["evidence_id"]} & flagged, (case, a["evidence_id"], b["evidence_id"])
    assert total <= 20


@pytest.mark.parametrize("cond", ["RAND-8", "RAND-2"])
def test_random_lines_break_time_order_only_where_the_source_does(manifest, built, cond):
    """Random lines are real lines; an inversion is allowed only in a file that already
    goes backwards in the source (ExCyTIn raw tables are not in time order)."""
    for case in cases_for(cond, SELECTED):
        meta, cards, rep = _report(manifest, built, cond, case)
        if not rep["time_inversions_with_new_cards"]:
            continue
        source = defaultdict(dict)
        for c in _incident_cards(manifest, case):
            if isinstance(c.get("line"), int) and order_time(c):
                source[c["origin"]][c["line"]] = order_time(c)
        inverted_files = {c["origin"] for c in cards if c["evidence_id"] in rep["inverted_new_cards"]}
        for f in inverted_files:
            lines = sorted(source[f])
            assert any(source[f][y] < source[f][x] for x, y in zip(lines, lines[1:])), (case, f)


def test_clocks_changes_no_lines(manifest, built):
    for cond in ("CLK-light", "CLK-heavy"):
        for case in cases_for(cond, SELECTED):
            _, _, rep = _report(manifest, built, cond, case)
            assert rep["time_inversions_with_new_cards"] == 0


# ------------------------------------------------------------------ known-bad (EVO-22)
def test_known_bad_duplicate_record_id(manifest, built):
    case = "CVE-2023-51467"
    meta, cards, _ = _report(manifest, built, "NM-heavy", case)
    bad = copy.deepcopy(cards)
    copy_card = next(c for c in bad if c["evidence_id"] == meta["added"][0]["evidence_id"])
    real = next(c for c in bad if '"evt.num"' in c["content"] and c["evidence_id"] != copy_card["evidence_id"]
                and c["origin"] == copy_card["origin"])
    d = json.loads(copy_card["content"])
    d["evt.num"] = json.loads(real["content"])["evt.num"]
    copy_card["content"] = json.dumps(d, sort_keys=True)
    rep = check_cards(manifest, case, bad, {copy_card["evidence_id"]})
    assert any("record counter" in p for p in rep["problems"])


def test_known_bad_duplicate_line(manifest, built):
    case = "CVE-2019-9053"
    meta, cards, _ = _report(manifest, built, "RAND-8", case)
    bad = copy.deepcopy(cards)
    a = next(c for c in bad if c["evidence_id"] == meta["added"][0]["evidence_id"])
    other = next(c for c in bad if c["origin"] == a["origin"] and c["evidence_id"] != a["evidence_id"]
                 and isinstance(c.get("line"), int))
    a["line"] = other["line"]
    assert any("shared by" in p for p in check_cards(manifest, case, bad, {a["evidence_id"]})["problems"])


def test_known_bad_wrong_fields(manifest, built):
    case = "CVE-2023-49070"
    meta, cards, _ = _report(manifest, built, "RAND-8", case)
    bad = copy.deepcopy(cards)
    a = next(c for c in bad if c["evidence_id"] == meta["added"][0]["evidence_id"])
    d = json.loads(a["content"])
    d["proc.exepath"] = "/usr/bin/x"
    a["content"] = json.dumps(d, sort_keys=True)
    assert any("fields" in p for p in check_cards(manifest, case, bad, {a["evidence_id"]})["problems"])


def test_known_bad_near_miss_copy_identical_to_its_source(manifest, monkeypatch):
    """A rule whose 'harmless' change leaves the card as it was must be refused."""
    case = "CVE-2024-36401"
    real = near_miss.RULES[case][0]
    noop = Rule(real.kind, real.detail, lambda text, value: text, real.values)
    monkeypatch.setitem(near_miss.RULES, case, [noop])
    cards = {c["evidence_id"]: c for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
    step = load_targets(edit="NM", case=case)[0]
    with pytest.raises(AssertionError, match="still carries"):
        plan_step(case, step, cards, Ledger(_incident_cards(manifest, case)), 8)


# ------------------------------------------------------------------ similarity (EVO-28)
INSERTED = ["NM-light", "NM-heavy", "RAND-8", "RAND-2"]


def _similarity(manifest, out_dir, cond, case):
    from targeted_edits.realism import similarity

    meta = load_json(variant_paths(out_dir, cond, case)["meta"])
    cards = load_json(variant_paths(out_dir, cond, case)["input"])["evidence_cards"]
    return meta, similarity(manifest, case, cards, {a["evidence_id"] for a in meta["added"]})


@pytest.mark.parametrize("cond", INSERTED)
def test_no_added_card_is_closer_to_a_real_card_than_real_twins_are(manifest, built, cond):
    """Behaviour (EVO-28): an added card is never a closer copy of a real card than
    the closest pair of real lines in the same log file (all tiers of the incident)."""
    for case in cases_for(cond, SELECTED):
        _, rows = _similarity(manifest, built, cond, case)
        assert rows and all(r["real_twin_max"] is not None for r in rows), (cond, case, "no reference lines")
        bad = [r for r in rows if r["closer_than_every_real_twin"]]
        assert not bad, (cond, case, bad[:3])


def test_near_miss_copies_are_about_as_close_as_real_twins(manifest, built):
    """Behaviour: a near-miss copy is about as close to a real card as the file's own
    repeated lines are to each other (median near the middle of the real range).
    It need not be nearest its own source: a harmless rewrite of a long payload
    is often nearer the ordinary lines around it (python-demo), and an alert that
    fires several times has several real twins (incident 5)."""
    import statistics

    pct = [r["real_twins_less_similar"] for case in cases_for("NM-heavy", SELECTED)
           for r in _similarity(manifest, built, "NM-heavy", case)[1]]
    assert 0.2 <= statistics.median(pct) <= 0.8, statistics.median(pct)


def test_random_lines_are_not_near_copies_of_real_cards(manifest, built):
    """Behaviour: the random-logs control adds lines unlike any proof card."""
    import statistics

    pct = [r["real_twins_less_similar"] for case in cases_for("RAND-8", SELECTED)
           for r in _similarity(manifest, built, "RAND-8", case)[1]]
    assert statistics.median(pct) < 0.1


def test_known_good_real_lines_from_other_tiers_pass(manifest):
    """Real lines of the incident that the clean case doesn't hold, treated as if
    added, are never flagged: real lines are within the real range by definition."""
    from targeted_edits.donors import origin_file
    from targeted_edits.realism import similarity

    case = "CVE-2023-38646"
    cards = load_json(manifest.path_of(case, "input"))["evidence_cards"]
    have = {(origin_file(c), c["content"]) for c in cards}
    files = {origin_file(c) for c in cards}
    extra = [dict(c, evidence_id=f"X{i:04d}") for i, c in enumerate(
        {(origin_file(c), c["content"]): c for c in _incident_cards(manifest, case)
         if origin_file(c) in files and (origin_file(c), c["content"]) not in have}.values())][:40]
    assert len(extra) >= 20
    rows = similarity(manifest, case, cards + extra, {c["evidence_id"] for c in extra})
    assert not any(r["closer_than_every_real_twin"] for r in rows)


@pytest.mark.parametrize("edit", ["same text", "one digit of the time"])
def test_known_bad_near_exact_duplicate_is_flagged(manifest, edit):
    """Known-bad (EVO-22/28): a copy that changes nothing, or only the time, is closer
    to its source than any real pair and must be flagged."""
    from targeted_edits.realism import similarity

    case = "CVE-2023-38646"
    cards = load_json(manifest.path_of(case, "input"))["evidence_cards"]
    src = next(c for c in cards if '"evt.datetime"' in str(c["content"]))
    text = str(src["content"])
    if edit != "same text":
        i = text.index('"evt.datetime": "') + len('"evt.datetime": "') + 20
        text = text[:i] + str((int(text[i]) + 1) % 10) + text[i + 1:]
    bad = dict(src, evidence_id="E9999", content=text)
    rows = similarity(manifest, case, cards + [bad], {"E9999"})
    assert rows[0]["closer_than_every_real_twin"], rows[0]
