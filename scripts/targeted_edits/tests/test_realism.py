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
