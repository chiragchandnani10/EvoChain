"""Coarse clocks (EVO-24): CLK-light and CLK-heavy."""
from __future__ import annotations

import shutil

import pytest

from targeted_edits.clocks import (
    LEAK_LIMIT, MINUTES, hidden_pairs, hideable, id_order_leak, leftover_times, plan_clocks, round_text, round_timestamp, tie_break_key,
)
from targeted_edits.common import benchmark_dir, load_json, read_csv, sorted_steps, step_evidence_ids
from targeted_edits.generator import build_condition, cases_for, load_planners, variant_paths
from targeted_edits.targets import load_targets

from .conftest import RESULTS_REPO

OUT = RESULTS_REPO / "targeted_edits_out"
SELECTED = read_csv(OUT / "selected_cases.csv")
load_planners()
CLK_CASES = cases_for("CLK-heavy", SELECTED)


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_clk"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def built(manifest, out_dir):
    return {cond: load_json(build_condition(cond, CLK_CASES, manifest, out_dir)) for cond in MINUTES}


def _meta(out_dir, cond, case):
    return load_json(variant_paths(out_dir, cond, case)["meta"])


def _pairs(manifest, out_dir, cond, case):
    """(tied after rounding?, ids in true order?) for neighbouring pairs with a target."""
    minutes = MINUTES[cond]
    idm = _meta(out_dir, cond, case)["id_map"]
    inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
    cards = {c["evidence_id"]: c for c in inc["evidence_cards"]}
    tg = {t["step_id"] for t in load_targets(edit="CLK", case=case)}
    steps = sorted_steps(gt)
    out = []
    for a, b in zip(steps, steps[1:]):
        if str(a["step_id"]) not in tg and str(b["step_id"]) not in tg:
            continue
        ea, eb = [e for e in step_evidence_ids(a) if e in cards], [e for e in step_evidence_ids(b) if e in cards]
        ta = max(round_timestamp(cards[e]["timestamp"], minutes) for e in ea)
        tb = min(round_timestamp(cards[e]["timestamp"], minutes) for e in eb)
        out.append((ta >= tb, max(idm[e] for e in ea) < min(idm[e] for e in eb)))
    return out


# ------------------------------------------------------------------ targets and cases
def test_targets_are_the_hideable_excytin_cases(manifest):
    assert len(CLK_CASES) == 5 and all(c.startswith("excytin-") for c in CLK_CASES)
    assert len(load_targets(edit="CLK")) == 24
    check = hideable(manifest)
    for case in CLK_CASES:
        assert check(case, [t["step_id"] for t in load_targets(edit="CLK", case=case)])


@pytest.mark.parametrize("case", ["CVE-2021-26120-lab", "CVE-2018-17246", "CVE-2019-9053"])
def test_autolabel_order_cannot_be_hidden(manifest, case):
    """Order is carried by line numbers in shared log files, or by untimed web-log cards."""
    inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
    cards = {c["evidence_id"]: c for c in inc["evidence_cards"]}
    steps = sorted_steps(gt)
    r = hidden_pairs(cards, steps, {str(s["step_id"]) for s in steps}, 10)
    assert r["hidden"] == 0 and r["pairs"] > 0, r
    assert case not in CLK_CASES


# ------------------------------------------------------------------ rounding
@pytest.mark.parametrize("text,minutes,expect", [
    ('"time": "2024-07-17 10:49:35.108080+00:00"', 1, '"time": "2024-07-17 10:49:00.000000+00:00"'),
    ('"time": "2024-07-17 10:49:35.108080+00:00"', 10, '"time": "2024-07-17 10:40:00.000000+00:00"'),
    ('7472__2024-06-26t15:49:15.7860486z__powershell.exe', 10, '7472__2024-06-26t15:40:00.0000000z__powershell.exe'),
    ('[06/Jan/2025:17:21:59 +0000]', 1, '[06/Jan/2025:17:21:00 +0000]'),
    ('"evt.time": "03:38:48.421376867"', 10, '"evt.time": "03:30:00.000000000"'),
    ('"frame.time_epoch": "1737299789.887890000"', 1, '"frame.time_epoch": "1737299760.000000000"'),
    ('"@timestamp":"2025-01-19T15:16:29Z"', 10, '"@timestamp":"2025-01-19T15:10:00Z"'),
    ('"time": "2024-07-22 08:18:18.418 ...[truncated]', 1, '"time": "2024-07-22 08:18:00.000 ...[truncated]'),
])
def test_round_text(text, minutes, expect):
    assert round_text(text, minutes) == expect
    assert round_text(expect, minutes) == expect, "rounding is idempotent"


def test_round_leaves_ids_and_numbers_alone():
    sid = 'S-1-5-21-1740051960-3534030288-108486866-1602 "evt.num": 1242515 "frame.number": "4952"'
    assert round_text(sid, 10) == sid


def test_round_timestamp_field_formats():
    assert round_timestamp("1737299789.887890000", 10) == "1737299400.000000000"
    assert round_timestamp("2024-08-01 12:26:22+00:00", 1) == "2024-08-01 12:26:00+00:00"
    assert round_timestamp(None, 1) is None


# ------------------------------------------------------------------ built cases
@pytest.mark.parametrize("cond", sorted(MINUTES))
def test_no_time_left_off_the_clock(manifest, built, out_dir, cond):
    for case in CLK_CASES:
        inc = load_json(variant_paths(out_dir, cond, case)["input"])
        for c in inc["evidence_cards"]:
            assert not leftover_times(str(c.get("timestamp") or ""), MINUTES[cond]), (case, c["evidence_id"])
            assert not leftover_times(c["content"], MINUTES[cond]), (case, c["evidence_id"])


@pytest.mark.parametrize("cond", sorted(MINUTES))
def test_only_times_change(manifest, built, out_dir, cond):
    from build_reconstruction_benchmark import extract_clues

    for case in CLK_CASES:
        orig = {c["evidence_id"]: c for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
        new = {c["evidence_id"]: c for c in load_json(variant_paths(out_dir, cond, case)["input"])["evidence_cards"]}
        idm = _meta(out_dir, cond, case)["id_map"]
        assert len(new) == len(orig)
        for old_id, new_id in idm.items():
            o, n = orig[old_id], new[new_id]
            assert n["content"] == round_text(o["content"], MINUTES[cond])
            assert n["timestamp"] == round_timestamp(o["timestamp"], MINUTES[cond])
            assert n["extracted_clues"] == extract_clues(n["content"])
            for k in o:
                if k not in ("evidence_id", "content", "timestamp", "extracted_clues"):
                    assert n[k] == o[k], (case, old_id, k)


def test_builds_pass_checks(built, out_dir):
    for cond in MINUTES:
        assert len(built[cond]["incidents"]) == 5
        for case in CLK_CASES:
            meta = _meta(out_dir, cond, case)
            assert meta["problems"] == [], (cond, case)
            assert meta["target_steps"] == [t["step_id"] for t in load_targets(edit="CLK", case=case)]


def test_ids_follow_rounded_time_then_seeded_tie_break(built, out_dir):
    for cond in MINUTES:
        for case in CLK_CASES:
            cards = load_json(variant_paths(out_dir, cond, case)["input"])["evidence_cards"]
            assert cards == sorted(cards, key=tie_break_key)


def _leak(manifest, cond, id_maps):
    tied = shown = 0
    for case in CLK_CASES:
        t, s = id_order_leak(manifest, case, id_maps[case], MINUTES[cond])
        tied, shown = tied + t, shown + s
    return tied, shown


@pytest.mark.parametrize("cond", sorted(MINUTES))
def test_ids_do_not_give_away_hidden_order(manifest, built, out_dir, cond):
    tied, shown = _leak(manifest, cond, {c: _meta(out_dir, cond, c)["id_map"] for c in CLK_CASES})
    assert tied >= 15
    assert shown <= LEAK_LIMIT * tied, f"IDs show the true order in {shown}/{tied} hidden pairs"


@pytest.mark.parametrize("cond", sorted(MINUTES))
def test_known_bad_build_that_keeps_original_ids_leaks(manifest, cond):
    """Known-bad (EVO-22): rounding without renumbering leaves IDs in true time order."""
    keep = {c: {e["evidence_id"]: e["evidence_id"] for e in load_json(manifest.path_of(c, "input"))["evidence_cards"]}
            for c in CLK_CASES}
    tied, shown = _leak(manifest, cond, keep)
    assert shown > LEAK_LIMIT * tied, "the leak check must catch a build that keeps the original IDs"


def test_known_bad_build_that_rounds_only_the_timestamp_field(manifest):
    """Known-bad (EVO-22): evt.datetime left in the content is caught."""
    card = next(c for c in load_json(manifest.path_of("CVE-2018-17246", "input"))["evidence_cards"]
                if '"evt.datetime"' in c["content"])
    half_done = dict(card, timestamp=round_timestamp(card["timestamp"], 10))
    assert not leftover_times(half_done["timestamp"], 10)
    assert leftover_times(half_done["content"], 10), "evt.datetime in the content must be flagged"


def test_diagchain_tie_break_would_leak(manifest):
    """Why the tie-break was changed: DiagChain's (origin, line) tie-break follows true order."""
    from build_reconstruction_benchmark import card_sort_key

    leaks = tied = 0
    for case in CLK_CASES:
        inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
        cards = [dict(c, timestamp=round_timestamp(c["timestamp"], 1)) for c in inc["evidence_cards"]]
        pos = {c["evidence_id"]: i for i, c in enumerate(sorted(cards, key=card_sort_key))}
        by_id = {c["evidence_id"]: c for c in cards}
        tg = {t["step_id"] for t in load_targets(edit="CLK", case=case)}
        steps = sorted_steps(gt)
        for a, b in zip(steps, steps[1:]):
            if str(a["step_id"]) not in tg and str(b["step_id"]) not in tg:
                continue
            ea, eb = step_evidence_ids(a) & set(by_id), step_evidence_ids(b) & set(by_id)
            if max(by_id[e]["timestamp"] for e in ea) >= min(by_id[e]["timestamp"] for e in eb):
                tied += 1
                leaks += max(pos[e] for e in ea) < min(pos[e] for e in eb)
    assert leaks >= 0.8 * tied


def test_build_is_deterministic(manifest, built, out_dir, tmp_path):
    case = CLK_CASES[0]
    again = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_clk2"
    shutil.rmtree(again, ignore_errors=True)
    try:
        build_condition("CLK-heavy", [case], manifest, again)
        a = load_json(variant_paths(out_dir, "CLK-heavy", case)["input"])
        b = load_json(variant_paths(again, "CLK-heavy", case)["input"])
        assert a == b
    finally:
        shutil.rmtree(again, ignore_errors=True)


# ------------------------------------------------------------------ known-bad
def test_rejects_unknown_condition_and_case_without_targets(manifest):
    with pytest.raises(ValueError, match="unknown clocks condition"):
        plan_clocks(CLK_CASES[0], {}, {"evidence_cards": []}, {}, condition="CLK-5", context={"manifest": manifest})
    with pytest.raises(ValueError, match="no coarse-clocks targets"):
        plan_clocks("python-demo", {}, {"evidence_cards": []}, {}, condition="CLK-heavy", context={"manifest": manifest})


def test_unrounded_time_is_refused():
    from targeted_edits.clocks import make_transform

    card = {"evidence_id": "E1", "timestamp": None, "content": "uptime 12:34:56 since boot"}
    with pytest.raises(ValueError, match="times left unrounded"):
        make_transform(1)(card)
