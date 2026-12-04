"""Random-logs control (EVO-21) and the shared target list."""
from __future__ import annotations

import shutil
from collections import defaultdict

import pytest

from targeted_edits.common import benchmark_dir, card_key, load_json, read_csv, resolve_path
from targeted_edits.donors import attack_spans, build_pool, content_tokens, gold_keys_for_incident
from targeted_edits.generator import build_condition, cases_for, variant_paths
from targeted_edits.rand_control import PER_TARGET, draw, plan_rand
from targeted_edits.clocks import hideable
from targeted_edits.near_miss import rewritable
from targeted_edits.targets import build_targets, load_targets

from .conftest import RESULTS_REPO

OUT = RESULTS_REPO / "targeted_edits_out"
SELECTED = read_csv(OUT / "selected_cases.csv")
NM_CASES = cases_for("RAND-8", SELECTED)


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_rand"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def built(manifest, out_dir):
    return {cond: load_json(build_condition(cond, NM_CASES, manifest, out_dir)) for cond in PER_TARGET}


def _added(out_dir, cond, case):
    return load_json(variant_paths(out_dir, cond, case)["meta"])["added"]


# ------------------------------------------------------------------ targets
def test_targets_csv_is_current(manifest):
    rebuilt = build_targets(SELECTED, read_csv(OUT / "eligible_steps.csv"), rewritable(manifest), hideable(manifest))
    on_disk = read_csv(OUT / "targets.csv")
    assert [(r["case"], r["edit"], r["role"], str(r["step_id"])) for r in rebuilt] == \
           [(r["case"], r["edit"], r["role"], r["step_id"]) for r in on_disk]


def test_near_miss_targets_follow_the_rule():
    elig = defaultdict(list)
    for r in read_csv(OUT / "eligible_steps.csv"):
        if r["sd_eligible_all"] == "True":
            elig[r["case"]].append(r["step_id"])
    total = 0
    for case in NM_CASES:
        t = load_targets(edit="NM", case=case)
        c = load_targets(edit="NM", case=case, role="control")
        assert 1 <= len(t) <= 4, case
        assert sorted(x["step_id"] for x in t + c) == sorted(elig[case]), case
        assert [int(x["gold_index"]) for x in t] == sorted(int(x["gold_index"]) for x in t)
        total += len(t)
    assert total == 22
    assert len(load_targets(edit="CLK")) == 24


def test_nm_and_clk_case_lists():
    assert len(NM_CASES) == 11
    assert len(cases_for("CLK-heavy", SELECTED)) == 5
    assert len(cases_for("NOOP", SELECTED)) == 17


# ------------------------------------------------------------------ counts and draws
@pytest.mark.parametrize("cond", sorted(PER_TARGET))
def test_counts_match_near_miss(built, out_dir, cond):
    for row in built[cond]["incidents"]:
        case = row["original_benchmark_case_id"]
        assert row["n_added_cards"] == PER_TARGET[cond] * len(load_targets(edit="NM", case=case)), case
        assert len(_added(out_dir, cond, case)) == row["n_added_cards"]


def test_light_is_a_subset_of_heavy(built, out_dir):
    for case in NM_CASES:
        heavy = {(a["origin"], a["line"], a["content"]) for a in _added(out_dir, "RAND-8", case)}
        light = {(a["origin"], a["line"], a["content"]) for a in _added(out_dir, "RAND-2", case)}
        assert light < heavy, case


def test_draw_is_deterministic(manifest):
    case = "python-demo"
    pool = build_pool(manifest, case)
    assert draw(case, pool.donors, 32) == draw(case, pool.donors, 32)
    a = plan_rand(case, {}, {}, {}, condition="RAND-8", context={"manifest": manifest})
    b = plan_rand(case, {}, {}, {}, condition="RAND-8", context={"manifest": manifest})
    assert [x.card for x in a["added"]] == [x.card for x in b["added"]]


# ------------------------------------------------------------------ donors are real and benign
@pytest.mark.parametrize("case", NM_CASES)
def test_every_line_is_an_unmodified_benign_donor(manifest, built, out_dir, case):
    row = manifest.row(case)
    gold = gold_keys_for_incident(manifest, row["source_incident_id"])
    spans = attack_spans(manifest, row["source_incident_id"])
    case_keys = {card_key(c) for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
    pool = build_pool(manifest, case)
    for a in _added(out_dir, "RAND-8", case):
        prov = a["provenance"]
        if row["dataset"] == "autolabel":
            assert prov["source_kind"] == "noisy_sibling_background", "never the AutoLabel raw tier"
        src_cards = {c["evidence_id"]: c for c in load_json(manifest.path_of(prov["source_case"], "input"))["evidence_cards"]}
        src = src_cards[prov["source_evidence_id"]]
        assert (src["origin"], src["line"], src["timestamp"], src["content"]) == (a["origin"], a["line"], a["timestamp"], a["content"])
        key = (str(a["origin"]), a["line"], str(a["content"]))
        assert key not in case_keys and key not in gold
        span = spans.get(str(a["origin"]))
        assert not (span and isinstance(a["line"], int) and span[0] <= a["line"] <= span[1]), "inside the attack span"
        assert not content_tokens(a["content"]) & pool.attack_tokens


def test_added_cards_not_cited_and_builds_pass(built, out_dir):
    for cond in PER_TARGET:
        for case in NM_CASES:
            meta = load_json(variant_paths(out_dir, cond, case)["meta"])
            assert meta["problems"] == []
            assert meta["target_steps"] == [t["step_id"] for t in load_targets(edit="NM", case=case)]


# ------------------------------------------------------------------ known-bad
def test_rejects_too_small_pool():
    with pytest.raises(ValueError, match="needs 3"):
        draw("x", [{"evidence_id": "E1"}, {"evidence_id": "E2"}], 3)


def test_autolabel_noisy_has_no_benign_source(manifest):
    with pytest.raises(ValueError, match="attack window"):
        build_pool(manifest, "CVE-2021-26120-lab.mixed-log")


def test_rejects_case_without_targets(manifest):
    with pytest.raises(ValueError, match="no near-miss targets"):
        plan_rand("excytin-incident-134.alert-only", {}, {}, {}, condition="RAND-8", context={"manifest": manifest})
