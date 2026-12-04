"""Near-miss copies (EVO-20): NM-light and NM-heavy."""
from __future__ import annotations

import json
import re
import shutil

import pytest

from targeted_edits.common import benchmark_dir, card_key, load_json, read_csv, split_ids
from targeted_edits.generator import build_condition, cases_for, load_planners, variant_paths
from targeted_edits.near_miss import (
    GAP, PER_TARGET, RULES, Ledger, _incident_cards, _partial_json_fields, anchors, log_format, plan_near_miss, plan_step,
    rewritable, shift_card, shift_clock, shift_epoch,
)
from targeted_edits.targets import load_targets

from .conftest import RESULTS_REPO

OUT = RESULTS_REPO / "targeted_edits_out"
SELECTED = read_csv(OUT / "selected_cases.csv")
load_planners()
NM_CASES = cases_for("NM-heavy", SELECTED)


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_nm"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def built(manifest, out_dir):
    return {cond: load_json(build_condition(cond, NM_CASES, manifest, out_dir)) for cond in PER_TARGET}


def _meta(out_dir, cond, case):
    return load_json(variant_paths(out_dir, cond, case)["meta"])


def _added(out_dir, cond, case):
    """Added-card records joined with the full card from the built input."""
    built = {c["evidence_id"]: c for c in load_json(variant_paths(out_dir, cond, case)["input"])["evidence_cards"]}
    return [{**built[a["evidence_id"]], **a} for a in _meta(out_dir, cond, case)["added"]]


def _cards(manifest, case):
    return {c["evidence_id"]: c for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}


# ------------------------------------------------------------------ targets
def test_targets_are_rewritable_and_follow_the_rule(manifest):
    check = rewritable(manifest)
    elig = [r for r in read_csv(OUT / "eligible_steps.csv") if r["sd_eligible_all"] == "True"]
    total = 0
    for case in NM_CASES:
        t = load_targets(edit="NM", case=case)
        c = load_targets(edit="NM", case=case, role="control")
        assert 1 <= len(t) <= 4, case
        assert all(check(case, x) for x in t), case
        assert sorted(x["step_id"] for x in t + c) == sorted(r["step_id"] for r in elig if r["case"] == case)
        total += len(t)
    assert total == 22 and len(NM_CASES) == 11


def test_case_without_a_rewritable_step_is_left_out():
    # The Solr config POST's body is not logged, so there is nothing to make harmless.
    assert "CVE-2017-12629-RCE" not in NM_CASES
    assert not load_targets(edit="NM", case="CVE-2017-12629-RCE")
    assert "CVE-2017-12629-RCE" not in cases_for("RAND-8", SELECTED)


def test_every_rule_case_is_a_near_miss_case():
    assert set(RULES) == set(NM_CASES)


# ------------------------------------------------------------------ counts
@pytest.mark.parametrize("cond", sorted(PER_TARGET))
def test_counts(built, out_dir, cond):
    for row in built[cond]["incidents"]:
        case = row["original_benchmark_case_id"]
        targets = load_targets(edit="NM", case=case)
        assert row["n_added_cards"] == PER_TARGET[cond] * len(targets), case
        per_step = {}
        for a in _meta(out_dir, cond, case)["added"]:
            per_step[a["target_step"]] = per_step.get(a["target_step"], 0) + 1
        assert per_step == {t["step_id"]: PER_TARGET[cond] for t in targets}, case
    assert sum(r["n_added_cards"] for r in built[cond]["incidents"]) == 22 * PER_TARGET[cond]


def test_light_is_the_first_copies_of_heavy(manifest, built, out_dir):
    key = lambda a: (a["origin"], a["line"], a["content"])  # noqa: E731
    for case in NM_CASES:
        heavy = {key(a) for a in _meta(out_dir, "NM-heavy", case)["added"]}
        light = {key(a) for a in _meta(out_dir, "NM-light", case)["added"]}
        assert light < heavy, case
        inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
        plan = plan_near_miss(case, {}, inc, gt, condition="NM-heavy", context={"manifest": manifest})["added"]
        first = {}
        for x in plan:
            first.setdefault(x.target_step, []).append(key(x.card))
        assert light == {k for v in first.values() for k in v[:2]}, case


def test_plan_is_deterministic(manifest):
    case = "python-demo"
    inc = load_json(manifest.path_of(case, "input"))
    a = plan_near_miss(case, {}, inc, {}, condition="NM-heavy", context={"manifest": manifest})
    b = plan_near_miss(case, {}, inc, {}, condition="NM-heavy", context={"manifest": manifest})
    assert [x.card for x in a["added"]] == [x.card for x in b["added"]]


# ------------------------------------------------------------------ what a copy is
@pytest.mark.parametrize("case", NM_CASES)
def test_copy_is_anchor_with_only_the_attack_detail_and_time_changed(manifest, built, out_dir, case):
    """Rebuild every copy from its anchor and provenance: nothing else may differ."""
    cards = _cards(manifest, case)
    rules = {r.kind: r for r in RULES[case]}
    for a in _added(out_dir, "NM-heavy", case):
        p = a["provenance"]
        anchor = cards[p["anchor_evidence_id"]]
        assert p["anchor_evidence_id"] in split_ids(
            next(t["proof_ids"] for t in load_targets(edit="NM", case=case) if t["step_id"] == a["target_step"]))
        assert p["attack_detail"][:200] not in a["content"]
        assert (a["card_type"], a["source_type"]) == (anchor["card_type"], anchor["source_type"])
        rule = rules[p["rule"]]
        assert rule.detail(a["content"]) is None, "the copy must not carry an attack detail"
        assert p["harmless_value"] in rule.values
        if log_format(anchor) == "alert":
            assert a["origin"].rsplit("#node=", 1)[0] == anchor["origin"].rsplit("#node=", 1)[0]
            continue
        expect = shift_card(anchor, p["time_offset_s"], p["line_offset"])
        expect["content"] = rule.rewrite(expect["content"], p["harmless_value"])
        assert a["origin"] == anchor["origin"]
        assert a["line"] == anchor["line"] + p["line_offset"]
        assert (a["content"], a["timestamp"]) == (expect["content"], expect["timestamp"]), p
        if anchor["content"].startswith("{") and not anchor["content"].endswith("[truncated]"):
            assert list(json.loads(a["content"])) == list(json.loads(anchor["content"])), "same fields"


@pytest.mark.parametrize("case", ["excytin-incident-5.alert-only", "excytin-incident-55.alert-evidence"])
def test_alert_copy_is_same_alert_harmless_process(manifest, built, out_dir, case):
    cards = _cards(manifest, case)
    hidden_severity = 0
    for a in _added(out_dir, "NM-heavy", case):
        anchor = cards[a["provenance"]["anchor_evidence_id"]]
        new = _partial_json_fields(a["content"])  # DiagChain cuts alerts at 1200 characters
        old_text = anchor["content"]
        if "severity" in new:
            assert new["severity"] == "Informational"
        else:
            hidden_severity += 1
        for key in ("alert_name", "display_name", "alert_type", "compromised_entity"):
            assert f'"{key}": {json.dumps(new[key])}' in old_text, key
        assert new["alert_node_id"] == a["origin"].rsplit("#node=", 1)[1]
        ents = json.loads(new["entities"])
        assert set(ents) <= {"account", "host", "process"}
        assert ents["process"][0].endswith(a["provenance"]["harmless_value"]), "the harmless process is always visible"
        for acc in ents.get("account", []):
            assert acc in old_text
    assert hidden_severity <= 3, hidden_severity


def test_alert_copies_get_unused_node_ids(manifest, built, out_dir):
    for case in ("excytin-incident-5.alert-only", "excytin-incident-55.alert-evidence"):
        used = {c["origin"] for c in _incident_cards(manifest, case)}
        new = [a["origin"] for a in _meta(out_dir, "NM-heavy", case)["added"]]
        assert len(set(new)) == len(new) and not set(new) & used


@pytest.mark.parametrize("case", NM_CASES)
def test_lines_and_counters_are_unused_in_every_tier(manifest, built, out_dir, case):
    tier_cards = _incident_cards(manifest, case)
    used = {(c["origin"], c["line"]) for c in tier_cards if isinstance(c.get("line"), int)}
    keys = {card_key(c) for c in tier_cards}
    counter = re.compile(r'"(?:evt\.num|frame\.number)": "?(\d+)')
    used_counters = {(c["origin"], m.group(1)) for c in tier_cards if (m := counter.search(c["content"]))}
    for a in _meta(out_dir, "NM-heavy", case)["added"]:
        assert card_key(a) not in keys
        if isinstance(a["line"], int):
            assert (a["origin"], a["line"]) not in used
        m = counter.search(a["content"])
        if m:
            assert (a["origin"], m.group(1)) not in used_counters


def test_copies_stay_near_the_original(built, out_dir):
    for case in NM_CASES:
        for a in _meta(out_dir, "NM-heavy", case)["added"]:
            p = a["provenance"]
            fmt = "alert" if p["rule"].startswith("alert") else None
            gap = GAP[fmt] if fmt else max(v for k, v in GAP.items() if k != "alert")
            assert 0 < abs(p["time_offset_s"]) <= 4 * gap, p


def test_copies_stay_in_their_step_neighbourhood(manifest, built, out_dir):
    """The largest shift stays within half the time to the nearest card of another
    step on the streaming timeline (or at the format's finest time step)."""
    from targeted_edits.common import sorted_steps, step_evidence_ids
    from targeted_edits.near_miss import RESOLUTION, stream_clock

    for case in NM_CASES:
        inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
        clock = stream_clock(inc, gt)
        proof = {str(s["step_id"]): step_evidence_ids(s) for s in sorted_steps(gt)}
        for a in _meta(out_dir, "NM-heavy", case)["added"]:
            p = a["provenance"]
            sid = a["target_step"]
            t = clock[p["anchor_evidence_id"]]
            others = [clock[e] for o, ids in proof.items() if o != sid for e in ids - proof[sid] if clock.get(e) is not None]
            if not others:
                continue
            dist = min(abs(o - t) for o in others)
            fmt = "alert" if p["rule"].startswith("alert") else log_format(_cards(manifest, case)[p["anchor_evidence_id"]])
            assert abs(p["time_offset_s"]) <= max(dist / 2, 4 * RESOLUTION[fmt]) + 1e-6, (case, sid, p, dist)


def test_line_order_fallback_is_rare(built, out_dir):
    added = [a for case in NM_CASES for a in _meta(out_dir, "NM-heavy", case)["added"]]
    flagged = sum(not a["provenance"]["line_in_time_order"] for a in added)
    assert flagged / len(added) <= 0.15, f"{flagged}/{len(added)} copies out of time order"


def test_builds_pass_checks_and_copies_not_cited(built, out_dir):
    for cond in PER_TARGET:
        for case in NM_CASES:
            meta = _meta(out_dir, cond, case)
            assert meta["problems"] == [], (cond, case)
            assert meta["target_steps"] == [t["step_id"] for t in load_targets(edit="NM", case=case)]


# ------------------------------------------------------------------ helpers and known-bad
def test_shift_clock_keeps_format_and_carries():
    assert shift_clock("2025-01-09 23:59:59.900000000", 0.5) == "2025-01-10 00:00:00.400000000"
    assert shift_clock("00:00:00.25", -0.5) == "23:59:59.75"
    assert shift_clock("2025-05-30 17:03:20,453", -2) == "2025-05-30 17:03:18,453"
    assert shift_epoch("1736705590.295467000", -2) == "1736705588.295467000"
    with pytest.raises(ValueError):
        shift_clock("Jan 9 2025", 1)


def test_unknown_format_is_refused():
    with pytest.raises(ValueError, match="no time handler"):
        log_format({"evidence_id": "X", "content": "plain text with no clock"})


def test_step_without_anchor_is_refused(manifest):
    case = "CVE-2023-49070"  # G01: JVM socket calls only, nothing to make harmless
    cards = _cards(manifest, case)
    step = {"step_id": "G01", "proof_ids": "E0001;E0002;E0003"}
    assert not anchors(case, [cards[e] for e in split_ids(step["proof_ids"])])
    with pytest.raises(ValueError, match="no proof card carries a detail"):
        plan_step(case, step, cards, Ledger(_incident_cards(manifest, case)), 8)


def test_rejects_case_without_targets(manifest):
    with pytest.raises(ValueError, match="no near-miss targets"):
        plan_near_miss("CVE-2017-12629-RCE", {}, {"evidence_cards": []}, {}, condition="NM-heavy",
                       context={"manifest": manifest})


def test_harmless_alert_processes_have_no_backslash():
    from targeted_edits.near_miss import BENIGN_PROCESSES
    assert not any("\\" in p for p in BENIGN_PROCESSES), "a backslash breaks the escaped entities text"


def test_harmless_values_carry_no_attack_detail():
    for case, rules in RULES.items():
        for rule in rules:
            for v in rule.values:
                assert rule.detail(rule.rewrite(f"x {v} y", v) if rule.kind.endswith("parameter") else v) is None, (case, v)
