"""Look-alike logs, search-only (EVO-19)."""
from __future__ import annotations

import shutil

import pytest

from targeted_edits.common import benchmark_dir, card_key, load_json, read_csv
from targeted_edits.donors import attack_spans, build_pool, content_tokens, gold_keys_for_incident
from targeted_edits.generator import build_condition, load_planners, variant_paths
from targeted_edits.lookalike import CASES, MAX_TARGETS, OUT, PER_TARGET, analyse, plan_case, targets_for

load_planners()
SAMPLE = ["CVE-2023-51467", "excytin-incident-5.alert-only"]


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_la"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def built(manifest, out_dir):
    for cond in PER_TARGET:
        build_condition(cond, SAMPLE, manifest, out_dir)
    return out_dir


def test_cases_cover_the_three_sources(manifest):
    assert {manifest.row(c)["dataset"] for c in CASES["autolabel"]} == {"autolabel"}
    assert len(CASES["autolabel"]) == 10 and len(CASES["excytin"]) == 2 and len(CASES["apt29"]) == 2
    elig = read_csv(OUT / "eligible_steps.csv")
    for cs in CASES.values():
        for case in cs:
            t, c = targets_for(case, elig)
            assert 1 <= len(t) <= MAX_TARGETS, case
            assert not {x["step_id"] for x in t} & {x["step_id"] for x in c}


@pytest.mark.parametrize("case", SAMPLE)
def test_inserted_cards_are_unmodified_benign_donors(manifest, built, case):
    row = manifest.row(case)
    gold = gold_keys_for_incident(manifest, row["source_incident_id"])
    case_keys = {card_key(c) for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
    pool = build_pool(manifest, case)
    for cond in PER_TARGET:
        meta = load_json(variant_paths(built, cond, case)["meta"])
        cards = {c["evidence_id"]: c for c in load_json(variant_paths(built, cond, case)["input"])["evidence_cards"]}
        assert meta["problems"] == []
        for a in meta["added"]:
            p = a["provenance"]
            src = {c["evidence_id"]: c for c in load_json(manifest.path_of(p["source_case"], "input"))["evidence_cards"]}
            s, c = src[p["source_evidence_id"]], cards[a["evidence_id"]]
            for k in ("origin", "line", "timestamp", "content", "card_type", "source_type"):
                assert c.get(k) == s.get(k), (case, k, "a look-alike is a real line, unchanged")
            assert card_key(s) not in case_keys and card_key(s) not in gold
            assert not content_tokens(s["content"]) & pool.attack_tokens, "leaks the payload"


@pytest.mark.parametrize("case", SAMPLE)
def test_count_matches_strength(manifest, built, case):
    plan = plan_case(manifest, case, {})
    for cond, n in PER_TARGET.items():
        meta = load_json(variant_paths(built, cond, case)["meta"])
        per = {}
        for a in meta["added"]:
            per[a["target_step"]] = per.get(a["target_step"], 0) + 1
        for t in plan["targets"]:
            expect = min(n, len(t["donors"]))
            assert per.get(t["step_id"], 0) == expect, (case, cond, t["step_id"])
            assert expect == n or len(t["donors"]) < n


def test_light_is_the_top_of_heavy(manifest, built):
    for case in SAMPLE:
        heavy = load_json(variant_paths(built, "LA-heavy", case)["meta"])["added"]
        light = load_json(variant_paths(built, "LA-light", case)["meta"])["added"]
        key = lambda a: (a["target_step"], a["provenance"]["source_evidence_id"])  # noqa: E731
        assert {key(a) for a in light} <= {key(a) for a in heavy}
        assert all(a["provenance"]["rank"] < PER_TARGET["LA-light"] for a in light)


def test_donors_never_reused_across_targets(manifest):
    for case in SAMPLE:
        keys = [card_key(d["card"]) for t in plan_case(manifest, case, {})["targets"] for d in t["donors"]]
        assert len(keys) == len(set(keys))


@pytest.mark.parametrize("case", SAMPLE)
def test_known_bad_payload_donor_is_rejected(manifest, case):
    """Known-bad (EVO-22): a look-alike that leaks the payload never enters the pool."""
    from targeted_edits.donors import _proof_cards, reject_reason

    row = manifest.row(case)
    pool = build_pool(manifest, case)
    gold = gold_keys_for_incident(manifest, row["source_incident_id"])
    spans = attack_spans(manifest, row["source_incident_id"])
    proof = _proof_cards(row)[0]
    benign = pool.donors[0]
    tok = sorted(pool.attack_tokens)[0]
    args = (set(), gold, spans, pool.attack_tokens)
    assert reject_reason(benign, *args) is None
    assert reject_reason(proof, *args) == "gold_any_tier"
    leaky = dict(benign, content=benign["content"] + " " + tok, line=None)
    assert reject_reason(leaky, *args) == "attack_token"
    if spans:
        origin, (lo, hi) = next(iter(spans.items()))
        assert reject_reason(dict(benign, origin=origin, line=lo), *args) == "inside_attack_span"


def test_analysis_rows_report_targets_and_spillover(manifest, out_dir, monkeypatch):
    import targeted_edits.lookalike as la

    monkeypatch.setattr(la, "CASES", {"autolabel": ["CVE-2023-51467"], "excytin": [], "apt29": []})
    rows = analyse(manifest, out_dir)
    roles = {r["role"] for r in rows}
    assert roles == {"target", "control"} or roles == {"target"}
    for r in rows:
        assert r["searches_after"] <= r["searches_before"]
        assert r["strength"] in PER_TARGET
    summary = la.summarize(rows)
    assert {s["strength"] for s in summary} == set(PER_TARGET)
