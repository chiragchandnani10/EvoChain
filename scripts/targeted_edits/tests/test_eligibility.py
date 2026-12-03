"""EVO-10 (1.2) eligible-steps table tests."""
from __future__ import annotations

import pytest

from targeted_edits.common import load_json, sorted_steps, step_evidence_ids
from targeted_edits.eligibility import eligible_steps

MODELS = ("gpt-oss-120b", "qwen3.8-27b")


@pytest.fixture(scope="module")
def elig(baseline_labels):
    rows = [r for model in MODELS for r in baseline_labels[model]]
    # the CLI reads labels back from CSV, where list cells are ';'-joined
    return eligible_steps([{**r, "proof_ids": ";".join(r["proof_ids"])} for r in rows])


def test_one_row_per_gold_step(elig):
    keys = [(r["case"], r["gold_index"]) for r in elig]
    assert len(keys) == len(set(keys)) == 849


def test_rules_hold_for_every_row(elig):
    for r in elig:
        labs = {m: r[f"label_{m}"] for m in MODELS}
        for m, lab in labs.items():
            assert r[f"la_eligible_{m}"] == (lab in {"E2", "E3", "E4", "OK"})
            assert r[f"sd_eligible_{m}"] == (lab in {"E3", "E4", "OK"})
            assert r[f"clock_eligible_{m}"] == (lab in {"E2", "E3", "E4", "OK"})
        assert r["la_eligible_all"] == all(r[f"la_eligible_{m}"] for m in MODELS)
        assert r["sd_eligible_all"] == all(r[f"sd_eligible_{m}"] for m in MODELS)
        assert r["sep_eligible_all"] == (r["sd_eligible_all"] and r["n_proof"] >= 2)
        # decoy-eligible implies look-alike-eligible
        assert not r["sd_eligible_all"] or r["la_eligible_all"]


def test_proof_ids_match_answer_key(elig, manifest):
    for r in elig:
        gold = sorted_steps(load_json(manifest.path_of(r["case"], "ground_truth")))[r["gold_index"]]
        assert set(r["proof_ids"]) == step_evidence_ids(gold)
        assert r["n_proof"] == len(r["proof_ids"])


def test_counts_add_up(elig, baseline_labels):
    for m in MODELS:
        n_not_e1 = sum(r["label"] != "E1" for r in baseline_labels[m])
        assert sum(r[f"la_eligible_{m}"] for r in elig) == n_not_e1
    strict_la = sum(r["la_eligible_all"] for r in elig)
    both_not_e1 = sum(all(r[f"label_{m}"] != "E1" for m in MODELS) for r in elig)
    assert strict_la == both_not_e1
    by_tier = {t: sum(r["la_eligible_all"] for r in elig if r["noise_tier"] == t) for t in ("clean", "noisy", "raw")}
    assert sum(by_tier.values()) == strict_la


def test_no_query_columns_without_query_log(elig):
    assert not any(k.startswith("queries_found") for k in elig[0])
