"""EVO-12 (1.3) query log tests."""
from __future__ import annotations

import platform

import pytest

from targeted_edits.common import as_evidence_ids, load_json, read_csv, resolve_path, sorted_steps, step_evidence_ids
from targeted_edits.query_log import log_run_dir

from .conftest import BASELINES, RESULTS_REPO

SAMPLE_CASES = ["CVE-2024-36401.mixed-log", "CVE-2023-38646", "excytin-incident-38.alert-evidence"]


@pytest.fixture(scope="module")
def qlog(manifest):
    return {model: log_run_dir(run_dir, model, manifest) for model, run_dir in BASELINES.items()}


def _trace(model, case):
    run_dir = BASELINES[model]
    row = next(r for r in read_csv(run_dir / "summary.csv") if r["benchmark_case_id"] == case)
    return load_json(resolve_path(row["trace"], run_dir))


@pytest.mark.parametrize("model", sorted(BASELINES))
@pytest.mark.parametrize("case", SAMPLE_CASES)
def test_every_query_in_sample_trace_is_logged(qlog, model, case):
    obs = _trace(model, case)["observations"]
    rows = [r for r in qlog[model] if r["case"] == case]
    assert len(rows) == len(obs)
    for r, o in zip(rows, obs):
        assert r["query_intent"] == o["query_intent"]
        assert str(r["turn"]) == str(o["turn"])


@pytest.mark.parametrize("model", sorted(BASELINES))
def test_returned_ids_match_trace(qlog, model):
    by_case: dict[str, list] = {}
    for r in qlog[model]:
        by_case.setdefault(r["case"], []).append(r)
    assert len(by_case) == 69
    n = 0
    for case, rows in by_case.items():
        obs = _trace(model, case)["observations"]
        assert [r["obs_index"] for r in rows] == list(range(len(obs)))
        for r, o in zip(rows, obs):
            assert r["returned_ids"] == as_evidence_ids(o["selected_evidence_ids"])
            n += 1
    assert n == len(qlog[model])


def test_empty_first_search_count_is_48(qlog):
    rows = [r for m in qlog for r in qlog[m]]
    assert sum(r["first_search_empty"] for r in rows) == 48
    for r in rows:
        if r["first_search_empty"]:  # effective_query is the note's fallback_query (sometimes equal to query_intent)
            assert r["effective_query"].strip()
        elif r["action_type"] == "query_evidence":
            assert r["effective_query"] == r["query_intent"]


def test_action_types_and_proof_flags(qlog, manifest):
    gold_cache: dict[str, list[set[str]]] = {}
    for m in qlog:
        for r in qlog[m]:
            assert r["action_type"] in {"query_evidence", "inspect_evidence", "expand_entity", "check_ordering"}
            assert r["replayable"] == (r["action_type"] == "query_evidence")
            if r["case"] not in gold_cache:
                gt = load_json(manifest.path_of(r["case"], "ground_truth"))
                gold_cache[r["case"]] = [step_evidence_ids(s) for s in sorted_steps(gt)]
            gold = gold_cache[r["case"]]
            returned = set(r["returned_ids"])
            assert set(r["returned_proof_ids"]) == returned & set().union(*gold)
            assert r["found_gold_indexes"] == [i for i, p in enumerate(gold) if p & returned]


def _replays(qlog, manifest):
    from targeted_edits.replay import ecrag_ids, state_for

    for m in qlog:
        for r in qlog[m]:
            if r["replayable"]:
                yield r, ecrag_ids(state_for(manifest.row(r["case"])), r["effective_query"])


@pytest.mark.skipif(
    platform.machine() not in {"x86_64", "AMD64"},
    reason="ECRAG ranks with numpy argsort (unstable, SIMD-dependent tie order); the baselines ran on x86_64, "
    "so exact replay only holds there. On arm64, 215/264 lists match exactly. Run on the VM.",
)
def test_replay_reproduces_logged_ids_exactly(qlog, manifest):
    """Re-sending effective_query to ECRAG on the unedited case gives the logged IDs (needed by 3.1 and 4.2)."""
    results = list(_replays(qlog, manifest))
    assert len(results) == 264
    bad = [(r["model"], r["case"], r["turn"]) for r, got in results if got != r["returned_ids"]]
    assert not bad, f"{len(bad)}/264 replays differ: {bad[:5]}"


def test_replay_agrees_on_found_proof(qlog, manifest):
    """Platform-independent: whether each step's proof is in the top 32 matches the log."""
    selected = {r["case"] for r in read_csv(RESULTS_REPO / "targeted_edits_out" / "selected_cases.csv")}
    gold_cache: dict[str, list[set[str]]] = {}
    n = agree = 0
    for r, got in _replays(qlog, manifest):
        if r["case"] not in gold_cache:
            gt = load_json(manifest.path_of(r["case"], "ground_truth"))
            gold_cache[r["case"]] = [step_evidence_ids(s) for s in sorted_steps(gt)]
        found = [i for i, p in enumerate(gold_cache[r["case"]]) if p & set(got)]
        n += 1
        if found == r["found_gold_indexes"]:
            agree += 1
        else:
            assert r["case"] not in selected, f"proof-level replay mismatch on selected case {r['case']} turn {r['turn']}"
    assert n == 264 and agree / n >= 0.97, f"{agree}/{n}"
