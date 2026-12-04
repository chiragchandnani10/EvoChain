"""EVO-9 (1.1) step labeler tests."""
from __future__ import annotations

import importlib.util
from collections import Counter

import pytest

from targeted_edits.common import benchmark_dir, load_json, read_csv, resolve_path, sorted_steps, step_evidence_ids
from targeted_edits.labels import label_run_dir, order_ok_for_gold, stage_for_step

from .conftest import BASELINES

ALLOWED = {"S0", "E1", "E2", "E3", "E4", "OK"}

# Hand check against the rollouts (proof cards vs. "Retrieved evidence" lines vs. the
# final prediction's citations and order), done Dec 3 for EVO-9.
HAND_CHECKED = {
    ("gpt-oss-120b", "CVE-2024-36401.mixed-log"): ["E3", "E1"],  # G01 saw E0006+E0007, cited only E0006; G02 never retrieved
    ("qwen3.8-27b", "CVE-2024-36401.mixed-log"): ["E1", "E2"],   # G01 never retrieved; G02 saw E0042, never cited
    ("gpt-oss-120b", "CVE-2023-38646"): ["E4", "E4", "OK"],      # G01->P1, G02->P0: swapped
    ("qwen3.8-27b", "CVE-2023-38646"): ["E3", "E3", "OK"],       # E0005 / E0006 seen but not cited
    ("gpt-oss-120b", "excytin-incident-38.alert-evidence"): ["E4", "E4", "E2", "OK"],  # G001->P6, G002->P5; E0087 unused
    ("qwen3.8-27b", "excytin-incident-38.alert-evidence"): ["OK", "OK", "OK", "E1"],   # E0102 never retrieved
    # Selected cases (EVO-11), hand-checked Dec 3 from the rollouts' "Retrieved evidence" lines,
    # the prediction's citations, and the answer key; 84/84 steps agreed.
    ("gpt-oss-120b", "CVE-2023-38646.mixed-log"): ["E3", "E2", "E3"],  # E0032 seen, never cited; G02 E0033 seen only
    ("qwen3.8-27b", "CVE-2023-38646.mixed-log"): ["E3", "E2", "E3"],   # same pattern; G03 cites 4 of 6 seen touch cards
    ("gpt-oss-120b", "CVE-2021-26120-lab.mixed-log"):
        "OK OK E3 E4 E3 E3 OK E1 E1 E1 OK E1 E1".split(),  # G04 -> P0 after G03 -> P1: inverted
    ("qwen3.8-27b", "CVE-2021-26120-lab.mixed-log"):
        "OK OK E2 OK E3 E3 E3 OK E1 E1 E1 E1 E1".split(),  # G03 saw E0060, cited nothing
    ("gpt-oss-120b", "mordor-apt29-day1.L-noisy"):
        "E3 E4 E2 E4 E3 E4 E4 E2 E3 E4 E1 E2 E2 E3 E2 E2 E1 E4 E1 E1 E3 E3 E3 OK E2 E2".split(),
    ("qwen3.8-27b", "mordor-apt29-day1.L-noisy"):
        "E1 E3 E3 E3 E3 E3 E3 E3 E3 E1 E2 E4 E4 E1 E4 E3 E2 E3 E4 E4 E3 E1 E4 E1 E4 E4".split(),
}


def _by_case(rows):
    out: dict[str, list[dict]] = {}
    for r in rows:
        out.setdefault(r["case"], []).append(r)
    return out


@pytest.mark.parametrize("key", sorted(HAND_CHECKED), ids=lambda k: f"{k[0]}:{k[1]}")
def test_matches_hand_check(baseline_labels, key):
    model, case = key
    rows = sorted(_by_case(baseline_labels[model])[case], key=lambda r: r["gold_index"])
    assert [r["label"] for r in rows] == HAND_CHECKED[key]


@pytest.mark.parametrize("model", sorted(BASELINES))
def test_every_gold_step_gets_exactly_one_label(baseline_labels, manifest, model):
    rows = baseline_labels[model]
    by_case = _by_case(rows)
    assert len(by_case) == 69
    for case, case_rows in by_case.items():
        n_gold = len(sorted_steps(load_json(manifest.path_of(case, "ground_truth"))))
        assert sorted(r["gold_index"] for r in case_rows) == list(range(n_gold)), case
        assert all(r["label"] in ALLOWED for r in case_rows), case


@pytest.mark.parametrize("model", sorted(BASELINES))
def test_label_counts_add_up(baseline_labels, manifest, model):
    rows = baseline_labels[model]
    total_gold = sum(len(sorted_steps(load_json(manifest.path_of(c, "ground_truth")))) for c in _by_case(rows))
    counts = Counter(r["label"] for r in rows)
    assert sum(counts.values()) == len(rows) == total_gold == 849
    assert all(r["run_outcome"] == "run_ok" for r in rows)


@pytest.mark.parametrize("model", sorted(BASELINES))
def test_proof_ids_match_answer_key(baseline_labels, manifest, model):
    for case, case_rows in _by_case(baseline_labels[model]).items():
        gold = sorted_steps(load_json(manifest.path_of(case, "ground_truth")))
        for r in case_rows:
            assert set(r["proof_ids"]) == step_evidence_ids(gold[r["gold_index"]])


def _upstream():
    import sys

    scripts = benchmark_dir() / "analysis_scripts"
    sys.path.insert(0, str(scripts))  # it imports its sibling figure_style
    try:
        spec = importlib.util.spec_from_file_location("upstream_rq2", scripts / "analyze_rq2_failure_anatomy_from_rq1.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(scripts))
    return mod


@pytest.mark.parametrize("model", sorted(BASELINES))
def test_identical_to_upstream_rq2_logic(baseline_labels, manifest, model):
    """Recompute every stage with DiagChain's own functions (not our vendored copies)."""
    up = _upstream()
    run_dir = BASELINES[model]
    ours = {(r["case"], r["gold_index"]): r["stage"] for r in baseline_labels[model]}
    checked = 0
    for row in read_csv(run_dir / "summary.csv"):
        case = row["benchmark_case_id"]
        pred = load_json(resolve_path(row["prediction"], run_dir))
        trace = load_json(resolve_path(row["trace"], run_dir))
        metrics = load_json(resolve_path(row["metrics"], run_dir))
        gt = load_json(manifest.path_of(case, "ground_truth"))
        inp = load_json(manifest.path_of(case, "input"))
        gold = up.sorted_steps(gt)
        pred_evs = [up.step_evidence_ids(s) for s in up.sorted_steps(pred)]
        observed = up.selected_evidence_ids(pred, trace)
        cited = up.cited_evidence_ids(pred, include_edges=False)
        g2p = {int(m["gold_index"]): int(m["pred_index"]) for m in metrics.get("ceaf_matches", [])}
        for gi, g in enumerate(gold):
            ev = up.step_evidence_ids(g)
            if gi not in g2p and ev:
                ov = [(len(ev & pe), pi) for pi, pe in enumerate(pred_evs) if ev & pe]
                if ov:
                    g2p[gi] = sorted(ov, key=lambda t: (-t[0], t[1]))[0][1]
        for gi, g in enumerate(gold):
            stage, _ = up.stage_for_step(
                up.step_evidence_ids(g), up.evidence_cards(inp), observed, pred_evs, cited, up.order_ok_for_gold(gi, g2p)
            )
            assert ours[(case, gi)] == stage, (case, gi)
            checked += 1
    assert checked == 849


# --------------------------------------------------- unit: rule precedence
def test_stage_precedence():
    gold, inp = {"E1", "E2"}, {"E1", "E2", "E3"}
    assert stage_for_step(gold, {"E3"}, set(), [], set(), True) == "S0_uncoverable"
    assert stage_for_step(gold, inp, {"E3"}, [], {"E3"}, False) == "E1_evidence_not_observed"
    assert stage_for_step(gold, inp, {"E1"}, [], {"E3"}, False) == "E2_observed_unused"
    assert stage_for_step(gold, inp, {"E1", "E2"}, [], {"E1"}, False) == "E3_partial_attribution"
    assert stage_for_step(gold, inp, {"E1", "E2"}, [], {"E1", "E2"}, False) == "E4_misordered"
    assert stage_for_step(gold, inp, {"E1", "E2"}, [], {"E1", "E2"}, True) == "correct"
    # an unobserved proof card does not count against attribution
    assert stage_for_step(gold, inp, {"E1"}, [], {"E1"}, True) == "correct"


def test_order_ok_for_gold():
    assert order_ok_for_gold(0, {0: 1, 1: 0}) is False
    assert order_ok_for_gold(0, {0: 0, 1: 1}) is True
    assert order_ok_for_gold(2, {0: 0, 1: 1}) is True  # unmatched step is never misordered
    assert order_ok_for_gold(1, {1: 3, 2: 3}) is True  # ties are not inversions


# ------------------------------------------------------------------ edited cases (near-miss copies)
@pytest.fixture(scope="module")
def edited(manifest):
    import shutil

    from targeted_edits.generator import build_condition, load_planners

    load_planners()
    out = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_labels"
    shutil.rmtree(out, ignore_errors=True)
    rows = {cond: load_json(build_condition(cond, ["CVE-2023-51467"], manifest, out))["incidents"][0]
            for cond in ("NM-heavy", "RAND-8")}
    yield rows
    shutil.rmtree(out, ignore_errors=True)


def _label(row, swap):
    """Label a perfect prediction of the edited case, with the target step's citations
    replaced by ``swap(real_proof, copies)``; every card counts as seen."""
    from targeted_edits.labels import edit_context, label_case

    inc, gt = load_json(resolve_path(row["input"])), load_json(resolve_path(row["ground_truth"]))
    ctx = edit_context(row)
    steps = []
    for s in sorted_steps(gt):
        ev = step_evidence_ids(s)
        copies = ctx["by_step"].get(str(s["step_id"]), set())
        steps.append({"step_id": s["step_id"], "order": s["order"], "evidence_ids": sorted(swap(ev, copies) if copies else ev)})
    pred = {"attack_chain": steps,
            "metadata": {"retrieval_note": {"selected_evidence_ids": [c["evidence_id"] for c in inc["evidence_cards"]]}}}
    ceaf = {"ceaf_matches": [{"gold_index": i, "pred_index": i} for i in range(len(steps))]}  # as DiagChain matches it
    return label_case(model="m", summary_row=None, manifest_row=row, incident=inc, gt=gt, prediction=pred,
                      trace=None, metrics=ceaf), ctx


@pytest.mark.parametrize("swap,outcome,label", [
    (lambda real, cp: real, "real_only", "OK"),
    (lambda real, cp: real | set(sorted(cp)[:1]), "copy_and_real", "OK"),  # invisible to E1-E4: the reason for the column
    (lambda real, cp: set(sorted(cp)[:1]), "copy_only", "E2"),
])
def test_copy_outcome_columns(edited, swap, outcome, label):
    rows, ctx = _label(edited["NM-heavy"], swap)
    targets = [r for r in rows if r["target_role"] == "target"]
    assert targets and all(r["condition"] == "NM-heavy" and r["original_case"] == "CVE-2023-51467" for r in rows)
    for r in targets:
        assert len(r["step_added_ids"]) == 8
        assert r["copy_outcome"] == outcome and r["label"] == label, r
        assert (len(r["matched_step_added_ids"]) > 0) == (outcome != "real_only")
        assert set(r["matched_step_added_ids"]) <= set(r["cited_added_ids"]) <= set(r["observed_added_ids"])
    for r in rows:
        if r["target_role"] != "target":
            assert r["step_added_ids"] == [] and r["copy_outcome"] == ""


def test_copy_outcome_values():
    from targeted_edits.labels import copy_outcome

    assert copy_outcome({"E1"}, set(), {"E1"}) == ""
    assert copy_outcome({"E1"}, {"E9"}, None) == "unmatched"
    assert copy_outcome({"E1"}, {"E9"}, {"E5"}) == "neither"


def test_random_lines_cited_are_counted_for_the_case(edited):
    from targeted_edits.labels import edit_context

    row = edited["RAND-8"]
    added = sorted(edit_context(row)["added"])
    rows, _ = _label(row, lambda real, cp: real)
    assert rows[0]["case_cited_added_ids"] == [] and all(r["copy_outcome"] == "" for r in rows)
    # random lines aim at no step: cite one by hand
    inc, gt = load_json(resolve_path(row["input"])), load_json(resolve_path(row["ground_truth"]))
    from targeted_edits.labels import label_case
    steps = [{"step_id": s["step_id"], "order": s["order"], "evidence_ids": sorted(step_evidence_ids(s))} for s in sorted_steps(gt)]
    steps[0]["evidence_ids"].append(added[0])
    rows = label_case(model="m", summary_row=None, manifest_row=row, incident=inc, gt=gt,
                      prediction={"attack_chain": steps}, trace=None, metrics={})
    assert all(r["case_cited_added_ids"] == [added[0]] for r in rows)
    assert {r["target_role"] for r in rows} >= {"target"}


def test_unedited_case_has_empty_edit_columns(manifest):
    from targeted_edits.labels import label_case

    case = "CVE-2023-51467"
    inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
    rows = label_case(model="m", summary_row=None, manifest_row=manifest.row(case), incident=inc, gt=gt,
                      prediction={"attack_chain": sorted_steps(gt)}, trace=None, metrics={})
    assert all("copy_outcome" not in r and "condition" not in r for r in rows)
