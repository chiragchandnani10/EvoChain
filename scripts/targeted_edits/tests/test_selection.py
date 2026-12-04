"""EVO-11 (1.4) case selection tests, run on the committed selected_cases.csv.

Rules as of Dec 3 (see STATUS.md decisions log and EVO-20):
* APT29 is dropped from the edits: its steps share proof cards, so single-step
  edits can't reach their intended label (10 of 84 look-alike and 8 of 67
  near-miss steps could).
* Look-alike logs run only on AutoLabel clean cases. Their donors come from the
  noisy sibling's background, which DiagChain sampled outside the attack span.
* Near-miss copies (which replaced suspicious decoys) need no donors, so they
  also run on ExCyTIn, where alert cards block look-alike logs.
* Coarse clocks (EVO-24) has its own list: steps OK in both models are its
  targets, and the near-miss list has only 10 of them. See ReportWriting 2.8.
"""
from __future__ import annotations

from collections import Counter

import pytest

from targeted_edits.eligibility import parse_edits
from targeted_edits.common import card_key, load_json, read_csv, resolve_path, sorted_steps, step_evidence_ids

from .conftest import RESULTS_REPO

OUT = RESULTS_REPO / "targeted_edits_out"
MIN_STEPS = 20


@pytest.fixture(scope="module")
def selected():
    return read_csv(OUT / "selected_cases.csv")


@pytest.fixture(scope="module")
def elig_by_case():
    out: dict[str, list[dict]] = {}
    for r in read_csv(OUT / "eligible_steps.csv"):
        out.setdefault(r["case"], []).append(r)
    return out


def _n(rows, col):
    return sum(r[col] == "True" for r in rows)


def _uses(c, code):
    return code in parse_edits(c["edits"])


def _ok_both(r):
    return all(v == "OK" for k, v in r.items() if k.startswith("label_"))


def test_each_case_meets_rules(selected, elig_by_case):
    assert len({c["case"] for c in selected}) == len(selected)
    for c in selected:
        rows = elig_by_case[c["case"]]
        assert c["noise_tier"] in {"clean", "noisy"}, "raw cases can't be edited"
        assert int(c["n_evidence_cards"]) <= 1000, "skip the 1,500-card raw cases"
        assert c["edits"] in {"LA+NM", "LA+NM+CLK", "NM", "CLK"}
        assert int(c["la_steps"]) == _n(rows, "la_eligible_all")
        assert int(c["sd_steps"]) == _n(rows, "sd_eligible_all")
        assert int(c["clk_steps"]) == sum(_ok_both(r) for r in rows)
        if _uses(c, "NM"):
            assert int(c["sd_steps"]) >= 1
        if _uses(c, "LA"):
            assert _uses(c, "NM") and int(c["la_steps"]) >= 1
        if _uses(c, "CLK"):
            assert int(c["clk_steps"]) >= 1
        assert c["selection_reason"].strip()


def test_no_apt29(selected):
    assert not any(c["dataset"] == "mordor-apt29" for c in selected)


def test_no_shared_proof_cards(selected, elig_by_case):
    """Each proof card belongs to exactly one step, so an edit on one step can't spill onto another."""
    for c in selected:
        if not (_uses(c, "NM") or _uses(c, "LA")):
            continue  # coarse clocks edits the whole case, so sharing doesn't matter
        cnt = Counter(i for r in elig_by_case[c["case"]] for i in r["proof_ids"].split(";"))
        shared = sorted(i for i, n in cnt.items() if n > 1)
        assert not shared, f"{c['case']}: proof cards shared between steps: {shared[:5]}"


def test_lookalike_cases_have_sibling_donors(selected, manifest):
    """Look-alike cases are AutoLabel clean, and the noisy sibling has background lines not in the case."""
    for c in selected:
        if not _uses(c, "LA"):
            continue
        assert (c["dataset"], c["noise_tier"]) == ("autolabel", "clean"), c["case"]
        sib = manifest.tier_row(c["source_incident_id"], "noisy")
        assert sib is not None, c["case"]
        case_keys = {card_key(x) for x in load_json(resolve_path(manifest.row(c["case"])["input"]))["evidence_cards"]}
        sib_gt = load_json(resolve_path(sib["ground_truth"]))
        sib_proof = set().union(*[step_evidence_ids(s) for s in sorted_steps(sib_gt)])
        donors = [x for x in load_json(resolve_path(sib["input"]))["evidence_cards"]
                  if x["evidence_id"] not in sib_proof and card_key(x) not in case_keys]
        assert len(donors) >= 9, f"{c['case']}: only {len(donors)} sibling background lines"


def test_totals_meet_minimum(selected):
    assert sum(_uses(c, "NM") for c in selected) >= 10
    assert sum(int(c["la_steps"]) for c in selected if _uses(c, "LA")) >= MIN_STEPS
    assert sum(int(c["sd_steps"]) for c in selected if _uses(c, "NM")) >= MIN_STEPS
    assert sum(int(c["clk_steps"]) for c in selected if _uses(c, "CLK")) >= MIN_STEPS


def test_clocks_mixes_sources(selected):
    clk = [c for c in selected if _uses(c, "CLK")]
    assert {c["dataset"] for c in clk} == {"autolabel", "excytin"}


def test_mixes_sources(selected):
    assert {c["dataset"] for c in selected} == {"autolabel", "excytin"}
    assert any(int(c["n_gold_steps"]) >= 20 for c in selected), "include some long cases"


def test_selection_rebuilds_from_case_choice(selected):
    """selected_cases.csv is exactly what case_choice.csv (the decision record) produces."""
    from targeted_edits.eligibility import fixed_cases

    rebuilt = fixed_cases(read_csv(OUT / "eligible_steps.csv"), read_csv(OUT / "case_choice.csv"))
    assert [c["case"] for c in rebuilt] == [c["case"] for c in selected]
    for a, b in zip(rebuilt, selected):
        assert {k: str(v) for k, v in a.items()} == {k: b[k] for k in a}
