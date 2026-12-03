"""EVO-11 (1.4) case selection tests, run on the committed selected_cases.csv."""
from __future__ import annotations

import pytest

from targeted_edits.common import read_csv

from .conftest import RESULTS_REPO

OUT = RESULTS_REPO / "targeted_edits_out"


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


def test_each_case_meets_rules(selected, elig_by_case, manifest):
    assert len({c["case"] for c in selected}) == len(selected)
    for c in selected:
        rows = elig_by_case[c["case"]]
        assert c["noise_tier"] in {"clean", "noisy"}, "raw cases can't take donor lines"
        assert int(c["n_evidence_cards"]) <= 1000, "skip the 1,500-card raw cases"
        assert _n(rows, "la_eligible_all") >= 1 and _n(rows, "sd_eligible_all") >= 1
        assert int(c["la_steps"]) == _n(rows, "la_eligible_all")
        assert int(c["sd_steps"]) == _n(rows, "sd_eligible_all")
        assert c["selection_reason"].strip()
        # the raw tier of the same incident (donor source) must exist
        assert manifest.tier_row(c["source_incident_id"], "raw") is not None, c["case"]


def test_totals_meet_minimum(selected):
    assert len(selected) >= 10
    assert sum(int(c["la_steps"]) for c in selected) >= 20
    assert sum(int(c["sd_steps"]) for c in selected) >= 20


def test_mixes_sources_and_tiers(selected):
    assert {c["dataset"] for c in selected} == {"autolabel", "excytin", "mordor-apt29"}
    assert {c["noise_tier"] for c in selected} == {"clean", "noisy"}
    assert any(int(c["n_gold_steps"]) >= 20 for c in selected), "include some long cases"


def test_selection_rebuilds_from_case_choice(selected):
    """selected_cases.csv is exactly what case_choice.csv (the decision record) produces."""
    from targeted_edits.eligibility import fixed_cases

    rebuilt = fixed_cases(read_csv(OUT / "eligible_steps.csv"), read_csv(OUT / "case_choice.csv"))
    assert [c["case"] for c in rebuilt] == [c["case"] for c in selected]
    for a, b in zip(rebuilt, selected):
        assert {k: str(v) for k, v in a.items()} == {k: b[k] for k in a}
