"""Replay check (EVO-26) on freshly built conditions. Counts are exact only on x86_64;
these tests check what holds on any machine."""
from __future__ import annotations

import shutil

import pytest

from targeted_edits.common import benchmark_dir
from targeted_edits.generator import build_condition, load_planners
from targeted_edits.replay import copy_summary, replay, summarize

load_planners()
CASES = {"NM-heavy": ["CVE-2024-36401", "CVE-2019-9053", "excytin-incident-5.alert-only"], "RAND-8": ["CVE-2024-36401"],
         "CLK-heavy": ["excytin-incident-38.alert-only"]}


@pytest.fixture(scope="module")
def run(manifest):
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_replay"
    shutil.rmtree(d, ignore_errors=True)
    try:
        for cond, cases in CASES.items():
            build_condition(cond, cases, manifest, d)
        copies: list = []
        yield replay(d, manifest, list(CASES), copies), copies
    finally:
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def rows(run):
    return run[0]


@pytest.fixture(scope="module")
def copies(run):
    return run[1]


def test_every_target_and_control_step_is_reported(rows):
    from targeted_edits.targets import load_targets

    for cond, cases in CASES.items():
        edit = "CLK" if cond.startswith("CLK") else "NM"
        for case in cases:
            want = {t["step_id"] for r in ("target", "control") for t in load_targets(edit=edit, case=case, role=r)}
            assert {r["step_id"] for r in rows if r["condition"] == cond and r["case"] == case} == want


def test_counts_are_consistent(rows):
    for r in rows:
        assert 0 <= r["proof_after"] <= r["searches_before"]
        if r["condition"].startswith("NM") and r["role"] == "target":
            assert r["copy_alongside"] <= r["proof_after"]
        else:
            assert r["copy_alongside"] == ""
        if r["condition"].startswith("RAND"):
            assert r["passed"] == ""


def test_clocks_never_lose_the_proof(rows):
    clk = [r for r in rows if r["condition"].startswith("CLK")]
    assert clk and all(r["passed"] is True for r in clk if r["searches_before"])


def test_small_near_miss_cases_pass(rows):
    nm = [r for r in rows if r["condition"] == "NM-heavy" and r["role"] == "target" and r["case"].startswith("CVE")]
    assert nm and all(r["passed"] is True for r in nm), nm
    assert summarize(rows)["NM-heavy/target"]["copy_alongside"] > 0


def test_copies_are_found_whenever_their_source_is_found_by_its_text(copies):
    """Behaviour: a near-miss copy competes with its source in search. Whenever ECRAG
    finds the source card by its own text, a copy is in the top 32 too (at least
    90% here; 97-99% on the full build), alerts included."""
    text = [r for r in copies if r["found_by"] == "text"]
    assert text, "no searches find a copied card by its text"
    assert sum(r["copy_found"] for r in text) >= 0.9 * len(text), copy_summary(copies)
    alerts = [r for r in text if r["case"] == "excytin-incident-5.alert-only"]
    assert alerts and sum(r["copy_found"] for r in alerts) >= 0.9 * len(alerts), alerts


def test_copies_cannot_follow_the_attackers_entity_links(copies):
    """Known limit, reported apart: when ECRAG reaches the source only through
    entities shared with other attack cards, a harmless copy (no attacker
    entities) is not found. In incident 5 this is 7 of 17 searches."""
    link = [r for r in copies if r["case"] == "excytin-incident-5.alert-only" and r["found_by"] == "link"]
    assert link and not any(r["copy_found"] for r in link)


def test_copy_rows_cover_every_copied_card(copies):
    assert {r["found_by"] for r in copies} <= {"text", "link"}
    for r in copies:
        assert r["condition"].startswith("NM")
