"""Replay check (EVO-26) on freshly built conditions. Counts are exact only on x86_64;
these tests check what holds on any machine."""
from __future__ import annotations

import shutil

import pytest

from targeted_edits.common import benchmark_dir
from targeted_edits.generator import build_condition, load_planners
from targeted_edits.replay import replay, summarize

load_planners()
CASES = {"NM-heavy": ["CVE-2024-36401", "CVE-2019-9053"], "RAND-8": ["CVE-2024-36401"],
         "CLK-heavy": ["excytin-incident-38.alert-only"]}


@pytest.fixture(scope="module")
def rows(manifest):
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_replay"
    shutil.rmtree(d, ignore_errors=True)
    try:
        for cond, cases in CASES.items():
            build_condition(cond, cases, manifest, d)
        yield replay(d, manifest, list(CASES))
    finally:
        shutil.rmtree(d, ignore_errors=True)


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
    nm = [r for r in rows if r["condition"] == "NM-heavy" and r["role"] == "target"]
    assert nm and all(r["passed"] is True for r in nm), nm
    assert summarize(rows)["NM-heavy/target"]["copy_alongside"] > 0
