"""Edited cases in streaming mode (O3): copies arrive next to their source card."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from targeted_edits.common import benchmark_dir, load_json, read_csv
from targeted_edits.generator import build_condition, cases_for, load_planners

from .conftest import RESULTS_REPO

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "streaming"))
from stream_edits import check_case, plan_stream_windows  # noqa: E402

load_planners()
SELECTED = read_csv(RESULTS_REPO / "targeted_edits_out" / "selected_cases.csv")


@pytest.fixture(scope="module")
def results(manifest):
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest_stream"
    shutil.rmtree(d, ignore_errors=True)
    try:
        out = {}
        root = benchmark_dir().parents[1]
        for cond in ("NM-heavy", "RAND-8"):
            build_condition(cond, cases_for(cond, SELECTED), manifest, d)
            for vrow in load_json(d / f"{cond}_manifest.json")["incidents"]:
                out[(cond, vrow["original_benchmark_case_id"])] = check_case(
                    root, vrow, manifest.row(vrow["original_benchmark_case_id"]))
        yield out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_window_plan_matches_the_runner():
    assert plan_stream_windows(10) == [1] * 10
    sizes = plan_stream_windows(300)
    assert len(sizes) == 14 and sum(sizes) == 300 and max(sizes) <= 32
    assert sizes[0] <= sizes[5] <= sizes[13], "slow start"


def test_edits_keep_original_order_and_deliver_everything(results):
    for (cond, case), (rows, summary) in results.items():
        assert summary["original_order_kept"], (cond, case)
        assert all(r["delivered"] for r in rows), (cond, case)


def test_autolabel_copies_arrive_next_to_their_source(manifest, results):
    """Outside ExCyTIn alerts (one-second timestamps shared by many alerts), few
    copies have another step's card between them and their source card."""
    rows = [r for (cond, case), (rs, _) in results.items() if cond == "NM-heavy"
            and manifest.row(case)["dataset"] == "autolabel" for r in rs]
    far = sum(r["other_step_cards_between"] > 0 for r in rows)
    assert rows and far <= 0.15 * len(rows), f"{far}/{len(rows)}"
