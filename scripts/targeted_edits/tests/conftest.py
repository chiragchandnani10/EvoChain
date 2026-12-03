"""Shared fixtures. Needs a DiagChain checkout: pass --benchmark-dir or set $DIAGCHAIN_BENCHMARK.

Run from the results repo:  DIAGCHAIN_BENCHMARK=../DiagChain <venv>/bin/python -m pytest scripts/targeted_edits/tests
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2]  # results repo scripts/
RESULTS_REPO = SCRIPTS.parent
RUNS = RESULTS_REPO / "runs"
BASELINES = {"gpt-oss-120b": RUNS / "gpt-oss-120b", "qwen3.8-27b": RUNS / "qwen3.8-27b_nothink"}

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def pytest_addoption(parser):
    parser.addoption("--benchmark-dir", default=None, help="DiagChain benchmark dir (or checkout root)")


def pytest_configure(config):
    from targeted_edits import common

    raw = config.getoption("--benchmark-dir") or os.environ.get(common.BENCHMARK_ENV)
    if not raw:
        raise pytest.UsageError(f"set ${common.BENCHMARK_ENV} or pass --benchmark-dir")
    common.set_benchmark_dir(raw)


@pytest.fixture(scope="session")
def manifest():
    from targeted_edits.common import Manifest

    return Manifest()


@pytest.fixture(scope="session")
def baseline_labels(manifest):
    """{model: [step label rows]} for both baselines, computed fresh."""
    from targeted_edits.labels import label_run_dir

    return {model: label_run_dir(run_dir, model, manifest) for model, run_dir in BASELINES.items()}
