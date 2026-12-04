"""Handoff package and completion check (EVO-31).

The baseline runs in diagchain_results/runs are the known-good set: the original
cases rerun with identical settings must pass the check. Each kind of bad run
(missing, unreadable, invalid, wrong model, wrong case or condition, changed
settings, stream order without clock alignment) must be caught.
"""
from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

import pytest

from targeted_edits import handoff as H

EXPECTED = H.OUT / "expected_runs.csv"
pytestmark = pytest.mark.skipif(not EXPECTED.exists(), reason="run `python -m targeted_edits.handoff make` first")


def _needs(*folders: str):
    missing = [f for f in folders if not any((H.RESULTS / "runs" / f).glob("*.prediction.json"))]
    return pytest.mark.skipif(bool(missing), reason=f"baseline runs not in this checkout: {missing}")


STATIC_BASE = _needs(*(b for _, b in H.MODELS.values()))
STREAM_BASE = _needs(H.STREAM_BASELINE)


def _rows(**match) -> list[dict]:
    return [r for r in csv.DictReader(open(EXPECTED)) if all(r[k] == v for k, v in match.items())]


# ------------------------------------------------------------------ launchers
@pytest.mark.parametrize("path", sorted((H.OUT / "launchers").glob("*.sh")), ids=lambda p: p.name)
def test_launcher_differs_from_its_baseline_only_in_manifest_output_and_comment(path):
    """Settings must match the baseline exactly (ticket 5.1): compare line by line."""
    streaming = path.name.startswith("run_stream_")
    model = "gpt-oss-120b" if "gpt-oss" in path.name else "qwen3.8-27b"
    cond = path.stem.split("_")[-1]
    text = H.launcher_text(H.base_path(model, streaming).read_text(), model=model, condition=cond, streaming=streaming)
    assert path.read_text() == text, "handed-off launcher is stale: rerun `handoff make`"
    base = [l for l in H.base_path(model, streaming).read_text().splitlines() if not l.startswith("# ")]
    new = [l for l in text.splitlines() if not l.startswith("# ")]
    assert len(base) == len(new)
    changed = [(a, b) for a, b in zip(base, new) if a != b]
    assert [a.split()[0] for a, _ in changed] == ["--manifest", "--output-dir"], changed
    assert f"targeted_edits/{cond}_manifest.json" in changed[0][1]
    assert changed[1][1].split()[1] == f"runs/{H.run_name(model, cond, streaming)}"


def test_every_condition_has_launchers_and_expected_runs(manifest):
    names = {p.name for p in (H.OUT / "launchers").glob("*.sh")}
    for model, cond, streaming in H.plan():
        name = f"run_{'stream_' if streaming else ''}edit_{model}_{cond}.sh"
        assert name in names
        rows = _rows(model=model, condition=cond, streaming=str(streaming))
        assert rows and {r["launcher"] for r in rows} == {name}
        assert len({r["case_id"] for r in rows}) == len(rows)


def test_expected_counts_match_the_design():
    for model in H.MODELS:
        static = _rows(model=model, streaming="False", optional="False")
        by = {c: len([r for r in static if r["condition"] == c]) for c in {r["condition"] for r in static}}
        assert by == {"NM-light": 11, "NM-heavy": 11, "RAND-8": 11, "CLK-light": 5, "CLK-heavy": 5, "ORIG-rerun": 16}
    assert len(_rows(streaming="True")) == 22 and {r["model"] for r in _rows(streaming="True")} == {"gpt-oss-120b"}


def test_reruns_cover_every_edited_case_unedited():
    edited = {r["original_case"] for r in _rows() if r["condition"] != H.RERUN}
    rerun = _rows(condition=H.RERUN, model="gpt-oss-120b")
    assert {r["case_id"] for r in rerun} == edited
    assert all(r["case_id"] == r["original_case"] for r in rerun)


def test_rerun_manifest_rows_are_the_main_manifest_rows(manifest):
    b = manifest.path_of  # noqa: F841  (fixture sets the benchmark dir)
    from targeted_edits.common import benchmark_dir, load_json
    bench = benchmark_dir()
    main = {r["benchmark_case_id"]: r for r in load_json(bench / H.MAIN_MANIFEST)["incidents"]}
    for r in load_json(bench / H.EDIT_DIR / f"{H.RERUN}_manifest.json")["incidents"]:
        assert r == main[r["benchmark_case_id"]]


def test_shipped_stream_orders_cover_the_streamed_cases_and_match_their_cards(manifest):
    from targeted_edits.common import benchmark_dir, load_json
    bench = benchmark_dir()
    for cond in H.STREAMED:
        for r in load_json(bench / H.EDIT_DIR / f"{cond}_manifest.json")["incidents"]:
            order = json.loads((H.OUT / "stream_orders" / f"{r['benchmark_case_id']}.stream_order.json").read_text())
            cards = {c["evidence_id"] for c in load_json(bench.parents[1] / r["input"])["evidence_cards"]}
            assert set(order["order"]) == cards, "the runner ignores an order whose cards don't match"


def test_build_fingerprint_matches_and_catches_a_changed_file(manifest, tmp_path, monkeypatch):
    from targeted_edits.common import benchmark_dir, load_json
    bench = benchmark_dir()
    want = load_json(H.OUT / "build_fingerprint.json")
    assert H.fingerprint(bench) == want
    some = sorted(p for p in H.build_files(bench) if p.suffix == ".json" and "_manifest" not in p.name)[0]
    fake = tmp_path / H.EDIT_DIR
    shutil.copytree(bench / H.EDIT_DIR, fake)
    target = fake / some.relative_to(bench / H.EDIT_DIR)
    target.write_text(target.read_text() + " ")
    got = H.fingerprint(tmp_path)
    assert {k for k in want if want[k] != got.get(k)} == {str(some.relative_to(bench / H.EDIT_DIR))}


# ------------------------------------------------------------------ completion check
def _fake_root(tmp_path: Path, model: str, cond: str = H.RERUN, streaming: bool = False, src: str | None = None) -> Path:
    """Lay the real baseline runs out as if they were this condition's runs."""
    src_dir = H.RESULTS / "runs" / (src or (H.STREAM_BASELINE if streaming else H.MODELS[model][1]))
    dst = tmp_path / "runs" / H.run_name(model, cond, streaming)
    dst.mkdir(parents=True)
    for r in _rows(model=model, condition=cond, streaming=str(streaming)):
        orig_stem = H.stem(r["original_case"], src_model(src) if src else model, streaming)
        for kind in ("prediction", "trace", "metrics"):
            p = src_dir / f"{orig_stem}.{kind}.json"
            if p.exists():
                shutil.copy(p, dst / f"{r['stem']}.{kind}.json")
    return tmp_path


def src_model(folder: str) -> str:
    return "qwen3.8-27b" if folder.startswith("qwen") else "gpt-oss-120b"


@STATIC_BASE
@pytest.mark.parametrize("model", list(H.MODELS))
def test_baseline_runs_pass_as_original_case_reruns(tmp_path, model):
    rows = H.check(_fake_root(tmp_path, model), [H.RERUN])
    rows = [r for r in rows if r["model"] == model]
    assert len(rows) == 16
    assert {r["status"] for r in rows} <= {"ok", "output_cap"}, [(r["case_id"], r["status"], r["detail"]) for r in rows]


@STATIC_BASE
def test_missing_and_unreadable_runs_are_caught(tmp_path):
    root = _fake_root(tmp_path, "gpt-oss-120b")
    rows = _rows(model="gpt-oss-120b", condition=H.RERUN)
    d = root / rows[0]["output_dir"]
    (d / f"{rows[0]['stem']}.prediction.json").unlink()
    (d / f"{rows[1]['stem']}.trace.json").write_text("{not json")
    got = {r["case_id"]: r["status"] for r in H.check(root, [H.RERUN]) if r["model"] == "gpt-oss-120b"}
    assert got[rows[0]["case_id"]] == "missing" and got[rows[1]["case_id"]] == "unreadable"


@STATIC_BASE
def test_schema_invalid_run_is_caught(tmp_path):
    root = _fake_root(tmp_path, "gpt-oss-120b")
    r = _rows(model="gpt-oss-120b", condition=H.RERUN)[0]
    p = root / r["output_dir"] / f"{r['stem']}.metrics.json"
    m = json.loads(p.read_text())
    m["metrics"]["schema_valid"] = 0.0
    p.write_text(json.dumps(m))
    got = {x["case_id"]: x["status"] for x in H.check(root, [H.RERUN]) if x["model"] == "gpt-oss-120b"}
    assert got[r["case_id"]] == "invalid"


@STATIC_BASE
def test_run_by_the_other_model_is_caught(tmp_path):
    """qwen outputs placed in the gpt-oss folder (a mixed-up launcher)."""
    root = _fake_root(tmp_path, "gpt-oss-120b", src="qwen3.8-27b_nothink")
    got = {r["status"] for r in H.check(root, [H.RERUN]) if r["model"] == "gpt-oss-120b"}
    assert got == {"wrong_model"}


@STATIC_BASE
@STREAM_BASE  # check() also reads the streamed NM-heavy rows
def test_original_case_run_in_an_edited_folder_is_caught(tmp_path):
    """Runs on the unedited manifest saved under NM-heavy (wrong --manifest)."""
    root = _fake_root(tmp_path, "gpt-oss-120b", cond="NM-heavy")
    got = {r["status"] for r in H.check(root, ["NM-heavy"]) if r["model"] == "gpt-oss-120b" and r["streaming"] == "False"}
    assert got == {"wrong_case"}


@STATIC_BASE
@pytest.mark.parametrize("key,value", [("temperature", 0.2), ("max_turns", 10), ("top_k_per_query", 16),
                                        ("prompt_profile", "plain")])
def test_changed_settings_are_caught(tmp_path, key, value):
    root = _fake_root(tmp_path, "qwen3.8-27b")
    r = _rows(model="qwen3.8-27b", condition=H.RERUN)[0]
    p = root / r["output_dir"] / f"{r['stem']}.prediction.json"
    pred = json.loads(p.read_text())
    pred["metadata"][key] = value
    p.write_text(json.dumps(pred))
    got = {x["case_id"]: x for x in H.check(root, [H.RERUN]) if x["model"] == "qwen3.8-27b"}
    assert got[r["case_id"]]["status"] == "wrong_settings" and key in got[r["case_id"]]["detail"]


@STATIC_BASE
def test_output_cap_is_flagged(tmp_path):
    root = _fake_root(tmp_path, "qwen3.8-27b")
    r = _rows(model="qwen3.8-27b", condition=H.RERUN)[0]
    p = root / r["output_dir"] / f"{r['stem']}.prediction.json"
    pred = json.loads(p.read_text())
    pred["metadata"]["finish_reasons"] = ["stop", "length"]
    p.write_text(json.dumps(pred))
    got = {x["case_id"]: x["status"] for x in H.check(root, [H.RERUN]) if x["model"] == "qwen3.8-27b"}
    assert got[r["case_id"]] == "output_cap"


def _stream_root(tmp_path: Path, order_source: str) -> tuple[Path, dict]:
    """A baseline streaming run relabelled as an edited case's streaming run."""
    r = _rows(condition="NM-heavy", streaming="True")[0]
    src = H.RESULTS / "runs" / H.STREAM_BASELINE / H.stem(r["original_case"], "gpt-oss-120b", True)
    d = tmp_path / r["output_dir"]
    d.mkdir(parents=True)
    for kind in ("prediction", "trace", "metrics"):
        data = json.loads(Path(f"{src}.{kind}.json").read_text())
        if kind == "prediction":
            data["metadata"]["benchmark_case_id"] = r["case_id"]
            data["metadata"]["stream"]["order_source"] = order_source
        (d / f"{r['stem']}.{kind}.json").write_text(json.dumps(data))
    return tmp_path, r


@STREAM_BASE
@pytest.mark.parametrize("order_source,status", [("precomputed", "ok"),
                                                 ("computed_without_clock_alignment", "wrong_settings")])
def test_streaming_runs_must_use_the_shipped_order(tmp_path, order_source, status):
    root, r = _stream_root(tmp_path, order_source)
    got = {x["case_id"]: x for x in H.check(root, ["NM-heavy"]) if x["streaming"] == "True"}
    assert got[r["case_id"]]["status"] in (status, "output_cap" if status == "ok" else status)


def test_prepare_writes_rerun_manifest_and_installs_stream_orders(manifest, tmp_path):
    from targeted_edits.common import benchmark_dir, load_json
    bench = benchmark_dir()
    fake = tmp_path / "bench"
    (fake / H.EDIT_DIR).mkdir(parents=True)
    shutil.copy(bench / H.MAIN_MANIFEST, fake / H.MAIN_MANIFEST)
    for cond in H.STATIC:
        if cond != H.RERUN:
            shutil.copy(bench / H.EDIT_DIR / f"{cond}_manifest.json", fake / H.EDIT_DIR)
    n, k = H.prepare(fake)
    assert n == 16 and k == 22
    assert len(load_json(fake / H.EDIT_DIR / f"{H.RERUN}_manifest.json")["incidents"]) == 16
    assert {p.name for p in (fake / "data" / "stream_orders").iterdir()} == \
        {p.name for p in (H.OUT / "stream_orders").iterdir()}
