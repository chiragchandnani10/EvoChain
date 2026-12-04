"""Ticket 5.1 - handoff package for the edit runs, and the completion check.

    python -m targeted_edits.handoff make            # -> ../handoff/
    python -m targeted_edits.handoff verify-build    # builds match the handed-off fingerprint?
    python -m targeted_edits.handoff prepare         # rerun manifest + stream orders into the checkout
    python -m targeted_edits.handoff check --runs-root <dir with runs/...> [--condition NM-heavy]

``make`` writes, under ``diagchain_results/handoff/``:

* ``launchers/run_edit_<model>_<condition>.sh``: a copy of the baseline launcher
  for that model (``run_our_agent.sh``, ``run_qwen_lumen_nothink.sh``,
  ``streaming/run_stream_phased_search_gptoss.sh``) in which only the header
  comment, ``--manifest`` and ``--output-dir`` differ. Like the baseline
  launchers, they must sit in the root of a DiagChain checkout.
* ``ORIG-rerun_manifest.json`` (in the DiagChain mutations folder, next to
  the edited manifests): the unedited cases, rows copied from the main
  manifest, for the run-to-run noise reruns.
* ``stream_orders/<case>.stream_order.json``: the streaming delivery order of
  each edited case in the streamed conditions, built as for the baseline
  (``stream_order.py`` with the case's answer key for clock alignment). Copy
  them into the DiagChain checkout's ``data/stream_orders/``: without them the
  runner silently builds an order without clock alignment, unlike the baseline.
* ``expected_runs.csv``: one row per run, with its output folder and file stem.
* ``build_fingerprint.json``: a hash of every built file, so a teammate who
  rebuilds on their machine can check the build is identical.

``check`` compares the expected runs with the run folders. A run is ``ok`` when
its prediction, trace and metrics exist and parse, the metrics say the
prediction is valid JSON and schema-valid, the prediction was made by the
expected model on the expected case (``benchmark_case_id`` names the
condition, e.g. ``python-demo.NM-heavy``), and its recorded settings equal
the baseline run's. A run that hit the output-token cap (a ``length`` finish)
is ``output_cap``; the baseline qwen run had one such call, so this is a
warning to look at, not an automatic rerun.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from .common import benchmark_dir, load_json, set_benchmark_dir, write_csv

RESULTS = Path(__file__).resolve().parents[2]          # diagchain_results/
SCRIPTS = RESULTS / "scripts"
OUT = RESULTS / "handoff"
MAIN_MANIFEST = "data/main_experiment_manifest.json"
EDIT_DIR = "data/mutations/targeted_edits"
RERUN = "ORIG-rerun"

# model -> (baseline launcher, baseline run folder in diagchain_results/runs)
MODELS = {
    "gpt-oss-120b": (SCRIPTS / "run_our_agent.sh", "gpt-oss-120b"),
    "qwen3.8-27b": (SCRIPTS / "run_qwen_lumen_nothink.sh", "qwen3.8-27b_nothink"),
}
STREAM_LAUNCHER = SCRIPTS / "streaming" / "run_stream_phased_search_gptoss.sh"
STREAM_BASELINE = "gpt-oss-120b_stream_phased_search"

# condition -> (ticket, models, streaming?)
STATIC = {"NM-light": "EVO-35", "NM-heavy": "EVO-35", "RAND-8": "EVO-36", "RAND-2": "EVO-37",
          "CLK-light": "EVO-64", "CLK-heavy": "EVO-64", RERUN: "EVO-38"}
STREAMED = {"NM-heavy": "EVO-63", "RAND-8": "EVO-63"}
OPTIONAL = {"RAND-2"}

SETTINGS = ("retrieval_kernel", "working_memory_mode", "agent_method", "action_mode", "investigation_memory",
            "support_audit", "grounding_check", "planner", "temperature", "max_turns", "top_k_per_query",
            "prompt_profile", "provider", "model")
STREAM_SETTINGS = ("stream",)
FIELDS = ["ticket", "model", "condition", "streaming", "optional", "case_id", "original_case", "launcher",
          "output_dir", "stem"]


def run_name(model: str, condition: str, streaming: bool) -> str:
    return f"{model}_stream_phased_search_edit_{condition}" if streaming else f"{model}_edit_{condition}"


def stem(case_id: str, model: str, streaming: bool) -> str:
    scaffold = "typed.imem.saudit" + (".streamphasedsearch" if streaming else "")
    return (f"{case_id}.AGENTIC_ECRAG.structured_attack_chain.visible_anchor.reflection."
            f"{scaffold}.N1.t0p0.llm.r1.{model}")


def manifest_rel(condition: str) -> str:
    return f"$B/{EDIT_DIR}/{condition}_manifest.json"


def launcher_text(base: str, *, model: str, condition: str, streaming: bool) -> str:
    """The baseline launcher with only header comment, manifest and output folder changed."""
    lines = base.splitlines()
    out, header_done = [], False
    for line in lines:
        if line.startswith("#") and not line.startswith("#!") and not header_done:
            continue                                     # old header comment, replaced below
        if not header_done and not line.startswith("#"):
            out += [f"# Targeted Case Edits ({STREAMED[condition] if streaming else STATIC[condition]}): "
                    f"{condition} on {model}{' under streaming (phased, search-only)' if streaming else ''}.",
                    f"# Generated by targeted_edits/handoff.py from {Path(base_path(model, streaming)).name};",
                    "# only this comment, --manifest and --output-dir differ from it. Run from a DiagChain checkout.",
                    "# Usage: ./<this script> [--resume]"]
            header_done = True
        if line.strip().startswith("--manifest "):
            line = line.split("--manifest")[0] + f"--manifest {manifest_rel(condition)} \\"
        elif line.strip().startswith("--output-dir "):
            line = line.split("--output-dir")[0] + f"--output-dir runs/{run_name(model, condition, streaming)} \\"
        out.append(line)
    return "\n".join(out) + "\n"


def base_path(model: str, streaming: bool) -> Path:
    return STREAM_LAUNCHER if streaming else MODELS[model][0]


def plan() -> list[tuple[str, str, bool]]:
    jobs = [(m, c, False) for c in STATIC for m in MODELS]
    return jobs + [("gpt-oss-120b", c, True) for c in STREAMED]


def rerun_rows(bench: Path) -> list[dict[str, Any]]:
    main = {r["benchmark_case_id"]: r for r in load_json(bench / MAIN_MANIFEST)["incidents"]}
    cases: set[str] = set()
    for cond in STATIC:
        if cond != RERUN:
            cases |= {r["original_benchmark_case_id"]
                      for r in load_json(bench / EDIT_DIR / f"{cond}_manifest.json")["incidents"]}
    return [main[c] for c in sorted(cases)]


def build_files(bench: Path) -> list[Path]:
    d = bench / EDIT_DIR
    return sorted(p for p in d.rglob("*") if p.is_file() and " 2." not in p.name and p.name != f"{RERUN}_manifest.json")


def fingerprint(bench: Path) -> dict[str, str]:
    """sha256 of every built file; manifests without their ``created_at`` stamp."""
    out = {}
    for p in build_files(bench):
        data = p.read_bytes()
        if p.name.endswith("_manifest.json"):
            m = json.loads(data)
            m.pop("created_at", None)
            data = json.dumps(m, sort_keys=True).encode()
        out[str(p.relative_to(bench / EDIT_DIR))] = hashlib.sha256(data).hexdigest()
    return out


def write_rerun_manifest(bench: Path) -> list[dict[str, Any]]:
    rows = rerun_rows(bench)
    (bench / EDIT_DIR / f"{RERUN}_manifest.json").write_text(json.dumps(
        {"targeted_edit_condition": RERUN, "source_manifest": MAIN_MANIFEST,
         "note": "Unedited cases of every edit condition, for the run-to-run noise reruns (EVO-38).",
         "incidents": rows}, indent=2) + "\n", encoding="utf-8")
    return rows


def prepare(bench: Path, out: Path = OUT) -> tuple[int, int]:
    """On the run machine: the rerun manifest, and the shipped stream orders in
    the place the streaming runner reads them from."""
    rows = write_rerun_manifest(bench)
    dst = bench / "data" / "stream_orders"
    dst.mkdir(parents=True, exist_ok=True)
    orders = sorted((out / "stream_orders").glob("*.stream_order.json"))
    for p in orders:
        shutil.copy(p, dst / p.name)
    return len(rows), len(orders)


def make(out: Path = OUT) -> list[dict[str, Any]]:
    bench = benchmark_dir()
    rows_main = write_rerun_manifest(bench)
    (out / "launchers").mkdir(parents=True, exist_ok=True)
    expected = []
    for model, cond, streaming in plan():
        name = f"run_{'stream_' if streaming else ''}edit_{model}_{cond}.sh"
        path = out / "launchers" / name
        path.write_text(launcher_text(base_path(model, streaming).read_text(), model=model, condition=cond,
                                      streaming=streaming), encoding="utf-8")
        path.chmod(0o755)
        rows = rows_main if cond == RERUN else load_json(bench / EDIT_DIR / f"{cond}_manifest.json")["incidents"]
        for r in rows:
            expected.append({"ticket": STREAMED[cond] if streaming else STATIC[cond], "model": model,
                             "condition": cond, "streaming": streaming, "optional": cond in OPTIONAL,
                             "case_id": r["benchmark_case_id"],
                             "original_case": r.get("original_benchmark_case_id", r["benchmark_case_id"]),
                             "launcher": name, "output_dir": f"runs/{run_name(model, cond, streaming)}",
                             "stem": stem(r["benchmark_case_id"], model, streaming)})
    write_csv(out / "expected_runs.csv", expected, FIELDS)
    write_stream_orders(bench, out / "stream_orders")
    (out / "build_fingerprint.json").write_text(json.dumps(fingerprint(bench), indent=1, sort_keys=True) + "\n")
    return expected


def write_stream_orders(bench: Path, out: Path) -> list[Path]:
    sys.path.insert(0, str(SCRIPTS / "streaming"))
    from stream_order import build_stream_order, stream_order_path  # noqa: E402

    root = bench.parents[1]          # manifest paths are relative to the DiagChain checkout
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for cond in STREAMED:
        for r in load_json(bench / EDIT_DIR / f"{cond}_manifest.json")["incidents"]:
            inc, gt = load_json(root / r["input"]), load_json(root / r["ground_truth"])
            path = stream_order_path(out, r["benchmark_case_id"])
            path.write_text(json.dumps(build_stream_order(inc, gt), indent=1) + "\n", encoding="utf-8")
            written.append(path)
    return written


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def baseline_settings(model: str, streaming: bool) -> dict[str, Any]:
    folder = RESULTS / "runs" / (STREAM_BASELINE if streaming else MODELS[model][1])
    pred = _load(next(folder.glob("*.prediction.json")))
    meta = pred["metadata"]
    keys = SETTINGS + (STREAM_SETTINGS if streaming else ())
    out = {k: meta.get(k) for k in keys}
    if streaming:   # window counts depend on the case; the schedule must not
        out["stream"] = {k: v for k, v in (meta.get("stream") or {}).items()
                         if k in ("enabled", "schedule", "phases", "phase_weights", "window_cap", "visibility")}
    return out


def streaming_row(row: dict[str, Any]) -> bool:
    return str(row["streaming"]) == "True"


def check_run(root: Path, row: dict[str, Any], base: dict[str, Any]) -> tuple[str, str]:
    d = root / row["output_dir"]
    files = {k: d / f"{row['stem']}.{k}.json" for k in ("prediction", "trace", "metrics")}
    if not files["prediction"].exists():
        return "missing", "no prediction file"
    loaded = {k: _load(p) for k, p in files.items()}
    bad = [k for k, v in loaded.items() if not isinstance(v, dict)]
    if bad:
        return "unreadable", f"missing or not JSON: {', '.join(bad)}"
    metrics = loaded["metrics"].get("metrics") or {}
    if float(metrics.get("valid_json") or 0) != 1.0 or float(metrics.get("schema_valid") or 0) != 1.0:
        return "invalid", "; ".join(map(str, (loaded["metrics"].get("schema_errors") or [])[:3])) or "not schema-valid"
    meta = loaded["prediction"].get("metadata") or {}
    if meta.get("model") != row["model"]:
        return "wrong_model", f"model {meta.get('model')!r}"
    if meta.get("benchmark_case_id") != row["case_id"]:
        return "wrong_case", f"case {meta.get('benchmark_case_id')!r} (wrong manifest or condition?)"
    got = {k: meta.get(k) for k in base}
    if "stream" in base:
        got["stream"] = {k: v for k, v in (meta.get("stream") or {}).items() if k in base["stream"]}
    diff = {k: (got[k], base[k]) for k in base if got[k] != base[k]}
    if diff:
        return "wrong_settings", "; ".join(f"{k}: {a!r} vs baseline {b!r}" for k, (a, b) in diff.items())
    if streaming_row(row) and (meta.get("stream") or {}).get("order_source") != "precomputed":
        return "wrong_settings", ("stream order was computed without clock alignment: copy handoff/stream_orders "
                                  "into data/stream_orders and rerun")
    if "length" in (meta.get("finish_reasons") or []):
        return "output_cap", "a model call stopped at the output-token cap"
    return "ok", ""


def check(root: Path, conditions: list[str] | None = None, expected_csv: Path = OUT / "expected_runs.csv",
          include_optional: bool = False) -> list[dict[str, Any]]:
    import csv
    rows = list(csv.DictReader(open(expected_csv, encoding="utf-8")))
    rows = [r for r in rows if (not conditions or r["condition"] in conditions)
            and (include_optional or r["optional"] != "True" or conditions)]
    bases: dict[tuple[str, bool], dict[str, Any]] = {}
    out = []
    for r in rows:
        streaming = r["streaming"] == "True"
        key = (r["model"], streaming)
        if key not in bases:
            bases[key] = baseline_settings(*key)
        status, detail = check_run(root, r, bases[key])
        out.append({**r, "status": status, "detail": detail})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("make")
    sub.add_parser("verify-build")
    sub.add_parser("prepare")
    c = sub.add_parser("check")
    c.add_argument("--runs-root", type=Path, required=True, help="folder that holds runs/<model>_edit_<condition>")
    c.add_argument("--condition", action="append")
    c.add_argument("--include-optional", action="store_true", help="also expect RAND-2")
    c.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    set_benchmark_dir()
    if args.cmd == "make":
        rows = make()
        print(f"{len(rows)} expected runs, launchers and fingerprint -> {OUT}")
        return 0
    if args.cmd == "prepare":
        n, k = prepare(benchmark_dir())
        print(f"wrote {RERUN}_manifest.json ({n} cases); installed {k} stream orders in data/stream_orders")
        return 0
    if args.cmd == "verify-build":
        want = load_json(OUT / "build_fingerprint.json")
        got = fingerprint(benchmark_dir())
        diff = sorted(k for k in set(want) | set(got) if want.get(k) != got.get(k))
        print("build matches the handoff" if not diff else f"{len(diff)} files differ, e.g. {diff[:5]}")
        return 1 if diff else 0
    rows = check(args.runs_root, args.condition, include_optional=args.include_optional)
    if args.out:
        write_csv(args.out, rows, FIELDS + ["status", "detail"])
    from collections import Counter
    by = Counter((r["model"], r["condition"] + (" (streaming)" if r["streaming"] == "True" else ""), r["status"])
                 for r in rows)
    for (m, cond, st), n in sorted(by.items()):
        print(f"{m:14} {cond:28} {st:14} {n}")
    for r in rows:
        if r["status"] != "ok":
            print(f"  {r['status']}: {r['output_dir']}/{r['stem']}  {r['detail']}")
    return 0 if all(r["status"] in ("ok", "output_cap") for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
