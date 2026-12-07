"""Ticket 5.1 - handoff package for the edit runs, and the completion check.

    python -m targeted_edits.handoff make            # -> ../handoff/
    python -m targeted_edits.handoff verify-build    # builds match the handed-off fingerprint?
    python -m targeted_edits.handoff prepare         # rerun manifest + stream orders into the checkout
    python -m targeted_edits.handoff check --runs-root <dir with runs/...> [--condition NM-heavy]

Models (Dec 4 roster, ``MODELS``): ten models, each with an owner, a host, the
runner's provider and model id, and the environment its launcher exports.
gpt-oss-120b keeps its baseline (same host and settings); every other model,
including qwen3.8-27b (moved from Lumen to the Jetstream service), first runs
the unedited cases (``ORIG-base``) as its own baseline.

``make`` writes, under ``diagchain_results/handoff/``:

* ``launchers/run_[stream_]edit_<model>_<condition>.sh``: the paper launcher
  (``run_our_agent.sh``, or ``streaming/run_stream_phased_search_gptoss.sh``)
  with only the header comment, the exported environment, ``--provider``,
  ``--model``, ``--manifest`` and ``--output-dir`` changed. For gpt-oss-120b
  provider and model are the baseline's, so only the environment, manifest and
  output folder differ. Like the baseline launchers, they must sit in the root
  of a DiagChain checkout, with both runner patches applied
  (``scripts/kimi_provider_chat_template_kwargs.patch`` for thinking off,
  ``scripts/streaming/diagchain_streaming_mode.patch`` for streaming).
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
expected provider and model on the expected case (``benchmark_case_id`` names
the condition, e.g. ``python-demo.NM-heavy``), its recorded settings equal the
paper settings recorded by the gpt-oss-120b baseline, and models run with
thinking off recorded it (only a patched runner does). A run that hit the output-token cap (a ``length`` finish)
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
from dataclasses import dataclass
from typing import Any

from .common import benchmark_dir, load_json, set_benchmark_dir, write_csv

RESULTS = Path(__file__).resolve().parents[2]          # diagchain_results/
SCRIPTS = RESULTS / "scripts"
OUT = RESULTS / "handoff"
MAIN_MANIFEST = "data/main_experiment_manifest.json"
EDIT_DIR = "data/mutations/targeted_edits"
RERUN = "ORIG-rerun"
BASE = "ORIG-base"
STREAMED_ORIG = "ORIG-streamed"          # manifest of the streamed cases, unedited
JETSTREAM = "https://llm.jetstream-cloud.org/v1"
NOTHINK = '{"enable_thinking": false}'


@dataclass(frozen=True)
class ModelSpec:
    owner: str
    host: str
    provider: str                       # runner --provider
    model: str                          # runner --model, recorded in every prediction
    env: tuple[tuple[str, str], ...] = ()
    baseline: str | None = None         # same-host static baseline in diagchain_results/runs
    stream_baseline: str | None = None  # same-host streaming baseline
    thinking: str | None = None         # recorded "thinking" a run must show
    confirm_id: bool = False            # model id to confirm with the provider before running


def _jetstream_chat(model: str) -> ModelSpec:
    """Jetstream service models through the OpenAI-style chat provider ("kimi"),
    JSON mode and thinking off, as the qwen3.8-27b baseline ran on Lumen."""
    return ModelSpec("Yashika", "Jetstream inference service (reachable only from the Jetstream VM)", "kimi", model,
                     env=(("KIMI_BASE_URL", JETSTREAM), ("KIMI_API_KEY", "${JETSTREAM_API_KEY:-none}"),
                          ("KIMI_JSON_MODE", "1"), ("KIMI_CHAT_TEMPLATE_KWARGS", NOTHINK)),
                     thinking="disabled")


def _openai(model: str) -> ModelSpec:
    return ModelSpec("Smit", "OpenAI API (key in .env.local: OPENAI_API_KEY)", "openai", model,
                     env=(("OPENAI_BASE_URL", "https://api.openai.com/v1"),), confirm_id=True)


def _claude(model: str) -> ModelSpec:
    return ModelSpec("Chirag", "Anthropic API (key in .env.local: XCODE_CLAUDE_API_KEY)", "xcode_claude", model,
                     env=(("XCODE_CLAUDE_BASE_URL", "https://api.anthropic.com"),), confirm_id=True)


def _qwen_server(model: str) -> ModelSpec:
    return ModelSpec("Chirag", "Chirag's OpenAI-compatible Qwen server (KIMI_BASE_URL and KIMI_API_KEY in .env.local)",
                     "kimi", model, env=(("KIMI_JSON_MODE", "1"), ("KIMI_CHAT_TEMPLATE_KWARGS", NOTHINK)),
                     thinking="disabled", confirm_id=True)


# Folder name -> spec. Model ids marked confirm_id were not checked against the
# provider (written Dec 4 from the team's list); the owner confirms them with a
# 1-case smoke run, and a wrong id fails loudly (the provider rejects it).
MODELS: dict[str, ModelSpec] = {
    "gpt-oss-120b": ModelSpec("Smit", "Jetstream inference service (reachable only from the Jetstream VM)", "openai",
                              "gpt-oss-120b", env=(("OPENAI_BASE_URL", JETSTREAM),
                                                   ("OPENAI_API_KEY", "${JETSTREAM_API_KEY:-none}")),
                              baseline="gpt-oss-120b", stream_baseline="gpt-oss-120b_stream_phased_search"),
    "gpt-6.1-sol": _openai("gpt-6.1-sol"),
    "gpt-6.1-luna": _openai("gpt-6.1-luna"),
    "qwen3.8-27b": _jetstream_chat("qwen-3.8-27b"),
    "qwen3.8-flash-next": _jetstream_chat("qwen-3.8-flash-next"),
    "gemma-4-31b-it": _jetstream_chat("gemma-4-31b-it"),
    "claude-sonnet-5.6": _claude("claude-sonnet-5-6"),
    "claude-haiku-5.6": _claude("claude-haiku-5-6"),
    "qwen3-14b": _qwen_server("Qwen/Qwen3-14B"),
    "qwen3-8b": _qwen_server("Qwen/Qwen3-8B"),
    "gemma3-12b": _qwen_server("google/gemma-3-12b-it"),   # same local vLLM server as the Qwen models
}
STATIC_LAUNCHER = SCRIPTS / "run_our_agent.sh"
STREAM_LAUNCHER = SCRIPTS / "streaming" / "run_stream_phased_search_gptoss.sh"
REFERENCE = "gpt-oss-120b"              # its baseline runs record the paper settings
STREAM_BASELINE = MODELS[REFERENCE].stream_baseline
LUMEN_QWEN_BASELINE = "qwen3.8-27b_nothink"   # Lumen run; kept for reference, not this host

# condition -> (ticket, models, streaming?)
STATIC = {"NM-light": "EVO-35", "NM-heavy": "EVO-35", "RAND-8": "EVO-36", "RAND-2": "EVO-37",
          "CLK-light": "EVO-64", "CLK-heavy": "EVO-64", RERUN: "EVO-38", BASE: "EVO-38"}
STREAMED = {"NM-heavy": "EVO-63", "RAND-8": "EVO-63", BASE: "EVO-63"}
OPTIONAL = {"RAND-2"}

SETTINGS = ("retrieval_kernel", "working_memory_mode", "agent_method", "action_mode", "investigation_memory",
            "support_audit", "grounding_check", "planner", "temperature", "max_turns", "top_k_per_query",
            "prompt_profile")
STREAM_SETTINGS = ("stream",)
FIELDS = ["ticket", "model", "condition", "streaming", "optional", "case_id", "original_case", "launcher",
          "output_dir", "stem"]


def run_name(model: str, condition: str, streaming: bool) -> str:
    return f"{model}_stream_phased_search_edit_{condition}" if streaming else f"{model}_edit_{condition}"


def model_slug(model: str) -> str:
    """As the runner names its output files (run_ecrag_batch.model_slug)."""
    return model.replace(":", "_").replace("/", "_")


def stem(case_id: str, model: str, streaming: bool) -> str:
    """``model`` is the folder name of MODELS (or a runner model id)."""
    mid = MODELS[model].model if model in MODELS else model
    scaffold = "typed.imem.saudit" + (".streamphasedsearch" if streaming else "")
    return (f"{case_id}.AGENTIC_ECRAG.structured_attack_chain.visible_anchor.reflection."
            f"{scaffold}.N1.t0p0.llm.r1.{model_slug(mid)}")


def manifest_name(condition: str, streaming: bool) -> str:
    if condition == BASE:
        return STREAMED_ORIG if streaming else RERUN
    return condition


def manifest_rel(condition: str, streaming: bool = False) -> str:
    return f"$B/{EDIT_DIR}/{manifest_name(condition, streaming)}_manifest.json"


def launcher_text(base: str, *, model: str, condition: str, streaming: bool) -> str:
    """The paper launcher with only the header comment, exported environment,
    provider, model, manifest and output folder changed."""
    spec = MODELS[model]
    out, header_done = [], False
    for line in base.splitlines():
        if line.startswith("#") and not line.startswith("#!") and not header_done:
            continue                                     # old header comment, replaced below
        if not header_done and not line.startswith("#"):
            ticket = STREAMED[condition] if streaming else STATIC[condition]
            out += [f"# Targeted Case Edits ({ticket}): {condition} on {model}"
                    f"{' under streaming (phased, search-only)' if streaming else ''}. Owner: {spec.owner}.",
                    f"# Host: {spec.host}.",
                    f"# Generated by targeted_edits/handoff.py from {base_path(model, streaming).name}; only this",
                    "# comment, the exports, --provider, --model, --manifest and --output-dir differ from it.",
                    "# Run from a DiagChain checkout with both runner patches applied (see HANDOFF.md).",
                    "# Usage: ./<this script> [--resume]"]
            header_done = True
        if line.startswith("B="):
            out.append(line)
            out += [f"export {k}={shell_value(v)}" for k, v in spec.env]
            continue
        if line.startswith("export "):
            continue                                     # the base launcher's own exports
        flag = line.strip().split(" ")[0]
        indent = line[: len(line) - len(line.lstrip())]
        if flag == "--manifest":
            line = f"{indent}--manifest {manifest_rel(condition, streaming)} \\"
        elif flag == "--output-dir":
            line = f"{indent}--output-dir runs/{run_name(model, condition, streaming)} \\"
        elif flag == "--provider":
            line = f"{indent}--provider {spec.provider} \\"
        elif flag == "--model":
            line = f"{indent}--model {spec.model} \\"
        out.append(line)
    return "\n".join(out) + "\n"


def shell_value(v: str) -> str:
    """Double quotes for ${...} defaults (expanded), single quotes otherwise (JSON kept literal)."""
    return f'"{v}"' if "${" in v else "'" + v.replace("'", "'\\''") + "'"


def base_path(model: str, streaming: bool) -> Path:
    return STREAM_LAUNCHER if streaming else STATIC_LAUNCHER


def conditions_for(model: str, streaming: bool) -> list[str]:
    """Every model runs every condition; ORIG-base only without a same-host baseline."""
    spec = MODELS[model]
    conds = list(STREAMED if streaming else STATIC)
    has_base = spec.stream_baseline if streaming else spec.baseline
    return [c for c in conds if c != BASE or not has_base]


def plan() -> list[tuple[str, str, bool]]:
    return [(m, c, s) for s in (False, True) for m in MODELS for c in conditions_for(m, s)]


def rerun_rows(bench: Path, conditions: Any = None) -> list[dict[str, Any]]:
    """Main-manifest rows of the cases the given edited conditions use (default: all static)."""
    main = {r["benchmark_case_id"]: r for r in load_json(bench / MAIN_MANIFEST)["incidents"]}
    cases: set[str] = set()
    for cond in (conditions or STATIC):
        if cond not in (RERUN, BASE):
            cases |= {r["original_benchmark_case_id"]
                      for r in load_json(bench / EDIT_DIR / f"{cond}_manifest.json")["incidents"]}
    return [main[c] for c in sorted(cases)]


def build_files(bench: Path) -> list[Path]:
    d = bench / EDIT_DIR
    generated = {f"{RERUN}_manifest.json", f"{STREAMED_ORIG}_manifest.json"}
    return sorted(p for p in d.rglob("*") if p.is_file() and " 2." not in p.name and p.name not in generated)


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
    """The unedited cases: all of them (ORIG-rerun, and static ORIG-base), and
    the streamed ones (streaming ORIG-base)."""
    rows = rerun_rows(bench)
    for name, rs, note in ((RERUN, rows, "Unedited cases of every edit condition: noise reruns (EVO-38) and, "
                                         "for models without a baseline, their baseline (ORIG-base)."),
                           (STREAMED_ORIG, rerun_rows(bench, [c for c in STREAMED if c != BASE]),
                            "Unedited cases of the streamed conditions: streaming baseline (ORIG-base).")):
        (bench / EDIT_DIR / f"{name}_manifest.json").write_text(json.dumps(
            {"targeted_edit_condition": name, "source_manifest": MAIN_MANIFEST, "note": note,
             "incidents": rs}, indent=2) + "\n", encoding="utf-8")
    return rows


def prepare(bench: Path, out: Path = OUT) -> tuple[int, int]:
    """On the run machine: the rerun manifest, and the shipped stream orders in
    the place the streaming runner reads them from."""
    rows = write_rerun_manifest(bench)
    dst = bench / "data" / "stream_orders"
    dst.mkdir(parents=True, exist_ok=True)
    orders = sorted((out / "stream_orders").glob("*.stream_order.json"))
    originals = load_json(bench / EDIT_DIR / f"{STREAMED_ORIG}_manifest.json")["incidents"]
    orders += [SCRIPTS / "streaming" / "stream_orders" / f"{r['benchmark_case_id']}.stream_order.json"
               for r in originals]          # the baseline's orders, for streaming ORIG-base
    for p in orders:
        shutil.copy(p, dst / p.name)
    return len(rows), len(orders)


def make(out: Path = OUT) -> list[dict[str, Any]]:
    bench = benchmark_dir()
    write_rerun_manifest(bench)
    (out / "launchers").mkdir(parents=True, exist_ok=True)
    for old in (out / "launchers").glob("*.sh"):
        old.unlink()
    expected = []
    for model, cond, streaming in plan():
        name = f"run_{'stream_' if streaming else ''}edit_{model}_{cond}.sh"
        path = out / "launchers" / name
        path.write_text(launcher_text(base_path(model, streaming).read_text(), model=model, condition=cond,
                                      streaming=streaming), encoding="utf-8")
        path.chmod(0o755)
        rows = load_json(bench / EDIT_DIR / f"{manifest_name(cond, streaming)}_manifest.json")["incidents"]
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
        if cond == BASE:
            continue        # original cases: the baseline orders ship with scripts/streaming/stream_orders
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
    """The paper settings (from the reference baseline) plus this model's provider,
    model id and, for models run with thinking off, the recorded thinking."""
    folder = RESULTS / "runs" / (STREAM_BASELINE if streaming else MODELS[REFERENCE].baseline)
    found = sorted(folder.glob("*.prediction.json"))
    if not found:
        raise SystemExit(f"no baseline runs in {folder}: the check reads the paper settings from them "
                         "(copy runs/ from the diagchain_results repo)")
    pred = _load(found[0])
    meta = pred["metadata"]
    keys = SETTINGS + (STREAM_SETTINGS if streaming else ())
    out = {k: meta.get(k) for k in keys}
    spec = MODELS[model]
    out["provider"], out["model"] = spec.provider, spec.model
    if spec.thinking:
        out["thinking"] = spec.thinking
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
    if (meta.get("provider"), meta.get("model")) != (base["provider"], base["model"]):
        return "wrong_model", f"provider {meta.get('provider')!r}, model {meta.get('model')!r}"
    if meta.get("benchmark_case_id") != row["case_id"]:
        return "wrong_case", f"case {meta.get('benchmark_case_id')!r} (wrong manifest or condition?)"
    got = {k: meta.get(k) for k in base}
    if "stream" in base:
        got["stream"] = {k: v for k, v in (meta.get("stream") or {}).items() if k in base["stream"]}
    diff = {k: (got[k], base[k]) for k in base if got[k] != base[k]}
    if "thinking" in diff:
        return "wrong_settings", (f"thinking {got['thinking']!r}, expected {base['thinking']!r}: apply "
                                  "scripts/kimi_provider_chat_template_kwargs.patch to the runner and rerun")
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
