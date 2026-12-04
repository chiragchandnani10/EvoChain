"""Ticket 1.1 - step labeler.

Gives every gold step of every run an E1-E4 / OK label using the same
first-failure rule as DiagChain's RQ2 failure anatomy
(analysis_scripts/analyze_rq2_failure_anatomy_from_rq1.py, vendored here
because that script hardcodes its run folders).

    python -m targeted_edits.labels --run-dir runs/gpt-oss-120b --model gpt-oss-120b \
        --out work/targeted_edits/step_labels.csv [--manifest data/main_experiment_manifest.json]

Pass --run-dir/--model several times to label several models into one CSV.

Edited cases (targeted-edit manifests) get extra columns, because the E1-E4
rule alone hides one near-miss outcome: a model that cites a harmless copy
*alongside* the real proof still gets OK. For each gold step:

* ``target_role``: target / control / "" (from targets.csv for the edit);
* ``step_added_ids``: cards added aimed at this step (near-miss copies);
* ``observed_added_ids`` / ``cited_added_ids``: of those, seen / cited anywhere;
* ``matched_step_added_ids``: of those, cited in the predicted step CEAF matched
  to this gold step (the copy is used as the step's proof);
* ``copy_outcome``: ``copy_only`` (matched step cites a copy and no real proof),
  ``copy_and_real``, ``real_only``, ``neither``, ``unmatched`` (no predicted
  step matched), or "" when the step has no copies;
* ``case_cited_added_ids``: every added card cited anywhere in the prediction
  (for the random-logs control, whose lines aim at no step).
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from .common import (
    add_benchmark_arg,
    set_benchmark_dir,
    Manifest,
    as_evidence_ids,
    load_json,
    parse_listish,
    read_csv,
    resolve_path,
    sorted_steps,
    step_evidence_ids,
    write_csv,
)

SHORT = {
    "S0_uncoverable": "S0",
    "E1_evidence_not_observed": "E1",
    "E2_observed_unused": "E2",
    "E3_partial_attribution": "E3",
    "E4_misordered": "E4",
    "correct": "OK",
}
FIELDS = [
    "model", "case", "source_incident_id", "noise_tier", "dataset", "n_evidence_cards",
    "run_outcome", "n_gold_steps", "gold_index", "step_id", "order", "attack_step",
    "proof_ids", "proof_sources", "observed_proof_ids", "used_proof_ids", "ceaf_pred_index",
    "pairwise_order_ok", "stage", "label",
    "condition", "original_case", "target_role", "step_added_ids", "observed_added_ids", "cited_added_ids",
    "matched_step_added_ids", "copy_outcome", "case_cited_added_ids",
]


def edit_context(manifest_row: dict[str, Any]) -> dict[str, Any] | None:
    """Build meta of a targeted-edit case: added cards by step and step roles."""
    cond = manifest_row.get("targeted_edit_condition")
    if not cond or not manifest_row.get("build_meta"):
        return None
    from .targets import load_targets

    meta = load_json(resolve_path(manifest_row["build_meta"]))
    orig = manifest_row.get("original_benchmark_case_id")
    edit = "CLK" if cond.startswith("CLK") else "NM"  # RAND is matched to the near-miss steps
    role = {t["step_id"]: r for r in ("target", "control") for t in load_targets(edit=edit, case=orig, role=r)}
    by_step: dict[str, set[str]] = {}
    for a in meta.get("added", []):
        if a.get("target_step"):
            by_step.setdefault(str(a["target_step"]), set()).add(a["evidence_id"])
    return {"condition": cond, "original_case": orig, "role": role, "by_step": by_step,
            "added": {a["evidence_id"] for a in meta.get("added", [])}}


def copy_outcome(proof: set[str], copies: set[str], matched_step: set[str] | None) -> str:
    if not copies:
        return ""
    if matched_step is None:
        return "unmatched"
    has_copy, has_real = bool(copies & matched_step), bool(proof & matched_step)
    if has_copy:
        return "copy_and_real" if has_real else "copy_only"
    return "real_only" if has_real else "neither"


# ------------------------------------------------------- vendored stage logic
def order_ok_for_gold(gold_idx: int, gold_to_pred: dict[int, int]) -> bool:
    if gold_idx not in gold_to_pred:
        return True
    pred_idx = gold_to_pred[gold_idx]
    for other_gold, other_pred in gold_to_pred.items():
        if other_gold == gold_idx:
            continue
        if gold_idx < other_gold and pred_idx > other_pred:
            return False
        if gold_idx > other_gold and pred_idx < other_pred:
            return False
    return True


def stage_for_step(
    gold_evidence: set[str],
    input_ids: set[str],
    observed_ids: set[str],
    pred_step_evidence: list[set[str]],
    step_cited_ids: set[str],
    order_ok: bool,
) -> str:
    coverable_gold = gold_evidence & input_ids if input_ids else gold_evidence
    observed_gold = gold_evidence & observed_ids
    observed_used = observed_gold & step_cited_ids
    if gold_evidence and not coverable_gold:
        return "S0_uncoverable"
    if gold_evidence and not observed_gold:
        return "E1_evidence_not_observed"
    if gold_evidence and not observed_used:
        return "E2_observed_unused"
    if observed_used != observed_gold:
        return "E3_partial_attribution"
    if not order_ok:
        return "E4_misordered"
    if not gold_evidence and not any(pred_ev & gold_evidence for pred_ev in pred_step_evidence):
        return "E2_observed_unused"
    return "correct"


def selected_evidence_ids(prediction: dict[str, Any], trace: dict[str, Any] | None) -> set[str]:
    """Everything the agent saw: prediction metadata first, trace as fallback."""
    meta = prediction.get("metadata") if isinstance(prediction.get("metadata"), dict) else {}
    note = parse_listish(meta.get("retrieval_note")) if meta else None
    note = note if isinstance(note, dict) else {}
    ids = set(as_evidence_ids(note.get("selected_evidence_ids") or note.get("selected_ids") or []))
    if ids:
        return ids
    trace = trace or {}
    for turn in trace.get("turns", []) or []:
        if isinstance(turn, dict):
            ids.update(as_evidence_ids(turn.get("selected_evidence_ids")))
            obs = parse_listish(turn.get("observation"))
            if isinstance(obs, dict):
                ids.update(as_evidence_ids(obs.get("selected_evidence_ids")))
    for obs in trace.get("observations", []) or []:
        if isinstance(obs, dict):
            ids.update(as_evidence_ids(obs.get("selected_evidence_ids")))
    return ids


def cited_evidence_ids(prediction: dict[str, Any]) -> set[str]:
    cited: set[str] = set()
    for step in sorted_steps(prediction):
        cited.update(step_evidence_ids(step))
    return cited


def classify_run(row: dict[str, str], metrics: dict[str, Any], prediction: dict[str, Any]) -> str:
    values = metrics.get("metrics", {}) if isinstance(metrics.get("metrics"), dict) else {}
    if not metrics or not prediction:
        return "artifact_missing"
    try:
        parse_count = int(float(row.get("parse_error_count") or 0))
    except ValueError:
        parse_count = 0
    if (
        str(row.get("status", "")) not in {"ok", "ok_cached"}
        or parse_count > 0
        or float(values.get("valid_json", 1.0) or 0.0) < 1.0
        or float(values.get("schema_valid", 1.0) or 0.0) < 1.0
    ):
        return "run_parse_fail"
    if not sorted_steps(prediction):
        return "run_empty"
    return "run_ok"


def gold_to_pred_map(metrics: dict[str, Any], gold_steps: list[dict], pred_evs: list[set[str]]) -> dict[int, int]:
    mapping = {
        int(m["gold_index"]): int(m["pred_index"])
        for m in metrics.get("ceaf_matches", []) or []
        if isinstance(m, dict) and "gold_index" in m and "pred_index" in m
    }
    for gold_idx, gold_step in enumerate(gold_steps):
        gold_ev = step_evidence_ids(gold_step)
        if gold_idx not in mapping and gold_ev:
            overlaps = [(len(gold_ev & ev), i) for i, ev in enumerate(pred_evs) if gold_ev & ev]
            if overlaps:
                mapping[gold_idx] = sorted(overlaps, key=lambda t: (-t[0], t[1]))[0][1]
    return mapping


# ------------------------------------------------------------------ labeling
def label_case(
    *,
    model: str,
    summary_row: dict[str, str],
    manifest_row: dict[str, Any],
    incident: dict[str, Any],
    gt: dict[str, Any],
    prediction: dict[str, Any],
    trace: dict[str, Any] | None,
    metrics: dict[str, Any],
) -> list[dict[str, Any]]:
    cards = {c["evidence_id"]: c for c in incident.get("evidence_cards", []) if isinstance(c, dict) and c.get("evidence_id")}
    input_ids = set(cards)
    gold_steps = sorted_steps(gt)
    outcome = classify_run(summary_row, metrics, prediction) if summary_row is not None else "run_ok"
    base = {
        "model": model,
        "case": manifest_row.get("benchmark_case_id"),
        "source_incident_id": manifest_row.get("source_incident_id"),
        "noise_tier": manifest_row.get("noise_tier"),
        "dataset": manifest_row.get("dataset"),
        "n_evidence_cards": len(cards),
        "run_outcome": outcome,
        "n_gold_steps": len(gold_steps),
    }
    pred_steps = sorted_steps(prediction) if prediction else []
    pred_evs = [step_evidence_ids(s) for s in pred_steps]
    usable = outcome in {"run_ok", "run_empty"}
    observed = selected_evidence_ids(prediction, trace) if usable else set()
    cited = cited_evidence_ids(prediction) if usable else set()
    g2p = gold_to_pred_map(metrics, gold_steps, pred_evs) if usable else {}
    ctx = edit_context(manifest_row)
    if ctx:
        base.update(condition=ctx["condition"], original_case=ctx["original_case"],
                    case_cited_added_ids=sorted(ctx["added"] & cited))

    rows = []
    for gi, step in enumerate(gold_steps):
        proof = step_evidence_ids(step)
        if usable:
            ok_order = order_ok_for_gold(gi, g2p)
            stage = stage_for_step(proof, input_ids, observed, pred_evs, cited, ok_order)
        else:
            ok_order, stage = None, "run_failed"
        rows.append({
            **base,
            "gold_index": gi,
            "step_id": step.get("step_id"),
            "order": step.get("order"),
            "attack_step": step.get("attack_step"),
            "proof_ids": sorted(proof),
            "proof_sources": sorted({str(cards[e].get("source_type") or "") for e in proof if e in cards}),
            "observed_proof_ids": sorted(proof & observed),
            "used_proof_ids": sorted(proof & observed & cited),
            "ceaf_pred_index": g2p.get(gi, ""),
            "pairwise_order_ok": ok_order,
            "stage": stage,
            "label": SHORT.get(stage, "FAIL"),
        })
        if ctx:
            copies = ctx["by_step"].get(str(step.get("step_id")), set())
            matched = pred_evs[g2p[gi]] if gi in g2p and g2p[gi] < len(pred_evs) else None
            rows[-1].update(
                target_role=ctx["role"].get(str(step.get("step_id")), ""),
                step_added_ids=sorted(copies), observed_added_ids=sorted(copies & observed),
                cited_added_ids=sorted(copies & cited), matched_step_added_ids=sorted(copies & (matched or set())),
                copy_outcome=copy_outcome(proof, copies, matched) if usable else "",
            )
    return rows


def label_run_dir(run_dir: Path, model: str, manifest: Manifest) -> list[dict[str, Any]]:
    summary = read_csv(run_dir / "summary.csv")
    out: list[dict[str, Any]] = []
    for row in summary:
        case = row.get("benchmark_case_id") or row.get("case")
        if case not in manifest.by_case:
            continue
        m = manifest.row(case)
        incident = load_json(manifest.path_of(case, "input"))
        gt = load_json(manifest.path_of(case, "ground_truth"))
        paths = {k: resolve_path(row.get(k), run_dir) for k in ("prediction", "trace", "metrics")}
        load = lambda p: load_json(p) if p else {}  # noqa: E731
        out.extend(label_case(
            model=model, summary_row=row, manifest_row=m, incident=incident, gt=gt,
            prediction=load(paths["prediction"]), trace=load(paths["trace"]), metrics=load(paths["metrics"]),
        ))
    return out


def labels_from_rq2(path: Path, models: list[str], manifest: Manifest) -> list[dict[str, Any]]:
    """Adapter for DiagChain's released results/rq2_*/step_outcomes.csv (paper models).

    Lets the rest of the pipeline be dry-run on the paper's own labels before
    the team's runs are labeled.
    """
    out = []
    gt_cache: dict[str, list[dict]] = {}
    for r in read_csv(path):
        if r["model_display"] not in models or r["case"] not in manifest.by_case:
            continue
        case = r["case"]
        if case not in gt_cache:
            gt_cache[case] = sorted_steps(load_json(manifest.path_of(case, "ground_truth")))
            inc = load_json(manifest.path_of(case, "input"))
            gt_cache[case + "#cards"] = {c["evidence_id"]: c for c in inc["evidence_cards"]}
        step = gt_cache[case][int(r["gold_index"])]
        cards = gt_cache[case + "#cards"]
        proof = step_evidence_ids(step)
        m = manifest.row(case)
        out.append({
            "model": r["model_display"], "case": case, "source_incident_id": m.get("source_incident_id"),
            "noise_tier": m.get("noise_tier"), "dataset": m.get("dataset"), "n_evidence_cards": len(cards),
            "run_outcome": "run_ok", "n_gold_steps": len(gt_cache[case]), "gold_index": int(r["gold_index"]),
            "step_id": step.get("step_id"), "order": step.get("order"), "attack_step": step.get("attack_step"),
            "proof_ids": sorted(proof),
            "proof_sources": sorted({str(cards[e].get("source_type") or "") for e in proof if e in cards}),
            "observed_proof_ids": "", "used_proof_ids": "", "ceaf_pred_index": r.get("ceaf_pred_index", ""),
            "pairwise_order_ok": r.get("pairwise_order_ok"), "stage": r["failure_stage"],
            "label": SHORT.get(r["failure_stage"], "FAIL"),
        })
    return out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run-dir", action="append", default=[], type=Path)
    ap.add_argument("--model", action="append", default=[], help="one name per --run-dir, same order")
    ap.add_argument("--rq2-step-outcomes", type=Path, help="label from DiagChain's released step_outcomes.csv instead")
    ap.add_argument("--rq2-models", default="GPT-5.5,Qwen3-32B")
    ap.add_argument("--manifest", default=None, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    if len(args.run_dir) != len(args.model):
        ap.error("give one --model per --run-dir")
    manifest = Manifest(args.manifest)
    rows: list[dict[str, Any]] = []
    if args.rq2_step_outcomes:
        args.model = [m.strip() for m in args.rq2_models.split(",")]
        rows = labels_from_rq2(args.rq2_step_outcomes, args.model, manifest)
    elif not args.run_dir:
        ap.error("give --run-dir/--model or --rq2-step-outcomes")
    for run_dir, model in zip(args.run_dir, args.model):
        got = label_run_dir(run_dir, model, manifest)
        if not got:
            raise SystemExit(f"no cases from {run_dir} matched {args.manifest}")
        rows.extend(got)
    write_csv(args.out, rows, FIELDS)
    from collections import Counter
    for model in args.model:
        print(model, dict(Counter(r["label"] for r in rows if r["model"] == model)))
        copies = Counter(r.get("copy_outcome") for r in rows if r["model"] == model and r.get("copy_outcome"))
        if copies:
            print("  near-miss target steps:", dict(copies))
    print(f"wrote {len(rows)} step labels -> {args.out}")


if __name__ == "__main__":
    main()
