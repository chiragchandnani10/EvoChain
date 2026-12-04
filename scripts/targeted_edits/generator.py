"""Phase 2 (EVO-13 to EVO-17): build an edited copy of a benchmark case.

Every edit (near-miss copies, random-logs control, coarse clocks, look-alike
logs) reduces to two operations on a case's evidence cards:

* ``added``: new cards to insert (near-miss copies, donor lines), and
* ``transform``: a function applied to every original card (coarse clocks).

The generator then does what DiagChain's own builders do: sort all cards with
``card_sort_key`` (timestamp, origin, line, content), number them E0001.. in that
order, and remap every old ID in the input and the answer key. All 69 original
cases are already in that order, so a build with no edit reproduces the case
exactly (EVO-18, the no-op test). Placement needs no special code: an added
card lands where its timestamp (or, for cards without one, its log file and
line) puts it.

Outputs, under ``<out_dir>/<COND>/`` in the layout of ``data/mutations/*``:

    incidents/<case>.<COND>.input.json
    ground_truth/<case>.<COND>.gt.json
    retrieval_docs/<case>.<COND>.docs.jsonl
    retrieval_graphs/<case>.<COND>.input_graph.json
    meta/<case>.<COND>.build.json      (id map, added and changed cards)

and ``<out_dir>/<COND>_manifest.json`` plus ``Original_manifest.json``.

Leak rules (the model sees the input minus ``benchmark_case_id``,
``source_incident_id``, ``traceability`` and ``source_manifest``; ``incident_id``
is shown as "CASE"): the input keeps exactly its original top-level fields, so
the condition name never reaches the prompt. ``log_sampling.n_cards`` is updated
to the new card count. Condition labels live in the manifest row and the meta
file only.

    python -m targeted_edits.generator --cases ../targeted_edits_out/selected_cases.csv \
        --conditions NOOP,RAND-8,RAND-2 [--out-dir <benchmark>/data/mutations/targeted_edits]

Each condition is built on the cases whose ``edits`` column has its edit code
(RAND and NM: NM cases; CLK: CLK cases; NOOP: all).
"""
from __future__ import annotations

import argparse
import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .common import (
    Manifest, add_benchmark_arg, benchmark_dir, card_key, case_slug, load_json, read_csv,
    remap_ids, set_benchmark_dir, sorted_steps, step_evidence_ids, workspace_dir, write_json,
)

CARD_FIELDS = ("evidence_id", "card_type", "source_type", "origin", "line", "timestamp", "content", "extracted_clues")
DEFAULT_OUT = Path("data") / "mutations" / "targeted_edits"
INTERNAL = "_orig_id"


@dataclass
class AddedCard:
    """A card to insert. ``card`` has every field of a real card except evidence_id."""
    card: dict[str, Any]
    edit: str                                   # NM | RAND | LA
    target_step: str = ""                       # gold step_id the card aims at ("" for RAND)
    provenance: dict[str, Any] = field(default_factory=dict)  # e.g. source card + changed field, or donor case + id


# transform(card) -> (new_card, change_record or None). Must keep evidence_id.
Transform = Callable[[dict[str, Any]], tuple[dict[str, Any], dict[str, Any] | None]]


@dataclass
class BuiltCase:
    incident: dict[str, Any]
    gt: dict[str, Any]
    id_map: dict[str, str]                      # original id -> new id
    added: list[dict[str, Any]]                 # one record per added card, with its new id
    changed: list[dict[str, Any]]               # one record per transformed original card
    pinned_source_handles: bool


def _diagchain():
    from build_reconstruction_benchmark import build_source_handle_map, card_sort_key, extract_clues, source_key
    return build_source_handle_map, card_sort_key, extract_clues, source_key


def _complete_card(card: dict[str, Any], what: str) -> dict[str, Any]:
    """Fill extracted_clues with DiagChain's extractor; refuse cards missing real fields."""
    _, _, extract_clues, _ = _diagchain()
    out = copy.deepcopy(card)
    missing = [k for k in CARD_FIELDS if k not in ("evidence_id", "extracted_clues") and k not in out]
    if missing:
        raise ValueError(f"{what}: missing card fields {missing}")
    out["extracted_clues"] = extract_clues(str(out.get("content") or ""))
    return out


def build_case(
    incident: dict[str, Any],
    gt: dict[str, Any],
    *,
    added: Iterable[AddedCard] = (),
    transform: Transform | None = None,
    sort_key: Callable[[dict[str, Any]], Any] | None = None,
) -> BuiltCase:
    """Apply an edit to one case and return the renumbered input and answer key.

    Cards are numbered in DiagChain's ``card_sort_key`` order unless the edit
    gives its own ``sort_key`` (coarse clocks breaks time ties without leaking order)."""
    build_source_handle_map, card_sort_key, extract_clues, source_key = _diagchain()
    number_key = sort_key or card_sort_key
    originals = incident["evidence_cards"]
    added = list(added)

    cards: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for card in originals:
        new = copy.deepcopy(card)
        if transform is not None:
            new, change = transform(new)
            if new.get("evidence_id") != card["evidence_id"]:
                raise ValueError("transform must not change evidence_id")
            if change:
                changed.append({"original_evidence_id": card["evidence_id"], **change})
            if new.get("content") != card.get("content"):
                new["extracted_clues"] = extract_clues(str(new.get("content") or ""))
        new[INTERNAL] = card["evidence_id"]
        cards.append(new)

    for i, a in enumerate(added):
        new = _complete_card(a.card, f"added card {i} ({a.edit})")
        new.pop("evidence_id", None)
        new["_added"] = i
        cards.append(new)

    seen: dict[tuple, str] = {}
    lines: dict[tuple, str] = {}
    for c in cards:
        who = str(c.get(INTERNAL, f"added card {c.get('_added')}"))
        k = card_key(c)
        if k in seen:
            raise ValueError(f"two cards share (origin, line, content): {seen[k]} and {who}")
        seen[k] = who
        if c.get("line") is not None:
            ol = (str(c.get("origin")), c.get("line"))
            if ol in lines:
                raise ValueError(f"two cards share line {ol[1]} of {ol[0]!r}: {lines[ol]} and {who}")
            lines[ol] = who

    # Source handles (SRC001..) are recomputed from the sorted set of origins when
    # docs are built. A new origin would shift the handles of existing cards, so in
    # that case pin every card's handle to its original value.
    handles = build_source_handle_map(originals)
    pin = any(source_key(c) not in handles for c in cards)
    if pin:
        for c in sorted(cards, key=card_sort_key):
            handles.setdefault(source_key(c), f"SRC{len(handles) + 1:03d}")

    id_map: dict[str, str] = {}
    added_records: list[dict[str, Any]] = []
    new_cards: list[dict[str, Any]] = []
    for n, c in enumerate(sorted(cards, key=number_key), start=1):
        new_id = f"E{n:04d}"
        if INTERNAL in c:
            id_map[c[INTERNAL]] = new_id
        else:
            a = added[c["_added"]]
            added_records.append({
                "evidence_id": new_id, "edit": a.edit, "target_step": a.target_step,
                "provenance": a.provenance, "origin": c.get("origin"), "line": c.get("line"),
                "timestamp": c.get("timestamp"), "content": c.get("content"),
            })
        out = {k: v for k, v in c.items() if not k.startswith("_")}
        out["evidence_id"] = new_id
        if pin:
            out["source_handle"] = handles[source_key(out)]
        # keep DiagChain's field order
        new_cards.append({k: out[k] for k in [*CARD_FIELDS, *[k for k in out if k not in CARD_FIELDS]] if k in out})

    for rec in changed:
        rec["evidence_id"] = id_map[rec["original_evidence_id"]]

    inc = remap_ids({k: v for k, v in incident.items() if k != "evidence_cards"}, id_map)
    inc["evidence_cards"] = new_cards
    if isinstance(inc.get("log_sampling"), dict) and "n_cards" in inc["log_sampling"]:
        inc["log_sampling"]["n_cards"] = len(new_cards)
    # keep the original key order (evidence_cards last only if it was last)
    inc = {k: inc[k] for k in incident}
    new_gt = remap_ids(copy.deepcopy(gt), id_map)
    return BuiltCase(inc, new_gt, id_map, added_records, changed, pin)


# ------------------------------------------------------------------ checks (EVO-17)
def check_case(orig_incident: dict, orig_gt: dict, built: BuiltCase, *, allow_content_change: bool = False,
               sort_key: Callable[[dict[str, Any]], Any] | None = None) -> list[str]:
    """Answer-key and numbering invariants. Returns a list of problems (empty = pass)."""
    _, card_sort_key, _, _ = _diagchain()
    card_sort_key = sort_key or card_sort_key
    problems: list[str] = []
    cards = built.incident["evidence_cards"]
    ids = [c["evidence_id"] for c in cards]
    if ids != [f"E{i:04d}" for i in range(1, len(cards) + 1)]:
        problems.append("card ids are not E0001..En in order")
    if [c["evidence_id"] for c in sorted(cards, key=card_sort_key)] != ids:
        problems.append("cards are not in DiagChain's card_sort_key order")
    orig_ids = [c["evidence_id"] for c in orig_incident["evidence_cards"]]
    if sorted(built.id_map) != sorted(orig_ids) or len(set(built.id_map.values())) != len(orig_ids):
        problems.append("id map is not one-to-one over the original cards")
    if len(cards) != len(orig_ids) + len(built.added):
        problems.append("card count != original + added")
    if set(built.incident) != set(orig_incident):
        problems.append(f"input top-level fields changed: {sorted(set(built.incident) ^ set(orig_incident))}")

    by_old = {c["evidence_id"]: c for c in orig_incident["evidence_cards"]}
    by_new = {c["evidence_id"]: c for c in cards}
    inverse = {v: k for k, v in built.id_map.items()}
    changed_ids = {r["evidence_id"] for r in built.changed}
    for new_id, c in by_new.items():
        if new_id in inverse:
            old = by_old[inverse[new_id]]
            fields = [k for k in CARD_FIELDS if k != "evidence_id"]
            diff = [k for k in fields if c.get(k) != old.get(k)]
            if diff and not (allow_content_change and new_id in changed_ids):
                problems.append(f"{new_id} (was {old['evidence_id']}) changed fields {diff}")

    og, ng = sorted_steps(orig_gt), sorted_steps(built.gt)
    if [s.get("step_id") for s in og] != [s.get("step_id") for s in ng]:
        problems.append("answer-key steps or their order changed")
    for so, sn in zip(og, ng):
        if {k: v for k, v in so.items() if k != "supporting_evidence"} != {k: v for k, v in sn.items() if k != "supporting_evidence"}:
            problems.append(f"answer-key step {so.get('step_id')} changed beyond its evidence ids")
        mapped = {built.id_map.get(e) for e in step_evidence_ids(so)}
        if mapped != step_evidence_ids(sn):
            problems.append(f"step {so.get('step_id')}: proof ids not remapped correctly")
        for old_e in step_evidence_ids(so):
            if old_e in by_old and built.id_map.get(old_e) in by_new:
                a, b = by_old[old_e], by_new[built.id_map[old_e]]
                if a.get("content") != b.get("content") and not allow_content_change:
                    problems.append(f"proof card {old_e} content changed")
    added_ids = {r["evidence_id"] for r in built.added}
    cited = set().union(*(step_evidence_ids(s) for s in ng)) if ng else set()
    for edge in built.gt.get("causal_edges") or []:
        cited |= set(edge.get("supporting_evidence") or [])
    if cited & added_ids:
        problems.append(f"answer key cites added cards {sorted(cited & added_ids)}")
    if remap_ids(copy.deepcopy(built.gt), inverse) != orig_gt:
        problems.append("answer key differs from the original after mapping ids back")
    return problems


def audit_files(paths: dict[str, Path]) -> list[str]:
    """DiagChain's own leakage and graph audits (EVO-17)."""
    import audit_input_graph_artifacts as G
    import audit_inputs_no_leakage as A
    problems = [f"input audit: {f['check']}: {f.get('detail', '')}" for f in A.audit_input(paths["input"])["findings"]]
    _, graph_findings = G.audit_graph(paths["input_graph"])
    problems += [f"graph audit: {f.get('rule')}" for f in graph_findings]
    _, doc_findings = G.read_docs(paths["retrieval_docs"])
    problems += [f"docs audit: {f.get('rule')}" for f in doc_findings]
    for path in (paths["retrieval_docs"], paths["input_graph"]):
        problems += [f"forbidden text in {path.name}: {r.get('rule')}" for r in G.count_forbidden_text(path) if int(r.get("count") or 0)]
    return problems


# ------------------------------------------------------------------ writing (EVO-15, EVO-16)
def variant_paths(out_dir: Path, condition: str, case: str) -> dict[str, Path]:
    slug = case_slug(f"{case}.{condition}")
    base = out_dir / condition
    return {
        "input": base / "incidents" / f"{slug}.input.json",
        "ground_truth": base / "ground_truth" / f"{slug}.gt.json",
        "retrieval_docs": base / "retrieval_docs" / f"{slug}.docs.jsonl",
        "input_graph": base / "retrieval_graphs" / f"{slug}.input_graph.json",
        "meta": base / "meta" / f"{slug}.build.json",
    }


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(workspace_dir().resolve()))
    except ValueError:
        return str(path.resolve())


def write_case(
    out_dir: Path,
    condition: str,
    manifest_row: dict[str, Any],
    orig_incident: dict[str, Any],
    orig_gt: dict[str, Any],
    built: BuiltCase,
    *,
    extra_meta: dict[str, Any] | None = None,
    allow_content_change: bool = False,
    sort_key: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    """Write one built case, rebuild its search docs and graph, run the checks and audits."""
    from build_input_graphs import build_one

    case = str(manifest_row["benchmark_case_id"])
    variant = f"{case}.{condition}"
    paths = variant_paths(out_dir, condition, case)
    gt = copy.deepcopy(built.gt)
    for key in ("benchmark_case_id",):
        if key in gt:
            gt[key] = variant
    inc = copy.deepcopy(built.incident)
    if "benchmark_case_id" in inc:  # hidden from the model
        inc["benchmark_case_id"] = variant
    write_json(paths["input"], inc)
    write_json(paths["ground_truth"], gt)
    build_one(paths["input"], paths["input_graph"], docs_path=paths["retrieval_docs"],
              refresh_clues=False, write_normalized_input=False)

    problems = check_case(orig_incident, orig_gt, built, allow_content_change=allow_content_change, sort_key=sort_key)
    problems += audit_files(paths)
    write_json(paths["meta"], {
        "case": case, "condition": condition, "variant": variant,
        "n_original_cards": len(orig_incident["evidence_cards"]), "n_cards": len(inc["evidence_cards"]),
        "id_map": built.id_map, "added": built.added, "changed": built.changed,
        "pinned_source_handles": built.pinned_source_handles, "problems": problems, **(extra_meta or {}),
    })
    if problems:
        raise AssertionError(f"{variant}: " + "; ".join(problems[:10]))

    row = copy.deepcopy(manifest_row)
    row.update({
        "benchmark_case_id": variant,
        "input": _rel(paths["input"]),
        "ground_truth": _rel(paths["ground_truth"]),
        "retrieval_docs": _rel(paths["retrieval_docs"]),
        "input_graph": _rel(paths["input_graph"]),
        "oracle_prediction": "",
        "n_evidence_cards": len(inc["evidence_cards"]),
        "n_background_cards": int(manifest_row.get("n_background_cards") or 0) + len(built.added),
        "targeted_edit_condition": condition,
        "original_benchmark_case_id": case,
        "n_added_cards": len(built.added),
        "n_changed_cards": len(built.changed),
        "build_meta": _rel(paths["meta"]),
    })
    return row


def write_manifest(out_dir: Path, name: str, rows: list[dict[str, Any]], *, source_manifest: Path, note: str) -> Path:
    path = out_dir / f"{name}_manifest.json"
    write_json(path, {
        "benchmark_version": "0.1",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "targeted_edit_condition": name,
        "source_manifest": _rel(source_manifest),
        "note": note,
        "incidents": rows,
    })
    return path


# ------------------------------------------------------------------ conditions
# Each edit registers a planner: (case, manifest_row, incident, gt, context) ->
# dict(added=[AddedCard], transform=Transform|None, meta={...}, allow_content_change=bool,
#      sort_key=callable|None).
Planner = Callable[..., dict[str, Any]]
PLANNERS: dict[str, Planner] = {
    "NOOP": lambda *a, **k: {},  # renumber and rebuild only (EVO-18)
}
# Modules that register planners (imported on first use; they import this module).
PLANNER_MODULES = ("rand_control", "near_miss", "clocks", "lookalike")
# Which cases each edit uses: the code in selected_cases.csv's ``edits`` column.
CASE_EDIT = {"NOOP": None, "RAND": "NM", "NM": "NM", "CLK": "CLK", "LA": "LA"}


def load_planners() -> None:
    import importlib

    pkg = __package__ or "targeted_edits"
    for mod in PLANNER_MODULES:
        importlib.import_module(f"{pkg}.{mod}")
    # Under `python -m`, this file runs as __main__ while planners register in the
    # package's copy of the module; merge so both see them.
    canonical = importlib.import_module(f"{pkg}.generator")
    if canonical.PLANNERS is not PLANNERS:
        PLANNERS.update(canonical.PLANNERS)


def planner_name(condition: str) -> str:
    return condition if condition in PLANNERS else condition.split("-")[0]


def cases_for(condition: str, selected: list[dict[str, str]]) -> list[str]:
    code = CASE_EDIT.get(planner_name(condition))
    cases = [r["case"] for r in selected if code is None or code in str(r.get("edits") or "").split("+")]
    if code in ("NM", "CLK"):  # only cases that kept targets (rewritable / hideable steps)
        from .targets import load_targets

        with_targets = {t["case"] for t in load_targets(edit=code)}
        cases = [c for c in cases if c in with_targets]
    return cases


def require_inside_benchmark(out_dir: Path) -> None:
    """DiagChain's graph audit and the run launcher both resolve paths inside the checkout."""
    if not out_dir.resolve().is_relative_to(benchmark_dir().resolve()):
        raise SystemExit(f"--out-dir must be inside {benchmark_dir()} (e.g. {DEFAULT_OUT}), got {out_dir}")


def build_condition(
    condition: str,
    cases: list[str],
    manifest: Manifest,
    out_dir: Path,
    *,
    context: dict[str, Any] | None = None,
) -> Path:
    require_inside_benchmark(out_dir)
    load_planners()
    name = planner_name(condition)
    if name not in PLANNERS:
        raise SystemExit(f"no planner for condition {condition!r} (known: {sorted(PLANNERS)})")
    planner = PLANNERS[name]
    context = {"manifest": manifest, **(context or {})}
    rows = []
    for case in cases:
        row = manifest.row(case)
        inc, gt = load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))
        plan = planner(case, row, inc, gt, condition=condition, context=context)
        built = build_case(inc, gt, added=plan.get("added", ()), transform=plan.get("transform"),
                           sort_key=plan.get("sort_key"))
        rows.append(write_case(out_dir, condition, row, inc, gt, built, extra_meta=plan.get("meta"),
                               allow_content_change=plan.get("allow_content_change", False),
                               sort_key=plan.get("sort_key")))
    return write_manifest(out_dir, condition, rows, source_manifest=manifest.path,
                          note=f"Targeted Case Edits condition {condition}; built by targeted_edits.generator")


def write_original_manifest(cases: list[str], manifest: Manifest, out_dir: Path) -> Path:
    rows = []
    for case in cases:
        row = copy.deepcopy(manifest.row(case))
        row["targeted_edit_condition"] = "Original"
        row["original_benchmark_case_id"] = case
        rows.append(row)
    return write_manifest(out_dir, "Original", rows, source_manifest=manifest.path,
                          note="Unedited chosen cases (noise reruns, EVO-38)")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", required=True, type=Path, help="selected_cases.csv (column: case)")
    ap.add_argument("--conditions", default="NOOP")
    ap.add_argument("--out-dir", type=Path, default=None, help=f"default <benchmark>/{DEFAULT_OUT}")
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--targets", type=Path, default=None, help="targets.csv (default: results repo targeted_edits_out/)")
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    out_dir = (args.out_dir or benchmark_dir() / DEFAULT_OUT).resolve()
    require_inside_benchmark(out_dir)
    manifest = Manifest(args.manifest)
    selected = read_csv(args.cases)
    print("wrote", write_original_manifest([r["case"] for r in selected], manifest, out_dir))
    context = {"targets": args.targets} if args.targets else {}
    for cond in [c.strip() for c in args.conditions.split(",") if c.strip()]:
        cases = cases_for(cond, selected)
        path = build_condition(cond, cases, manifest, out_dir, context=context)
        print(f"{cond}: {len(cases)} cases, checks and audits passed -> {path}")


if __name__ == "__main__":
    main()
