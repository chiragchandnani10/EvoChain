"""Tickets 1.2 (eligible steps) and 1.4 (case selection).

    python -m targeted_edits.eligibility steps --labels step_labels.csv \
        [--query-log query_log.csv] --out eligible_steps.csv
    python -m targeted_edits.eligibility select --eligible eligible_steps.csv \
        --out selected_cases.csv [--n-cases 10] [--min-steps 20]

Eligibility (a step can only be pushed into a failure it has not already hit):
  look-alike logs  (LA, aims at E1): label is not E1     -> E2/E3/E4/OK
  suspicious decoys (SD, aims at E2): label is not E1/E2 -> E3/E4/OK
  separated proof   (designed, not run, E3): not E1/E2 and >=2 proof cards
  clock edits       (E4):             not E1; coarse clocks targets steps OK in
                                      every model (E4 is checked last)
S0 and failed runs are never eligible. The strict rule ("eligible in every
model") gives the *_all columns that case selection uses.
Edits need raw-tier donors, so only clean and noisy cases are selectable.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .common import add_benchmark_arg, set_benchmark_dir, Manifest, read_csv, split_ids, write_csv

OK_LABELS = {"E1", "E2", "E3", "E4", "OK"}
RULES = {
    "la": lambda lab: lab in OK_LABELS and lab != "E1",
    "sd": lambda lab: lab in {"E3", "E4", "OK"},
    "clock": lambda lab: lab in OK_LABELS and lab != "E1",
}


def found_by_counts(query_rows: list[dict[str, str]]) -> dict[tuple[str, str], list[set[str]]]:
    """(model, case) -> list of returned-id sets for replayable queries."""
    out: dict[tuple[str, str], list[set[str]]] = defaultdict(list)
    for r in query_rows:
        if str(r.get("replayable")).lower() == "true":
            out[(r["model"], r["case"])].append(set(split_ids(r["returned_ids"])))
    return out


def eligible_steps(label_rows: list[dict[str, str]], query_rows: list[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    models = sorted({r["model"] for r in label_rows})
    found = found_by_counts(query_rows or [])
    by_step: dict[tuple[str, int], dict[str, dict[str, str]]] = defaultdict(dict)
    for r in label_rows:
        by_step[(r["case"], int(r["gold_index"]))][r["model"]] = r
    out = []
    for (case, gi), per_model in sorted(by_step.items()):
        any_row = next(iter(per_model.values()))
        proof = split_ids(any_row["proof_ids"])
        row: dict[str, Any] = {
            "case": case,
            "source_incident_id": any_row["source_incident_id"],
            "noise_tier": any_row["noise_tier"],
            "dataset": any_row["dataset"],
            "n_evidence_cards": int(any_row["n_evidence_cards"]),
            "n_gold_steps": int(any_row["n_gold_steps"]),
            "gold_index": gi,
            "step_id": any_row["step_id"],
            "attack_step": any_row["attack_step"],
            "proof_ids": proof,
            "n_proof": len(proof),
            "proof_sources": any_row["proof_sources"],
        }
        for edit in ("la", "sd", "clock"):
            row[f"{edit}_eligible_all"] = True
        row["sep_eligible_all"] = len(proof) >= 2
        n_found_total = 0
        for m in models:
            lab = per_model.get(m, {}).get("label", "MISSING")
            row[f"label_{m}"] = lab
            for edit, rule in RULES.items():
                ok = rule(lab)
                row[f"{edit}_eligible_{m}"] = ok
                row[f"{edit}_eligible_all"] = row[f"{edit}_eligible_all"] and ok
            row["sep_eligible_all"] = row["sep_eligible_all"] and RULES["sd"](lab)
            if query_rows is not None:
                n_found = sum(1 for ids in found.get((m, case), []) if ids & set(proof))
                row[f"queries_found_{m}"] = n_found
                n_found_total += n_found
        if query_rows is not None:
            row["queries_found_total"] = n_found_total
        out.append(row)
    return out


EDIT_CODES = {"LA", "NM", "CLK"}


def parse_edits(value: str | None) -> set[str]:
    """``LA+NM``, ``NM``, ``CLK``, ``NM+CLK`` ... -> set of edit codes (missing means ``LA+NM``)."""
    codes = {x.strip() for x in (value or "LA+NM").split("+") if x.strip()}
    if not codes or codes - EDIT_CODES:
        raise ValueError(f"edits must be a +-joined subset of {sorted(EDIT_CODES)}, got {value!r}")
    return codes


def fixed_cases(elig: list[dict[str, Any]], choice: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Build the selection table for a hand-chosen list (rows: case, edits, reason), in that order.

    ``edits`` says which edits use the case, joined with ``+``: ``LA`` look-alike
    logs (search-only since Dec 3, EVO-19), ``NM`` near-miss copies (EVO-20; the
    ``sd_steps`` column counts its eligible steps), ``CLK`` coarse clocks (EVO-24;
    ``clk_steps`` counts steps that are OK in every model, since E4 is checked last).
    """
    per_case: dict[str, dict[str, Any]] = {}
    for r in elig:
        c = per_case.setdefault(r["case"], {
            "case": r["case"], "source_incident_id": r["source_incident_id"], "noise_tier": r["noise_tier"],
            "dataset": r["dataset"], "n_evidence_cards": int(r["n_evidence_cards"]), "n_gold_steps": int(r["n_gold_steps"]),
            "la_steps": 0, "sd_steps": 0, "clk_steps": 0,
        })
        c["la_steps"] += _truthy(r["la_eligible_all"])
        c["sd_steps"] += _truthy(r["sd_eligible_all"])
        labels = [v for k, v in r.items() if k.startswith("label_")]
        c["clk_steps"] += bool(labels) and all(v == "OK" for v in labels)
    out = []
    for ch in choice:
        c = dict(per_case[ch["case"]])
        codes = parse_edits(ch.get("edits"))
        c["edits"] = "+".join(x for x in ("LA", "NM", "CLK") if x in codes)
        c["selection_reason"] = (
            f"{c['la_steps']} look-alike + {c['sd_steps']} near-miss strict-eligible, "
            f"{c['clk_steps']} clocks targets, of {c['n_gold_steps']} steps; {ch['reason']}"
        )
        out.append(c)
    return out


def select_cases(
    elig: list[dict[str, Any]],
    *,
    n_cases: int = 10,
    min_steps: int = 20,
    max_cards: int = 1000,
    tiers: tuple[str, ...] = ("clean", "noisy"),
) -> list[dict[str, Any]]:
    """Greedy, diversity-aware pick.

    Score = strict-eligible LA steps + SD steps. We take the best case per
    (dataset, tier) bucket in round-robin so sources and tiers mix, allow only
    one tier per incident until every incident has had a turn, and stop when
    n_cases are chosen (or keep going past n_cases until both edits reach
    ``min_steps`` eligible steps).
    """
    per_case: dict[str, dict[str, Any]] = {}
    for r in elig:
        c = per_case.setdefault(r["case"], {
            "case": r["case"], "source_incident_id": r["source_incident_id"], "noise_tier": r["noise_tier"],
            "dataset": r["dataset"], "n_evidence_cards": r["n_evidence_cards"], "n_gold_steps": r["n_gold_steps"],
            "la_steps": 0, "sd_steps": 0, "la_found_steps": 0,
        })
        c["la_steps"] += bool(_truthy(r["la_eligible_all"]))
        c["sd_steps"] += bool(_truthy(r["sd_eligible_all"]))
        c["la_found_steps"] += bool(_truthy(r["la_eligible_all"]) and int(r.get("queries_found_total") or 0) > 0)
    cands = [
        c for c in per_case.values()
        # 1.4: at least one strict-eligible step for EACH edit
        if c["noise_tier"] in tiers and c["n_evidence_cards"] <= max_cards and c["la_steps"] >= 1 and c["sd_steps"] >= 1
    ]
    buckets: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for c in cands:
        buckets[(c["dataset"], c["noise_tier"])].append(c)
    for b in buckets.values():
        b.sort(key=lambda c: (-(c["la_steps"] + c["sd_steps"]), -c["n_gold_steps"], c["case"]))

    chosen: list[dict] = []
    used_incidents: set[str] = set()

    def totals() -> tuple[int, int]:
        return sum(c["la_steps"] for c in chosen), sum(c["sd_steps"] for c in chosen)

    for allow_repeat in (False, True):
        progress = True
        while progress:
            progress = False
            for key in sorted(buckets):
                la, sd = totals()
                if len(chosen) >= n_cases and la >= min_steps and sd >= min_steps:
                    break
                for c in buckets[key]:
                    if c in chosen or (not allow_repeat and c["source_incident_id"] in used_incidents):
                        continue
                    c["selection_reason"] = (
                        f"{c['la_steps']} LA + {c['sd_steps']} SD strict-eligible of {c['n_gold_steps']} steps; "
                        f"best remaining in {key[0]}/{key[1]}"
                    ) + (" (2nd tier of incident)" if allow_repeat and c["source_incident_id"] in used_incidents else "")
                    chosen.append(c)
                    used_incidents.add(c["source_incident_id"])
                    progress = True
                    break
            la, sd = totals()
            if len(chosen) >= n_cases and la >= min_steps and sd >= min_steps:
                break
        la, sd = totals()
        if len(chosen) >= n_cases and la >= min_steps and sd >= min_steps:
            break
    return chosen


def _truthy(v: Any) -> bool:
    return v is True or str(v).lower() == "true"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("steps")
    s.add_argument("--labels", required=True, type=Path)
    s.add_argument("--query-log", type=Path)
    s.add_argument("--out", required=True, type=Path)
    c = sub.add_parser("select")
    c.add_argument("--eligible", required=True, type=Path)
    c.add_argument("--out", required=True, type=Path)
    c.add_argument("--n-cases", type=int, default=10)
    c.add_argument("--min-steps", type=int, default=20)
    c.add_argument("--max-cards", type=int, default=1000)
    c.add_argument("--manifest", type=Path, default=None)
    c.add_argument("--cases", type=Path, help="CSV (case, reason) of a hand-chosen list; skips the greedy pick")
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    if args.cmd == "steps":
        rows = eligible_steps(read_csv(args.labels), read_csv(args.query_log) if args.query_log else None)
        write_csv(args.out, rows)
        print(f"{len(rows)} steps; LA eligible (all models) = {sum(r['la_eligible_all'] for r in rows)}, "
              f"SD eligible = {sum(r['sd_eligible_all'] for r in rows)} -> {args.out}")
    else:
        rows = read_csv(args.eligible)
        for r in rows:
            for k in ("n_evidence_cards", "n_gold_steps"):
                r[k] = int(r[k])
        if args.cases:
            chosen = fixed_cases(rows, read_csv(args.cases))
        else:
            chosen = select_cases(rows, n_cases=args.n_cases, min_steps=args.min_steps, max_cards=args.max_cards)
        write_csv(args.out, chosen)
        print(Counter((c["dataset"], c["noise_tier"]) for c in chosen))
        def used(col: str, code: str) -> int:
            return sum(int(c[col]) for c in chosen if code in parse_edits(c.get("edits")))
        print(f"{len(chosen)} cases, look-alike steps={used('la_steps', 'LA')}, "
              f"near-miss steps={used('sd_steps', 'NM')}, clocks targets={used('clk_steps', 'CLK')} -> {args.out}")


if __name__ == "__main__":
    main()
