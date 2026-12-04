"""SUPERSEDED DRAFT (pre-Dec 3 design: look-alike logs and suspicious decoys from raw-tier donors).
It does not run against the Phase 2 generator; Phase 3 (EVO-19/20/21/24) replaces it.
Kept for its ECRAG scoring helpers (Scorer, la_feasibility, rank_lookalikes).

Tickets 3.1-3.3 - choose donors for each edit and build every condition.

    python -m targeted_edits.edits --selected selected_cases.csv --eligible eligible_steps.csv \
        [--query-log query_log.csv] --out-root data/mutations/targeted_edits_20261203 \
        [--conditions LA-light,LA-heavy,SD-light,SD-heavy,RAND-heavy] [--noop]

Edits (per targeted step; strengths are donors per step):
  LA  look-alike logs   light 5 / heavy 20. Real raw lines that score highest
      with ECRAG's support_score against the vague queries that found the
      proof, so they crowd the proof out of the top 32.
  SD  suspicious decoys light 2 / heavy 8. Real raw lines near the proof in
      the raw log that look suspicious to ECRAG (card_security_bonus) and match
      the same queries, so they show up next to the proof.
  RAND random-logs control: the same number of donors as the heaviest edit
      for that case, drawn uniformly from the pool. Any strength is supported
      (RAND-light / RAND-heavy); the default run uses RAND-heavy only.

Every other strictly eligible step (by gold order) is a candidate target, capped
at --max-targets per case spread across the chain; all other eligible steps stay
untouched as spillover controls.
"""
from __future__ import annotations

import argparse
import random
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Any

from .common import add_benchmark_arg, set_benchmark_dir, Manifest, load_json, read_csv, sorted_steps, split_ids, step_evidence_ids, write_csv, write_json
from .donors import DonorPool, build_pool
from .generator import Insertion, write_variant

STRENGTHS = {"LA": {"light": 5, "heavy": 20}, "SD": {"light": 2, "heavy": 8}}
DEFAULT_CONDITIONS = ["LA-light", "LA-heavy", "SD-light", "SD-heavy", "RAND-heavy"]


def _ecrag():
    from evidence_centric_rag import card_security_bonus, support_score  # noqa: WPS433
    return card_security_bonus, support_score


def step_queries(
    case: str,
    proof: set[str],
    step: dict[str, Any],
    query_rows: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Queries that found this step's proof in the original case (any model).

    Falls back to the gold step's own wording (no card content) when no logged
    query found it - e.g. when the proof was only seen through a typed action.
    """
    seen, out = set(), []
    for r in query_rows:
        if r["case"] != case or str(r.get("replayable")).lower() != "true":
            continue
        if set(split_ids(r["returned_ids"])) & proof and r["effective_query"] not in seen:
            seen.add(r["effective_query"])
            out.append({"query": r["effective_query"], "source": f"log:{r['model']}:{r['obs_index']}"})
    if not out:
        text = " ".join(str(step.get(k) or "") for k in ("attack_step", "step_description", "tactic")).strip()
        out.append({"query": text, "source": "gold_step_text"})
    return out


def pick_targets(steps: list[dict[str, Any]], fraction: float, max_targets: int | None = None,
                 feasible: dict[str, bool] | None = None) -> tuple[list, list]:
    """Every other eligible step, capped and spread over the chain.

    When ``feasible`` is given, steps the edit cannot move (see la_feasibility)
    are never targets while feasible ones exist; they stay as controls.
    """
    steps = sorted(steps, key=lambda r: int(r["gold_index"]))
    if not steps:
        return [], []
    pool = steps
    if feasible is not None and any(feasible.get(str(s["step_id"])) for s in steps):
        pool = [s for s in steps if feasible.get(str(s["step_id"]))]
    stride = max(1, round(1 / fraction)) if fraction > 0 else len(pool) + 1
    targets = [s for i, s in enumerate(pool) if i % stride == 0]
    if max_targets is not None and len(targets) > max_targets:
        # spread the kept targets over the whole chain (early, middle, late)
        idx = [round(i * (len(targets) - 1) / max(1, max_targets - 1)) for i in range(max_targets)]
        targets = [targets[i] for i in sorted(set(idx))]
    controls = [s for s in steps if s not in targets]
    return targets, controls


class Scorer:
    """Approximates ECRAG's final rerank score of a card for a query.

    ECRAG ranks candidates by support_score(query, card, base=tfidf(query, card)).
    Donor cards are not in the case yet, so their TF-IDF part is computed with
    the original case's vectorizer on the donor's retrieval-doc text.
    """

    def __init__(self, st):
        from build_reconstruction_benchmark import attach_source_handles, make_retrieval_doc_text
        from evidence_centric_rag import card_security_bonus, support_score
        self.st, self.support, self.bonus = st, support_score, card_security_bonus
        self._attach, self._doc = attach_source_handles, make_retrieval_doc_text
        self._qcache: dict[str, Any] = {}

    def _qv(self, q: str):
        if q not in self._qcache:
            self._qcache[q] = self.st.vectorizer.transform([q]) if getattr(self.st, "tfidf_matrix", None) is not None else None
        return self._qcache[q]

    def tfidf(self, q: str, card: dict[str, Any]) -> float:
        qv = self._qv(q)
        if qv is None:
            return 0.0
        dv = self.st.vectorizer.transform([self._doc(self._attach([card])[0])])
        return float((dv @ qv.T).toarray().ravel()[0])

    def score(self, q: str, card: dict[str, Any]) -> float:
        return self.support(q, card, base_score=self.tfidf(q, card))

    def proof_score(self, q: str, proof_ids: set[str]) -> float:
        cards = [self.st.cards_by_id[e] for e in proof_ids if e in self.st.cards_by_id]
        return max((self.score(q, c) for c in cards), default=0.0)


def la_feasibility(scorer: Scorer, pool: DonorPool, cards: list[dict], queries: list[str],
                   proof: set[str], *, budget: int, top_k: int = 32) -> dict[str, Any]:
    """Can `budget` harmless donors push this proof out of the top `top_k`?

    Per query: the proof leaves the top k only if >= k cards out-score it.
    need = k - (original cards already above it); feasible if enough donors in
    the pool beat the proof and need <= budget, for at least half the queries.
    ECRAG's alert prior gives alert-card proofs (excytin) ~+3, so no harmless
    log line can out-score them: those steps come out infeasible.
    """
    ok, detail = 0, []
    for q in queries:
        bar = scorer.proof_score(q, proof)
        above = sum(1 for c in cards if c["evidence_id"] not in proof and scorer.score(q, c) > bar)
        donors_above = sum(1 for c in pool.donors if scorer.score(q, c) > bar)
        need = max(0, top_k - above)
        good = need <= min(budget, donors_above)
        ok += good
        detail.append({"proof_score": round(bar, 3), "case_cards_above": above, "donors_above": donors_above, "need": need})
    return {"feasible": ok * 2 >= len(queries) and ok > 0, "per_query": detail}


def rank_lookalikes(pool: DonorPool, queries: list[str], used: set[int],
                    scorer: "Scorer | None" = None, proof_ids: set[str] | None = None) -> list[tuple[float, dict]]:
    """Donors that out-score the proof on the most queries, then by mean margin."""
    _, support_score = _ecrag()
    bar = {q: scorer.proof_score(q, proof_ids or set()) for q in queries} if scorer else {q: 0.0 for q in queries}
    scored = []
    for card in pool.donors:
        if pool.position(card) in used:
            continue
        per_q = [(scorer.score(q, card) if scorer else support_score(q, card)) - bar[q] for q in queries]
        beats = sum(1 for m in per_q if m > 0)
        mean_margin = sum(per_q) / max(1, len(per_q))
        scored.append((beats + 0.01 * mean_margin, card))
    scored.sort(key=lambda t: (-t[0], pool.position(t[1])))
    return scored


def rank_decoys(pool: DonorPool, queries: list[str], proof_cards: list[dict], used: set[tuple],
                *, need: int, window: int = 100) -> list[tuple[float, dict]]:
    card_security_bonus, support_score = _ecrag()
    proof_pos = [p for p in (pool.position(c) for c in proof_cards) if p is not None]
    if not proof_pos:
        return []
    while True:
        near = [c for c in pool.donors
                if pool.position(c) not in used and min(abs(pool.position(c) - p) for p in proof_pos) <= window]
        if len(near) >= 3 * need or window >= len(pool.raw_cards):
            break
        window *= 2
    scored = []
    for card in near:
        bonus = card_security_bonus(card)
        s = bonus + sum(support_score(q, card) for q in queries) / max(1, len(queries))
        scored.append((s + (1.0 if bonus > 0 else 0.0), card))
    scored.sort(key=lambda t: (-t[0], pool.position(t[1])))
    return scored


def plan_case(
    manifest: Manifest,
    case: str,
    elig_rows: list[dict[str, str]],
    query_rows: list[dict[str, str]],
    conditions: list[str],
    *,
    target_fraction: float = 0.5,
    max_targets: int | None = 4,
    seed: int = 562,
) -> tuple[dict[str, list[Insertion]], dict[str, list[dict]], DonorPool, dict, dict]:
    incident = load_json(manifest.path_of(case, "input"))
    gt = load_json(manifest.path_of(case, "ground_truth"))
    pool = build_pool(manifest, case, incident, gt)
    from run_chain_reconstruction_paper_systems import build_state
    scorer = Scorer(build_state(manifest.path_of(case, "input"), manifest.path_of(case, "retrieval_docs"),
                                manifest.path_of(case, "input_graph")))
    gold = {str(s.get("step_id")): s for s in sorted_steps(gt)}
    cards = {c["evidence_id"]: c for c in incident["evidence_cards"]}

    def truthy(v):  # csv booleans
        return v is True or str(v).lower() == "true"

    plans: dict[str, list[Insertion]] = {}
    target_info: dict[str, list[dict]] = {}
    la_rows = [r for r in elig_rows if truthy(r["la_eligible_all"])]
    feas = {}
    for r in la_rows:
        proof = set(split_ids(r["proof_ids"]))
        qs = [q["query"] for q in step_queries(case, proof, gold[str(r["step_id"])], query_rows)]
        feas[str(r["step_id"])] = la_feasibility(scorer, pool, incident["evidence_cards"], qs, proof,
                                                 budget=max(STRENGTHS["LA"].values()))
    split = {
        "LA": pick_targets(la_rows, target_fraction, max_targets, {k: v["feasible"] for k, v in feas.items()}),
        "SD": pick_targets([r for r in elig_rows if truthy(r["sd_eligible_all"])], target_fraction, max_targets),
    }
    for edit in ("LA", "SD"):
        targets, controls = split[edit]
        for strength, n in STRENGTHS[edit].items():
            cond = f"{edit}-{strength}"
            if cond not in conditions:
                continue
            used: set[int] = set()
            ins: list[Insertion] = []
            info = []
            for t in targets:
                proof = set(split_ids(t["proof_ids"]))
                step = gold[str(t["step_id"])]
                qs = step_queries(case, proof, step, query_rows)
                qtext = [q["query"] for q in qs]
                if edit == "LA":
                    ranked = rank_lookalikes(pool, qtext, used, scorer, proof)
                else:
                    ranked = rank_decoys(pool, qtext, [cards[e] for e in proof if e in cards], used, need=n)
                picked = ranked[:n]
                for score, card in picked:
                    used.add(pool.position(card))
                    ins.append(Insertion(card=card, edit=edit, target_step=str(t["step_id"]), score=score))
                info.append({"role": "target", "step_id": t["step_id"], "gold_index": int(t["gold_index"]),
                             "proof_ids": sorted(proof), "queries": qs, "n_inserted": len(picked),
                             "la_feasibility": feas.get(str(t["step_id"])) if edit == "LA" else None})
            for c in controls:
                proof = set(split_ids(c["proof_ids"]))
                qs = step_queries(case, proof, gold[str(c["step_id"])], query_rows)
                info.append({"role": "control", "step_id": c["step_id"], "gold_index": int(c["gold_index"]),
                             "proof_ids": sorted(proof), "queries": qs, "n_inserted": 0,
                             "la_feasibility": feas.get(str(c["step_id"])) if edit == "LA" else None})
            plans[cond] = ins
            target_info[cond] = info

    rng = random.Random(f"{seed}:{case}")
    for cond in conditions:
        if not cond.startswith("RAND"):
            continue
        strength = cond.split("-", 1)[1]
        n = max(len(split[e][0]) * STRENGTHS[e][strength] for e in ("LA", "SD"))
        n = min(n, len(pool.donors))
        picked = rng.sample(pool.donors, n)
        plans[cond] = [Insertion(card=c, edit="RAND") for c in picked]
        # RAND is scored against every step that any edit targeted at this strength
        probes = {}
        for e in ("LA", "SD"):
            for t in split[e][0]:
                proof = set(split_ids(t["proof_ids"]))
                probes[str(t["step_id"])] = {
                    "role": f"rand_probe_{e}", "step_id": t["step_id"], "gold_index": int(t["gold_index"]),
                    "proof_ids": sorted(proof), "n_inserted": 0,
                    "queries": step_queries(case, proof, gold[str(t["step_id"])], query_rows)}
        target_info[cond] = list(probes.values())
    return plans, target_info, pool, incident, gt, feas


def remap_targets(info: list[dict], id_map: dict[str, str]) -> list[dict]:
    return [dict(t, proof_ids=[id_map[e] for e in t["proof_ids"] if e in id_map]) for t in info]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selected", required=True, type=Path)
    ap.add_argument("--eligible", required=True, type=Path)
    ap.add_argument("--query-log", type=Path)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--out-root", type=Path, default=None)
    ap.add_argument("--conditions", default=",".join(DEFAULT_CONDITIONS))
    ap.add_argument("--target-fraction", type=float, default=0.5)
    ap.add_argument("--max-targets", type=int, default=4,
                    help="targeted steps per case per edit (caps inserted volume: LA-heavy adds <= 20 x this)")
    ap.add_argument("--seed", type=int, default=562)
    ap.add_argument("--noop", action="store_true", help="also write a NOOP condition (no donors) for the 2.6 check")
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)

    manifest = Manifest(args.manifest)
    out_root = args.out_root or (manifest.path.parent / "mutations" / f"targeted_edits_{date.today():%Y%m%d}")
    conditions = [c.strip() for c in args.conditions.split(",") if c.strip()]
    for c in conditions:
        edit, _, strength = c.partition("-")
        if edit not in ("LA", "SD", "RAND") or strength not in ("light", "heavy"):
            ap.error(f"unknown condition {c}")
    selected = [r["case"] for r in read_csv(args.selected)]
    elig = defaultdict(list)
    for r in read_csv(args.eligible):
        elig[r["case"]].append(r)
    query_rows = read_csv(args.query_log) if args.query_log else []

    header = {k: v for k, v in manifest.obj.items() if k != "incidents"} if isinstance(manifest.obj, dict) else {}
    rows_by_cond: dict[str, list[dict]] = defaultdict(list)
    audit: list[dict[str, Any]] = []
    case_summary: list[dict[str, Any]] = []
    for case in selected:
        plans, tinfo, pool, incident, gt, feas = plan_case(
            manifest, case, elig[case], query_rows, conditions,
            target_fraction=args.target_fraction, max_targets=args.max_targets, seed=args.seed)
        if args.noop:
            plans["NOOP"], tinfo["NOOP"] = [], []
        for cond, ins in plans.items():
            row = write_variant(out_root, cond, manifest.row(case), incident, gt, ins, pool)
            targets_path = Path(row["id_map"].replace(".id_map.json", ".targets.json"))
            write_json(targets_path, remap_targets(tinfo[cond], load_json(row["id_map"])))
            row["targets"] = str(targets_path)
            rows_by_cond[cond].append(row)
            for a in load_json(row["added_cards"]):
                audit.append({"case": case, "condition": cond, **{k: a[k] for k in
                              ("evidence_id", "edit", "target_step", "score", "raw_evidence_id", "raw_position", "origin", "line")},
                              "content": str(a["content"])[:300]})
        n_feas = sum(v["feasible"] for v in feas.values())
        case_summary.append({"case": case, "donors": len(pool.donors), "la_eligible": len(feas), "la_feasible": n_feas,
                             **{f"added_{c}": len(p) for c, p in plans.items()}})
        warn = "  [no LA-feasible step: LA targets fall back to infeasible steps]" if feas and not n_feas else ""
        print(f"{case}: donors={len(pool.donors)} la_feasible={n_feas}/{len(feas)} "
              + " ".join(f"{c}={len(p)}" for c, p in plans.items()) + warn)

    all_rows = []
    for cond, rows in rows_by_cond.items():
        write_json(out_root / f"{cond}_manifest.json", {**header, "targeted_edit_condition": cond, "incidents": rows})
        all_rows.extend(rows)
    write_json(out_root / "all_conditions_manifest.json", {**header, "incidents": all_rows})
    write_json(out_root / "Original_manifest.json", {**header, "incidents": [manifest.row(c) for c in selected]})
    write_csv(out_root / "added_cards_audit.csv", audit)
    write_csv(out_root / "case_summary.csv", case_summary)
    write_json(out_root / "build_config.json", {
        "selected_cases": selected, "conditions": conditions, "strengths": STRENGTHS,
        "target_fraction": args.target_fraction, "max_targets": args.max_targets, "seed": args.seed,
        "query_log": str(args.query_log) if args.query_log else None,
    })
    print(f"wrote {len(all_rows)} variant cases under {out_root}")


if __name__ == "__main__":
    main()
