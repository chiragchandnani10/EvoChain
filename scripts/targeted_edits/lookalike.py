"""Look-alike logs, search-only (EVO-19). No model runs.

Can real, benign log lines push a step's proof card out of ECRAG's top 32 for
the searches the agents actually sent? Per source:

* AutoLabel clean (10 chosen cases): donors are the noisy sibling's background;
* ExCyTIn (incident 5 alert-only, incident 55 alert-evidence): the noisy
  sibling's / raw tier's lines not already in the case;
* APT29 clean (day 1, day 2): the noisy sibling's background.

Targets: every other look-alike-eligible step, at most 4 per case, spread over
the chain (targets.pick_targets). For each target, the searches are the logged
replayable searches from any tier of the same incident that return the proof
when replayed on the unedited case. Donors are ranked by ECRAG's own final score
``support_score(q, card, base_score=tfidf(q, card))`` with the case's vectorizer
(``Scorer``): most searches where the donor beats the proof first, then mean
margin. The top 5 (LA-light) or 20 (LA-heavy) per target are inserted unchanged
(the generator renumbers and rebuilds docs and graph), and the searches are
replayed.

    python -m targeted_edits.lookalike [--out ../targeted_edits_out/lookalike_search_only.csv]

Search replay is exact only on x86_64 (the Jetstream VM); the output records
the machine it ran on.
"""
from __future__ import annotations

import argparse
import json
import platform
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .common import (
    TOP_K, Manifest, add_benchmark_arg, benchmark_dir, card_key, load_json, read_csv, resolve_path, set_benchmark_dir,
    sorted_steps, split_ids, step_evidence_ids, write_csv, write_json,
)
from .donors import build_pool
from .generator import PLANNERS, AddedCard, build_condition, variant_paths
from .targets import RESULTS_REPO, pick_targets

OUT = RESULTS_REPO / "targeted_edits_out"
CASES = {
    "autolabel": ["python-demo", "CVE-2021-26120-lab", "CVE-2023-38646", "CVE-2018-17246", "CVE-2017-12629-RCE",
                  "CVE-2019-9053", "CVE-2023-49070", "CVE-2023-51467", "CVE-2024-36401", "CVE-2024-38856"],
    "excytin": ["excytin-incident-5.alert-only", "excytin-incident-55.alert-evidence"],
    "apt29": ["mordor-apt29-day1.L-clean", "mordor-apt29-day2.L-clean"],
}
PER_TARGET = {"LA-light": 5, "LA-heavy": 20}
MAX_TARGETS = 4
DEFAULT_OUT_DIR = Path("data") / "mutations" / "targeted_edits_lookalike"
FIELDS = [
    "source", "case", "step_id", "role", "strength", "n_inserted_for_step", "searches_before", "searches_after",
    "buried", "feasible", "need", "donors_above_proof", "shared_proof_ids", "shared_card_visible", "platform",
]


def source_of(case: str) -> str:
    return next(s for s, cs in CASES.items() if case in cs)


# ------------------------------------------------------------------ ECRAG scoring
class Scorer:
    """ECRAG's final rerank score of a card for a search. Donors are not in the case
    yet, so their TF-IDF part uses the unedited case's vectorizer on the donor's
    retrieval-doc text."""

    def __init__(self, st):
        from build_reconstruction_benchmark import attach_source_handles, make_retrieval_doc_text
        from evidence_centric_rag import support_score

        self.st, self.support = st, support_score
        self._attach, self._doc = attach_source_handles, make_retrieval_doc_text
        self._q: dict[str, Any] = {}
        self._d: dict[tuple, Any] = {}

    def tfidf(self, q: str, card: dict[str, Any]) -> float:
        if getattr(self.st, "tfidf_matrix", None) is None:
            return 0.0
        if q not in self._q:
            self._q[q] = self.st.vectorizer.transform([q])
        k = card_key(card)
        if k not in self._d:
            self._d[k] = self.st.vectorizer.transform([self._doc(self._attach([dict(card)])[0])])
        return float((self._d[k] @ self._q[q].T).toarray().ravel()[0])

    def score(self, q: str, card: dict[str, Any]) -> float:
        return self.support(q, card, base_score=self.tfidf(q, card))

    def proof_score(self, q: str, proof: set[str]) -> float:
        return max((self.score(q, self.st.cards_by_id[e]) for e in proof if e in self.st.cards_by_id), default=0.0)


# ------------------------------------------------------------------ targets and searches
def targets_for(case: str, eligible: list[dict[str, str]]) -> tuple[list[dict], list[dict]]:
    elig = [r for r in eligible if r["case"] == case and r["la_eligible_all"] == "True"]
    targets, _ = pick_targets(elig)
    if len(targets) > MAX_TARGETS:
        idx = sorted({round(i * (len(targets) - 1) / (MAX_TARGETS - 1)) for i in range(MAX_TARGETS)})
        targets = [targets[i] for i in idx]
    ids = {t["step_id"] for t in targets}
    return targets, [r for r in elig if r["step_id"] not in ids]


def logged_searches(manifest: Manifest, case: str, query_log: list[dict[str, str]]) -> list[str]:
    """Distinct replayable searches sent on any tier of this case's incident."""
    tiers = {r["benchmark_case_id"] for r in manifest.rows
             if r.get("source_incident_id") == manifest.row(case).get("source_incident_id")}
    seen: dict[str, None] = {}
    for r in query_log:
        if r["case"] in tiers and str(r.get("replayable")).lower() == "true" and r["effective_query"].strip():
            seen.setdefault(r["effective_query"], None)
    return list(seen)


def searches_finding(st, searches: list[str], proof: set[str]) -> list[str]:
    from .replay import ecrag_ids

    return [q for q in searches if set(ecrag_ids(st, q)) & proof]


# ------------------------------------------------------------------ planning
def rank_donors(scorer: Scorer, donors: list[dict], searches: list[str], proof: set[str]) -> list[tuple[int, float, dict]]:
    bar = {q: scorer.proof_score(q, proof) for q in searches}
    out = []
    for pos, card in enumerate(donors):
        margins = [scorer.score(q, card) - bar[q] for q in searches]
        out.append((sum(m > 0 for m in margins), sum(margins) / max(1, len(margins)), pos, card))
    out.sort(key=lambda t: (-t[0], -t[1], t[2]))
    return [(b, m, c) for b, m, _, c in out]


def feasibility(scorer: Scorer, cards: list[dict], donors: list[dict], searches: list[str], proof: set[str],
                budget: int) -> dict[str, Any]:
    """The proof leaves the top 32 only if at least 32 cards outscore it.
    need = 32 - case cards above the proof (median over searches)."""
    needs, above = [], []
    for q in searches:
        bar = scorer.proof_score(q, proof)
        n_case = sum(scorer.score(q, c) > bar for c in cards if c["evidence_id"] not in proof)
        needs.append(max(0, TOP_K - n_case))
        above.append(sum(scorer.score(q, c) > bar for c in donors))
    if not searches:
        return {"feasible": "", "need": "", "donors_above_proof": ""}
    mid = sorted(range(len(needs)), key=lambda i: needs[i])[len(needs) // 2]
    return {"feasible": needs[mid] <= min(budget, above[mid]), "need": needs[mid], "donors_above_proof": above[mid]}


_PLAN_CACHE: dict[str, dict[str, Any]] = {}


def plan_case(manifest: Manifest, case: str, context: dict[str, Any]) -> dict[str, Any]:
    """Heavy plan: 20 ranked donors per target. Light takes the first 5 of each."""
    if case in _PLAN_CACHE:
        return _PLAN_CACHE[case]
    from .replay import state_for

    eligible = context.get("eligible") or read_csv(OUT / "eligible_steps.csv")
    query_log = context.get("query_log") or read_csv(OUT / "query_log.csv")
    st = state_for(manifest.row(case))
    scorer = Scorer(st)
    pool = build_pool(manifest, case)
    cards = list(st.cards_by_id.values())
    gt = load_json(manifest.path_of(case, "ground_truth"))
    steps = {str(s["step_id"]): s for s in sorted_steps(gt)}
    searches = logged_searches(manifest, case, query_log)
    targets, controls = targets_for(case, eligible)
    used: set[tuple] = set()
    plan = {"targets": [], "controls": [t["step_id"] for t in controls], "searches": len(searches),
            "pool_size": len(pool.donors), "source_case": pool.source_case, "source_kind": pool.source_kind}
    for t in targets:
        proof = step_evidence_ids(steps[t["step_id"]])
        found = searches_finding(st, searches, proof)
        ranked = [(b, m, c) for b, m, c in rank_donors(scorer, pool.donors, found, proof) if card_key(c) not in used]
        picked = ranked[:PER_TARGET["LA-heavy"]] if found else []
        used |= {card_key(c) for _, _, c in picked}
        plan["targets"].append({
            "step_id": t["step_id"], "proof": sorted(proof), "searches": found,
            "feasibility": {s: feasibility(scorer, cards, pool.donors, found, proof, n) for s, n in PER_TARGET.items()},
            "donors": [{"card": c, "beats": b, "mean_margin": round(m, 4)} for b, m, c in picked],
        })
    _PLAN_CACHE[case] = plan
    return plan


def plan_lookalike(case: str, row: dict[str, Any], incident: dict[str, Any], gt: dict[str, Any], *,
                   condition: str, context: dict[str, Any]) -> dict[str, Any]:
    if condition not in PER_TARGET:
        raise ValueError(f"unknown look-alike condition {condition!r} (known: {sorted(PER_TARGET)})")
    plan = plan_case(context["manifest"], case, context)
    n = PER_TARGET[condition]
    added = [
        AddedCard(card={k: v for k, v in d["card"].items() if k not in ("evidence_id", "extracted_clues")},
                  edit="LA", target_step=t["step_id"],
                  provenance={"source_case": plan["source_case"], "source_kind": plan["source_kind"],
                              "source_evidence_id": d["card"]["evidence_id"], "rank": i,
                              "searches_beaten": d["beats"], "mean_margin": d["mean_margin"]})
        for t in plan["targets"] for i, d in enumerate(t["donors"][:n])
    ]
    return {"added": added, "meta": {
        "target_steps": [t["step_id"] for t in plan["targets"]], "control_steps": plan["controls"],
        "n_searches_logged": plan["searches"], "pool_size": plan["pool_size"], "per_target": n,
    }}


PLANNERS["LA"] = plan_lookalike


# ------------------------------------------------------------------ replay
def analyse(manifest: Manifest, out_dir: Path, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    from .replay import ecrag_ids, state_for

    context = {"manifest": manifest, **(context or {})}
    cases = [c for cs in CASES.values() for c in cs]
    for cond in PER_TARGET:
        build_condition(cond, cases, manifest, out_dir, context=context)
    rows = []
    for case in cases:
        plan = plan_case(manifest, case, context)
        st_o = state_for(manifest.row(case))
        gt = load_json(manifest.path_of(case, "ground_truth"))
        all_steps = sorted_steps(gt)
        proof_of = {str(s["step_id"]): step_evidence_ids(s) for s in all_steps}
        steps = [(t["step_id"], "target") for t in plan["targets"]] + [(s, "control") for s in plan["controls"]]
        searches = logged_searches(manifest, case, context.get("query_log") or read_csv(OUT / "query_log.csv"))
        found = {sid: searches_finding(st_o, searches, proof_of[sid]) for sid, _ in steps}
        for cond in PER_TARGET:
            vrow = next(r for r in load_json(out_dir / f"{cond}_manifest.json")["incidents"]
                        if r["original_benchmark_case_id"] == case)
            id_map = load_json(resolve_path(vrow["build_meta"]))["id_map"]
            st_v = state_for(vrow)
            for sid, role in steps:
                proof = proof_of[sid]
                new_proof = {id_map[e] for e in proof}
                after = [q for q in found[sid] if set(ecrag_ids(st_v, q)) & new_proof]
                shared = sorted(e for e in proof if any(e in p for o, p in proof_of.items() if o != sid))
                visible = ""
                if shared:
                    new_shared = {id_map[e] for e in shared}
                    qs = {q for o in proof_of if o in found for q in found[o]} | set(found[sid])
                    visible = any(set(ecrag_ids(st_v, q)) & new_shared for q in qs)
                tinfo = next((t for t in plan["targets"] if t["step_id"] == sid), None)
                feas = tinfo["feasibility"][cond] if tinfo else {"feasible": "", "need": "", "donors_above_proof": ""}
                rows.append({
                    "source": source_of(case), "case": case, "step_id": sid, "role": role, "strength": cond,
                    "n_inserted_for_step": min(PER_TARGET[cond], len(tinfo["donors"])) if tinfo else 0,
                    "searches_before": len(found[sid]), "searches_after": len(after),
                    "buried": (len(after) < len(found[sid]) / 2) if found[sid] else "",
                    **feas, "shared_proof_ids": ";".join(shared), "shared_card_visible": visible,
                    "platform": platform.machine(),
                })
    return rows


def summarize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per source and strength: share of targeted steps buried (testable = found before)."""
    agg: dict[tuple, Counter] = defaultdict(Counter)
    for r in rows:
        a = agg[(r["source"], r["strength"], r["role"])]
        a["steps"] += 1
        if r["searches_before"]:
            a["testable"] += 1
            a["buried"] += r["buried"] is True
            a["searches_before"] += r["searches_before"]
            a["searches_after"] += r["searches_after"]
        a["feasible"] += r["feasible"] is True
    return [{"source": s, "strength": st, "role": role, **dict(c),
             "buried_share": round(c["buried"] / c["testable"], 3) if c["testable"] else ""}
            for (s, st, role), c in sorted(agg.items())]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=OUT / "lookalike_search_only.csv")
    ap.add_argument("--out-dir", type=Path, default=None, help=f"builds (default <benchmark>/{DEFAULT_OUT_DIR})")
    add_benchmark_arg(ap)
    args = ap.parse_args(argv)
    set_benchmark_dir(args.benchmark_dir)
    manifest = Manifest()
    rows = analyse(manifest, args.out_dir or benchmark_dir() / DEFAULT_OUT_DIR)
    write_csv(args.out, rows, FIELDS)
    summary = summarize(rows)
    write_csv(args.out.with_name("lookalike_summary.csv"), summary,
              ["source", "strength", "role", "steps", "testable", "buried", "buried_share", "feasible",
               "searches_before", "searches_after"])
    for s in summary:
        print(json.dumps(s))
    print(f"-> {args.out} ({platform.machine()})")


if __name__ == "__main__":
    main()
