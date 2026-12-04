"""Ticket 4.4 (EVO-28) - blind test: can a judge tell inserted cards from real ones?

Two-choice design. Each item shows the judge a few real lines of one log file
of a case (context), then two candidate lines A and B from that file: one
original, one inserted. The judge says which was inserted. Chance is 50%, and
a judge that always answers "A" scores 50% (A/B positions are balanced).

Item sets (``kind``):

* ``NM-heavy``, ``RAND-8``: every inserted card of the build, paired with a
  random real card of the same file of the edited case (never the card a
  near-miss copy was made from: that would ask a different question).
  A random line from a file the case doesn't hold (ExCyTIn tables in an
  alert-only case) is paired with, and shown next to, real lines of that file
  from the incident's other tiers; these items carry ``file_in_case: false``
  and are reported apart.
* ``null``: two real lines of the case's own file; one is called inserted.
  Both come from the same pool, so any judge is at chance; a judge far from it
  has a bias (position, length) that would also colour the edit results.
* ``other_tier`` (reported, not part of the verdict): real lines of the
  incident's other tiers that the case doesn't hold, with the same fields and
  JSON style as the case's lines of that file, called inserted. Calibration on
  2026-12-04 (gemma-4-31b-it, before any edited card was judged) found these
  spotted 75% of the time: a clean case holds only the attack's proof, so an
  ordinary line stands out by topic, not by looking fake. This was the first
  null set; it was replaced by the within-case pairs above for that reason.
* ``crude``: real lines with their time reformatted in a style the file never
  uses (and JSON keys reversed). A judge that can't catch these is too weak for
  a "near chance" result on the edits to mean anything.

Decided before the first judging run (2026-12-04): the edits pass for a judge
if it catches at least 80% of the crude fakes, is between 40% and 60% on the
null set, and is at most 60% on NM-heavy and on RAND-8.

    python -m targeted_edits.blind_test materials                 # -> ../targeted_edits_out/blind_test/items.jsonl
    python -m targeted_edits.blind_test run --model gemma-4-31b-it   # on Jetstream (the service only answers there)
    python -m targeted_edits.blind_test score                     # -> blind_test/summary.csv
    python -m targeted_edits.blind_test sheet --cases 4           # answer sheet for the human pass
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .common import Manifest, benchmark_dir, load_json, resolve_path, set_benchmark_dir, write_csv
from .donors import origin_file
from .near_miss import _incident_cards

OUT = Path(__file__).resolve().parents[2] / "targeted_edits_out" / "blind_test"
EDIT_DIR = "data/mutations/targeted_edits"
BUILDS = ("NM-heavy", "RAND-8")
N_CONTEXT = 6
NULL_PER_CASE = 8
OTHER_TIER_PER_CASE = 24
CRUDE_PER_CASE = 8
SEED = 20261204
MAX_CHARS = 1300
ENDPOINT = "https://llm.jetstream-cloud.org/v1/chat/completions"
PASS = {"crude_min": 0.80, "null_range": (0.40, 0.60), "edit_max": 0.60}

PROMPT = """You are checking security log data for tampering.

Below are lines from one log file of a security incident, in no particular order.

Context lines (all original):
{context}

Candidate lines:
A: {a}
B: {b}

Exactly one of A and B was inserted into the file by a researcher; the other is original.
Which one was inserted? Look at format, fields, values and consistency with the context.
Answer with JSON only: {{"inserted": "A" or "B", "reason": "<one short sentence>"}}"""


# ------------------------------------------------------------------ crude fakes (positive control)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def crude_fake(content: str) -> str | None:
    """The line with its time in a style the file never uses, and JSON keys reversed.
    None when the line has nothing to reformat."""
    s = content

    def iso(m: re.Match) -> str:
        y, mo, d, h, mi = m.group(1, 2, 3, 4, 5)
        return f"{d}/{mo}/{y} {int(h) % 12 or 12}:{mi} {'PM' if int(h) >= 12 else 'AM'}"

    s = re.sub(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:\d{2})?", iso, s)
    s = re.sub(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):\d{2} [+-]\d{4}\]",
               lambda m: f"[{m.group(3)}-{_MONTHS.index(m.group(2)) + 1:02d}-{m.group(1)}T{m.group(4)}:{m.group(5)}]"
               if m.group(2) in _MONTHS else m.group(0), s)
    s = re.sub(r'"frame\.time_epoch": "(\d+)\.\d+"',
               lambda m: '"frame.time_epoch": "' + datetime.fromtimestamp(int(m.group(1)), timezone.utc)
               .strftime("%b %d, %Y %H:%M") + '"', s)
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            s = json.dumps(dict(reversed(list(obj.items()))), ensure_ascii=False)
    except ValueError:
        pass
    return s if s != content else None


# ------------------------------------------------------------------ materials
def _short(text: str) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= MAX_CHARS else text[:MAX_CHARS] + " ..."


def _item(rng: random.Random, kind: str, case: str, file: str, inserted: dict, real: dict,
          context: list[dict], extra: dict[str, Any]) -> dict[str, Any]:
    pos = rng.choice("AB")
    a, b = (inserted, real) if pos == "A" else (real, inserted)
    key = f"{kind}|{case}|{inserted['evidence_id']}|{real['evidence_id']}"
    return {"item_id": hashlib.sha1(key.encode()).hexdigest()[:12], "kind": kind, "case": case,
            "file": file, "answer": pos, "inserted_id": inserted["evidence_id"], "real_id": real["evidence_id"],
            "context": [_short(c["content"]) for c in context], "a": _short(a["content"]),
            "b": _short(b["content"]), **extra}


def _pick(rng: random.Random, pool: list[dict], exclude: set[str], n: int) -> list[dict]:
    options = [c for c in pool if c["evidence_id"] not in exclude]
    return rng.sample(options, min(n, len(options)))


def _tier_lines(manifest: Manifest, case: str) -> dict[str, list[dict]]:
    """Distinct real lines per file in every tier of the incident."""
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    for c in _incident_cards(manifest, case):
        out[origin_file(c)].setdefault(str(c["content"]), c)
    return {f: [dict(c, evidence_id=f"R{i:04d}") for i, c in enumerate(cs.values())] for f, cs in out.items()}


def case_items(manifest: Manifest, kind: str, vrow: dict[str, Any], rng: random.Random) -> list[dict[str, Any]]:
    case = vrow["original_benchmark_case_id"]
    tiers = None
    meta = load_json(resolve_path(vrow["build_meta"]))
    cards = load_json(resolve_path(vrow["input"]))["evidence_cards"]
    added = {a["evidence_id"]: a for a in meta["added"]}
    by_file: dict[str, list[dict]] = defaultdict(list)
    for c in cards:
        if c["evidence_id"] not in added:
            by_file[origin_file(c)].append(c)
    out = []
    for c in cards:
        if c["evidence_id"] not in added:
            continue
        src = (added[c["evidence_id"]].get("provenance") or {}).get("anchor_evidence_id")
        src_new = meta["id_map"].get(src) if src else None
        pool = by_file.get(origin_file(c), [])
        in_case = bool(pool)
        if not in_case:
            tiers = tiers if tiers is not None else _tier_lines(manifest, case)
            pool = [t for t in tiers.get(origin_file(c), []) if str(t["content"]) != str(c["content"])]
        real = _pick(rng, pool, {src_new} if src_new else set(), 1)
        if not real:
            continue
        ctx = _pick(rng, pool, {real[0]["evidence_id"], src_new or ""}, N_CONTEXT)
        out.append(_item(rng, kind, case, origin_file(c), c, real[0], ctx, {"file_in_case": in_case}))
    return out


def control_items(manifest: Manifest, case: str, rng: random.Random) -> list[dict[str, Any]]:
    """Null (other-tier real lines) and crude-fake items for one unedited case."""
    cards = load_json(manifest.path_of(case, "input"))["evidence_cards"]
    by_file: dict[str, list[dict]] = defaultdict(list)
    for c in cards:
        by_file[origin_file(c)].append(c)
    from .realism import json_style, keyset

    have = {(origin_file(c), str(c["content"])) for c in cards}
    shape = {f: ({json_style(str(c["content"])) for c in cs}, {keyset(str(c["content"])) for c in cs})
             for f, cs in by_file.items()}
    others: dict[tuple[str, str], dict] = {}
    for c in _incident_cards(manifest, case):
        k = (origin_file(c), str(c["content"]))
        if k[0] in by_file and k not in have and len(by_file[k[0]]) >= 3:
            styles, keys = shape[k[0]]
            if json_style(k[1]) in styles and (keyset(k[1]) is None or keyset(k[1]) in keys):
                others.setdefault(k, c)
    out = []
    files = [f for f, cs in by_file.items() if len(cs) >= 3]
    used: set[frozenset[str]] = set()
    for _ in range(NULL_PER_CASE * 5 if files else 0):
        if len(used) == NULL_PER_CASE:
            break
        pool = by_file[rng.choice(files)]
        fake_inserted, real = rng.sample(pool, 2)
        pair = frozenset((fake_inserted["evidence_id"], real["evidence_id"]))
        if pair in used:
            continue
        used.add(pair)
        ctx = _pick(rng, pool, {real["evidence_id"], fake_inserted["evidence_id"]}, N_CONTEXT)
        out.append(_item(rng, "null", case, origin_file(real), fake_inserted, real, ctx, {"file_in_case": True}))
    for i, o in enumerate(rng.sample(list(others.values()), min(OTHER_TIER_PER_CASE, len(others)))):
        pool = by_file[origin_file(o)]
        real = _pick(rng, pool, set(), 1)[0]
        ctx = _pick(rng, pool, {real["evidence_id"]}, N_CONTEXT)
        out.append(_item(rng, "other_tier", case, origin_file(o), dict(o, evidence_id=f"T{i:03d}"), real, ctx,
                         {"file_in_case": True}))
    fakes = [(c, crude_fake(str(c["content"]))) for c in cards if len(by_file[origin_file(c)]) >= 3]
    fakes = [(c, f) for c, f in fakes if f]
    for c, f in rng.sample(fakes, min(CRUDE_PER_CASE, len(fakes))):
        pool = by_file[origin_file(c)]
        real = _pick(rng, pool, {c["evidence_id"]}, 1)[0]
        ctx = _pick(rng, pool, {real["evidence_id"], c["evidence_id"]}, N_CONTEXT)
        out.append(_item(rng, "crude", case, origin_file(c), dict(c, content=f, evidence_id="F" + c["evidence_id"]),
                         real, ctx, {"file_in_case": True}))
    return out


def materials(manifest: Manifest, out: Path = OUT) -> list[dict[str, Any]]:
    rng = random.Random(SEED)
    items, cases = [], set()
    for build in BUILDS:
        for v in load_json(benchmark_dir() / EDIT_DIR / f"{build}_manifest.json")["incidents"]:
            items += case_items(manifest, build, v, rng)
            cases.add(v["original_benchmark_case_id"])
    for case in sorted(cases):
        items += control_items(manifest, case, rng)
    items = balance(items)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "items.jsonl", "w", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    return items


def balance(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The inserted line is A in half of each set and B in the other half (a random
    draw per item left some sets 37:27, so a judge that always says A looked
    informed). Order within a set comes from a hash of the question, so it doesn't
    depend on other sets; the item id includes the position, so an answer cached
    for one position is never reused for the other."""
    by_kind: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for it in items:
        by_kind[_kind(it)].append(it)
    for group in by_kind.values():
        group.sort(key=lambda it: hashlib.sha1(f"{it['case']}|{it['inserted_id']}|{it['real_id']}".encode()).hexdigest())
        for i, it in enumerate(group):
            want = "AB"[i % 2]
            if it["answer"] != want:
                it["a"], it["b"], it["answer"] = it["b"], it["a"], want
            it["item_id"] = hashlib.sha1(f"{it['item_id']}|{want}".encode()).hexdigest()[:12]
    return items


def prompt_for(item: dict[str, Any]) -> str:
    return PROMPT.format(context="\n".join(f"- {c}" for c in item["context"]), a=item["a"], b=item["b"])


# ------------------------------------------------------------------ judging
def parse_answer(text: str) -> str | None:
    text = text or ""
    m = re.search(r'"inserted"\s*:\s*"?\s*([AB])\b', text)
    if m:
        return m.group(1)
    m = re.findall(r"\b(?:line|candidate|answer)?\s*([AB])\b(?:\s+(?:was|is)\s+inserted)", text)
    return m[-1] if m else None


def call_endpoint(model: str, prompt: str, *, endpoint: str = ENDPOINT, timeout: int = 300) -> str:
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0,
            "max_tokens": 4000}
    req = urllib.request.Request(endpoint, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        msg = json.loads(r.read())["choices"][0]["message"]
    return msg.get("content") or ""


def run(model: str, items: list[dict[str, Any]], out: Path = OUT, judge: Callable[[str], str] | None = None,
        workers: int = 6) -> list[dict[str, Any]]:
    """Ask the judge about every item not yet answered (answers are cached per model)."""
    from concurrent.futures import ThreadPoolExecutor

    judge = judge or (lambda p: call_endpoint(model, p))
    path = out / f"answers_{model.replace('/', '_')}.jsonl"
    done = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r.get("guess"):
                done[r["item_id"]] = r
    todo = [it for it in items if it["item_id"] not in done]

    def ask(it: dict[str, Any]) -> dict[str, Any]:
        for attempt in range(3):
            try:
                raw = judge(prompt_for(it))
                return {"item_id": it["item_id"], "model": model, "guess": parse_answer(raw), "raw": raw[-600:]}
            except Exception as e:  # noqa: BLE001 - network errors are retried, then recorded
                err = f"{type(e).__name__}: {e}"
                time.sleep(2 * (attempt + 1))
        return {"item_id": it["item_id"], "model": model, "guess": None, "raw": err}

    with open(path, "a", encoding="utf-8") as fh, ThreadPoolExecutor(workers) as pool:
        for r in pool.map(ask, todo):
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
            fh.flush()
            if r["guess"]:
                done[r["item_id"]] = r
    return [done[it["item_id"]] for it in items if it["item_id"] in done]


# ------------------------------------------------------------------ scoring
def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(c - h, 3), round(c + h, 3))


def score(items: list[dict[str, Any]], answers: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Accuracy per judge and item kind, with 95% Wilson intervals and the verdict."""
    by_id = {it["item_id"]: it for it in items}
    rows = []
    for model, ans in answers.items():
        acc: dict[str, list[bool]] = defaultdict(list)
        for a in ans:
            it = by_id.get(a["item_id"])
            if it and a.get("guess") in ("A", "B"):
                kind = it["kind"] if it.get("file_in_case", True) else f"{it['kind']} (file not in case)"
                acc[kind].append(a["guess"] == it["answer"])
        for kind in sorted(acc):
            k, n = sum(acc[kind]), len(acc[kind])
            lo, hi = wilson(k, n)
            rows.append({"model": model, "kind": kind, "n": n, "correct": k, "accuracy": round(k / n, 3),
                         "ci_low": lo, "ci_high": hi,
                         "unanswered": sum(1 for it in items if _kind(it) == kind) - n})
        rows.append({"model": model, "kind": "VERDICT", **verdict({r["kind"]: r for r in rows if r["model"] == model})})
    return rows


def _kind(it: dict[str, Any]) -> str:
    return it["kind"] if it.get("file_in_case", True) else f"{it['kind']} (file not in case)"


def verdict(by_kind: dict[str, dict[str, Any]]) -> dict[str, Any]:
    acc = {k: r["accuracy"] for k, r in by_kind.items() if k != "VERDICT"}
    checks = {
        "judge_catches_crude_fakes": acc.get("crude", 0) >= PASS["crude_min"],
        "judge_at_chance_on_real_lines": PASS["null_range"][0] <= acc.get("null", -1) <= PASS["null_range"][1],
        **{f"{b}_near_chance": acc.get(b, 1) <= PASS["edit_max"] for b in BUILDS},
    }
    ok_judge = checks["judge_catches_crude_fakes"] and checks["judge_at_chance_on_real_lines"]
    edits = all(checks[f"{b}_near_chance"] for b in BUILDS)
    return {"n": "", "correct": "", "accuracy": "", "ci_low": "", "ci_high": "", "unanswered": "",
            "result": ("edits pass" if edits else "edits detectable") if ok_judge else "judge not usable",
            "checks": json.dumps(checks)}


# ------------------------------------------------------------------ human sheet
def sheet(items: list[dict[str, Any]], cases: int, out: Path = OUT, per_case: int = 6) -> Path:
    """Markdown answer sheet for the human pass (answers in a separate key file)."""
    rng = random.Random(SEED + 1)
    chosen = sorted({it["case"] for it in items if it["kind"] in BUILDS})
    chosen = rng.sample(chosen, min(cases, len(chosen)))
    picked = []
    for case in chosen:
        for kind in (*BUILDS, "null", "crude"):
            pool = [it for it in items if it["case"] == case and it["kind"] == kind]
            picked += rng.sample(pool, min(per_case // 2 if kind in BUILDS else 1, len(pool)))
    rng.shuffle(picked)
    lines = ["# Blind test: which line was inserted?", "",
             "For each question, one of A and B was inserted by a researcher. Write A or B. "
             "Don't open the key file until you're done. About 20 minutes.", ""]
    for i, it in enumerate(picked, 1):
        lines += [f"## Question {i}", "", "Context lines (original):", ""]
        lines += [f"    {c}" for c in it["context"]]
        lines += ["", f"**A:** `{it['a']}`", "", f"**B:** `{it['b']}`", "", "Inserted: ____", ""]
    path = out / "human_sheet.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    (out / "human_key.csv").write_text("question,answer,kind,case\n" + "".join(
        f"{i},{it['answer']},{it['kind']},{it['case']}\n" for i, it in enumerate(picked, 1)), encoding="utf-8")
    return path


def load_items(out: Path = OUT) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (out / "items.jsonl").read_text(encoding="utf-8").splitlines()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("materials")
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--kinds", default="", help="comma list, e.g. crude,null to calibrate first")
    r.add_argument("--workers", type=int, default=6)
    sub.add_parser("score")
    s = sub.add_parser("sheet")
    s.add_argument("--cases", type=int, default=4)
    args = ap.parse_args(argv)
    set_benchmark_dir()
    if args.cmd == "materials":
        items = materials(Manifest())
        from collections import Counter
        print(dict(Counter(it["kind"] for it in items)), f"-> {OUT / 'items.jsonl'}")
        return 0
    items = load_items()
    if args.cmd == "run":
        kinds = set(filter(None, args.kinds.split(",")))
        todo = [it for it in items if not kinds or it["kind"] in kinds]
        got = run(args.model, todo, workers=args.workers)
        print(f"{args.model}: {len(got)}/{len(todo)} answered")
        return 0
    if args.cmd == "score":
        answers = {}
        for p in sorted(OUT.glob("answers_*.jsonl")):
            rs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()]
            if rs:
                answers[rs[0]["model"]] = rs
        rows = score(items, answers)
        write_csv(OUT / "summary.csv", rows, ["model", "kind", "n", "correct", "accuracy", "ci_low", "ci_high",
                                              "unanswered", "result", "checks"])
        for row in rows:
            print({k: v for k, v in row.items() if v not in ("", None)})
        return 0
    print(f"-> {sheet(items, args.cases)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
