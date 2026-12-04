"""Blind test (EVO-28): materials, scoring and verdict, checked with fake judges
whose behaviour is known, before any model is asked."""
from __future__ import annotations

import json
import re
from collections import Counter

import pytest

from targeted_edits import blind_test as B

ITEMS_PATH = B.OUT / "items.jsonl"
pytestmark = pytest.mark.skipif(not ITEMS_PATH.exists(), reason="run `python -m targeted_edits.blind_test materials`")


@pytest.fixture(scope="module")
def items():
    return B.load_items()


def _inserted(it):
    return it["a"] if it["answer"] == "A" else it["b"]


# ------------------------------------------------------------------ materials
def test_every_kind_is_present_and_balanced(items):
    kinds = Counter(B._kind(it) for it in items)
    assert set(kinds) >= {"NM-heavy", "RAND-8", "null", "crude", "other_tier"}
    for kind in kinds:
        ab = Counter(it["answer"] for it in items if B._kind(it) == kind)
        assert abs(ab["A"] - ab["B"]) <= max(3, 0.15 * kinds[kind]), (kind, ab)


def test_items_are_reproducible(manifest, tmp_path):
    again = B.materials(manifest, tmp_path)
    assert [it["item_id"] for it in again] == [it["item_id"] for it in B.load_items()]
    assert again == B.load_items()


def test_prompt_shows_nothing_but_line_text(items):
    """The judge sees context and the two lines, never ids, condition names or labels."""
    for it in items[:: max(1, len(items) // 120)]:
        p = B.prompt_for(it)
        own_words = p
        for line in [*it["context"], it["a"], it["b"]]:
            own_words = own_words.replace(line, "")       # log text may contain e.g. JSON null
        for leak in ("NM-", "RAND", "near-miss", "crude", "null", "other_tier", "tier"):
            assert leak not in own_words, (leak, it["item_id"])
        for ident in (it["inserted_id"], it["real_id"]):
            assert not re.search(rf"(?<![\w-]){re.escape(ident)}(?![\w-])", p), (ident, it["item_id"])
        assert _inserted(it) not in it["context"]


def test_item_ids_are_unique(items):
    ids = [it["item_id"] for it in items]
    assert len(ids) == len(set(ids))


def test_edit_items_pair_with_same_file_never_the_copy_source(manifest, items):
    from targeted_edits.common import benchmark_dir, load_json, resolve_path
    for v in load_json(benchmark_dir() / B.EDIT_DIR / "NM-heavy_manifest.json")["incidents"]:
        meta = load_json(resolve_path(v["build_meta"]))
        src = {a["evidence_id"]: meta["id_map"][a["provenance"]["anchor_evidence_id"]] for a in meta["added"]}
        for it in items:
            if it["kind"] == "NM-heavy" and it["case"] == v["original_benchmark_case_id"]:
                assert it["real_id"] != src[it["inserted_id"]]


def test_null_pairs_are_two_real_lines_of_the_same_case_file(manifest, items):
    from targeted_edits.common import load_json
    null = [it for it in items if it["kind"] == "null"]
    assert len(null) >= 60
    for it in null:
        cards = {c["evidence_id"]: c for c in load_json(manifest.path_of(it["case"], "input"))["evidence_cards"]}
        assert it["inserted_id"] in cards and it["real_id"] in cards and it["inserted_id"] != it["real_id"]


def test_other_tier_lines_are_real_and_shaped_like_the_case_file(items):
    from targeted_edits.realism import json_style, keyset
    other = [it for it in items if it["kind"] == "other_tier"]
    assert len(other) >= 50
    for it in other:
        ins, real = _inserted(it), it["b"] if it["answer"] == "A" else it["a"]
        assert json_style(ins) == json_style(real)
        if keyset(ins) is not None and keyset(real) is not None:
            assert keyset(ins) == keyset(real)


@pytest.mark.parametrize("line,expect", [
    ('{"evt.datetime": "2025-01-19 15:16:32.165820280", "evt.num": 1}', "19/01/2025 3:16 PM"),
    ('{"frame.number": "1", "frame.time_epoch": "1736184060.676642000"}', "Jan 06, 2025 17:21"),
    ('192.168.123.2 - - [06/Jan/2025:17:21:02 +0000] "GET / HTTP/1.1" 200', "[2025-01-06T17:21]"),
    ("2025-05-30 17:03:21,460 - /app/app.py[line:134] - INFO: x", "30/05/2025 5:03 PM"),
    ("no time here", None),
])
def test_crude_fake_puts_the_time_in_a_foreign_style(line, expect):
    got = B.crude_fake(line)
    assert (got is None) if expect is None else (expect in got)


def test_crude_fake_reverses_json_keys():
    got = B.crude_fake('{"a": 1, "evt.datetime": "2025-01-19 15:16:32.1", "z": 2}')
    assert list(json.loads(got)) == ["z", "evt.datetime", "a"]


@pytest.mark.parametrize("text,guess", [
    ('{"inserted": "B", "reason": "x"}', "B"), ('```json\n{"inserted":"A"}\n```', "A"),
    ("Line B was inserted.", "B"), ("I am not sure.", None), ('{"inserted": "C"}', None),
])
def test_parse_answer(text, guess):
    assert B.parse_answer(text) == guess


# ------------------------------------------------------------------ scoring with known judges
def _answers(items, guess):
    return [{"item_id": it["item_id"], "guess": guess(it)} for it in items]


def _verdict(items, guess):
    rows = B.score(items, {"judge": _answers(items, guess)})
    by = {r["kind"]: r for r in rows}
    return by, by["VERDICT"]["result"], json.loads(by["VERDICT"]["checks"])


def test_judge_that_always_says_A_is_at_chance_and_not_usable(items):
    by, result, _ = _verdict(items, lambda it: "A")
    for kind in ("NM-heavy", "RAND-8", "null", "crude"):
        assert 0.4 <= by[kind]["accuracy"] <= 0.6, (kind, by[kind])
    assert result == "judge not usable", "a judge that can't catch crude fakes proves nothing"


def test_judge_that_knows_the_answers_is_not_usable_either(items):
    """It 'detects' real lines in the null set: something other than realism leaks."""
    by, result, checks = _verdict(items, lambda it: it["answer"])
    assert by["null"]["accuracy"] == 1.0 and not checks["judge_at_chance_on_real_lines"]
    assert by["other_tier"]["accuracy"] == 1.0
    assert result == "judge not usable"


def _style(line: str) -> str:
    """Time-format and key-order signature of a line, as a careful reader would compare."""
    sig = re.sub(r"\d", "9", " ".join(re.findall(r"\d[\d:/.,TZ +-]{6,}\d|\b[A-Z][a-z]{2} \d\d, \d{4}", line))[:40])
    try:
        keys = list(json.loads(line))
        sig += "|" + ("sorted" if keys == sorted(keys) else "unsorted")
    except ValueError:
        pass
    return sig


def format_checker(it) -> str:
    """Picks the candidate whose time style and key order differ from the context."""
    common = Counter(_style(c) for c in it["context"]).most_common(1)
    ref = common[0][0] if common else None
    a, b = _style(it["a"]) == ref, _style(it["b"]) == ref
    if a != b:
        return "B" if a else "A"
    return "AB"[int(it["item_id"], 16) % 2]          # no clue: a coin flip fixed by the item


def test_a_format_checking_judge_catches_crude_fakes_and_is_fair_on_real_lines(items):
    by, result, checks = _verdict(items, format_checker)
    assert by["crude"]["accuracy"] >= 0.8, by["crude"]
    assert checks["judge_at_chance_on_real_lines"], by["null"]
    assert result in ("edits pass", "edits detectable")


def test_edits_pass_a_format_check(items):
    """Behaviour: inserted cards keep their file's time style and key order, so a judge
    that only checks format can't find them (the realism checks, seen by a judge)."""
    by, _, _ = _verdict(items, format_checker)
    for kind in ("NM-heavy", "RAND-8"):
        assert by[kind]["accuracy"] <= 0.6, (kind, by[kind])


def test_verdict_rules():
    usable = {"crude": {"accuracy": 0.9}, "null": {"accuracy": 0.5}}
    assert B.verdict({**usable, "NM-heavy": {"accuracy": 0.55}, "RAND-8": {"accuracy": 0.5}})["result"] == "edits pass"
    assert B.verdict({**usable, "NM-heavy": {"accuracy": 0.75}, "RAND-8": {"accuracy": 0.5}})["result"] == "edits detectable"
    assert B.verdict({"crude": {"accuracy": 0.6}, "null": {"accuracy": 0.5}, "NM-heavy": {"accuracy": 0.5},
                      "RAND-8": {"accuracy": 0.5}})["result"] == "judge not usable"


def test_wilson_interval():
    lo, hi = B.wilson(50, 100)
    assert lo < 0.5 < hi and round(hi - lo, 2) == 0.19


# ------------------------------------------------------------------ running
def test_run_caches_answers_and_retries_only_failures(items, tmp_path):
    calls = []

    def judge(prompt):
        calls.append(prompt)
        if len(calls) == 2:
            raise TimeoutError("endpoint busy")
        return '{"inserted": "A", "reason": "x"}'

    few = items[:4]
    B.run("fake", few, out=tmp_path, judge=judge, workers=1)
    first = len(calls)
    got = B.run("fake", few, out=tmp_path, judge=judge, workers=1)
    assert len(got) == 4 and all(r["guess"] == "A" for r in got)
    assert len(calls) == first, "answered items are not asked again"


def test_human_sheet_has_no_answers(items, tmp_path):
    path = B.sheet(items, 3, out=tmp_path)
    text = path.read_text()
    assert "inserted_id" not in text and "NM-heavy" not in text and "RAND" not in text
    key = (tmp_path / "human_key.csv").read_text().splitlines()
    assert len(key) - 1 == text.count("## Question")
