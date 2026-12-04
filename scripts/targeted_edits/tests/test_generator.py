"""Phase 2 generator tests (EVO-13 to EVO-18).

Builds go into <benchmark>/data/mutations/_targeted_edits_pytest (DiagChain's graph
audit and the run launcher need paths inside the checkout) and are removed after.
"""
from __future__ import annotations

import copy
import json
import shutil

import pytest

from targeted_edits.common import benchmark_dir, card_key, load_json, read_csv, sorted_steps, step_evidence_ids
from targeted_edits.generator import (
    AddedCard, build_case, build_condition, check_case, variant_paths, write_case, write_original_manifest,
)

from .conftest import RESULTS_REPO

SELECTED = [r["case"] for r in read_csv(RESULTS_REPO / "targeted_edits_out" / "selected_cases.csv")]


@pytest.fixture(scope="module")
def out_dir():
    d = benchmark_dir() / "data" / "mutations" / "_targeted_edits_pytest"
    shutil.rmtree(d, ignore_errors=True)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _load(manifest, case):
    return load_json(manifest.path_of(case, "input")), load_json(manifest.path_of(case, "ground_truth"))


def _strip_case_id(obj):
    return {k: v for k, v in obj.items() if k != "benchmark_case_id"}


def _proof_content(inc, gt):
    by = {c["evidence_id"]: c["content"] for c in inc["evidence_cards"]}
    return [sorted(by[e] for e in step_evidence_ids(s) if e in by) for s in sorted_steps(gt)]


def _copy_of(card, **changes):
    new = {k: v for k, v in copy.deepcopy(card).items() if k not in ("evidence_id", "extracted_clues")}
    new.update(changes)
    return new


# ------------------------------------------------------------------ no-op (EVO-18)
@pytest.fixture(scope="module")
def noop_manifest(manifest, out_dir):
    write_original_manifest(SELECTED, manifest, out_dir)
    return load_json(build_condition("NOOP", SELECTED, manifest, out_dir))


@pytest.mark.parametrize("case", SELECTED)
def test_noop_reproduces_the_case(manifest, noop_manifest, out_dir, case):
    inc, gt = _load(manifest, case)
    p = variant_paths(out_dir, "NOOP", case)
    assert _strip_case_id(load_json(p["input"])) == _strip_case_id(inc)
    assert _strip_case_id(load_json(p["ground_truth"])) == _strip_case_id(gt)
    assert p["retrieval_docs"].read_text() == manifest.path_of(case, "retrieval_docs").read_text()
    assert load_json(p["input_graph"]) == load_json(manifest.path_of(case, "input_graph"))
    meta = load_json(p["meta"])
    assert meta["problems"] == [] and meta["added"] == [] and all(k == v for k, v in meta["id_map"].items())


def test_manifests_load_in_the_launcher(noop_manifest, out_dir):
    """EVO-16: the launcher's own loader resolves every path, and names are <case>.<COND>."""
    from run_ecrag_batch import load_cases

    rows = load_cases([out_dir / "NOOP_manifest.json"])
    assert [r["benchmark_case_id"] for r in rows] == [f"{c}.NOOP" for c in SELECTED]
    for r in rows:
        for key in ("input", "ground_truth", "retrieval_docs", "input_graph"):
            assert r[key] and __import__("pathlib").Path(r[key]).exists(), (r["benchmark_case_id"], key)
        assert r["targeted_edit_condition"] == "NOOP" and r["original_benchmark_case_id"] in SELECTED
    orig = load_cases([out_dir / "Original_manifest.json"])
    assert [r["benchmark_case_id"] for r in orig] == SELECTED


def test_condition_name_never_reaches_the_model(noop_manifest, out_dir):
    from run_chain_reconstruction_paper_systems import model_visible_incident_input

    for case in SELECTED:
        visible = json.dumps(model_visible_incident_input(load_json(variant_paths(out_dir, "NOOP", case)["input"])))
        assert "NOOP" not in visible and "targeted_edit" not in visible, case


def test_build_is_deterministic(manifest):
    inc, gt = _load(manifest, "CVE-2021-26120-lab")
    extra = [AddedCard(_copy_of(inc["evidence_cards"][3], line=999_001, content="benign line A"), "RAND")]
    a, b = build_case(inc, gt, added=extra), build_case(inc, gt, added=extra)
    assert json.dumps(a.incident) == json.dumps(b.incident) and a.gt == b.gt and a.added == b.added


# ------------------------------------------------------------------ insertion (EVO-14)
def test_inserted_card_lands_by_timestamp(manifest):
    """ExCyTIn cards carry timestamps: an added card sorts between its neighbours."""
    case = "excytin-incident-38.alert-only"
    inc, gt = _load(manifest, case)
    a, b = inc["evidence_cards"][1], inc["evidence_cards"][2]
    new = _copy_of(a, origin=a["origin"] + "-copy", content=a["content"].replace("Suspicious", "Benign"),
                   timestamp=a["timestamp"][:19] + ".999999+00:00")
    assert a["timestamp"] < new["timestamp"] < b["timestamp"]
    built = build_case(inc, gt, added=[AddedCard(new, "NM", target_step="X", provenance={"copy_of": a["evidence_id"]})])
    ids = [c["evidence_id"] for c in built.incident["evidence_cards"]]
    assert built.added[0]["evidence_id"] == "E0003" and ids == [f"E{i:04d}" for i in range(1, len(ids) + 1)]
    assert built.id_map["E0002"] == "E0002" and built.id_map["E0003"] == "E0004"
    assert built.incident["log_sampling"]["n_cards"] == len(inc["evidence_cards"]) + 1
    assert _proof_content(built.incident, built.gt) == _proof_content(inc, gt)
    assert built.pinned_source_handles  # new origin
    assert check_case(inc, gt, built) == []


def test_inserted_card_without_timestamp_lands_by_line(manifest):
    """AutoLabel cards often have timestamp null: placement falls back to (log file, line)."""
    inc, gt = _load(manifest, "CVE-2019-9053")
    cards = inc["evidence_cards"]
    assert any(c["timestamp"] is None for c in cards)
    anchor = next(c for c in cards if c["timestamp"] is None and isinstance(c["line"], int))
    nxt = [c for c in cards if c["origin"] == anchor["origin"] and c["timestamp"] is None and c["line"] > anchor["line"]]
    new = _copy_of(anchor, line=anchor["line"] + 1, content=anchor["content"].replace(" 200 ", " 404 "))
    assert all(c["line"] > new["line"] for c in nxt)
    built = build_case(inc, gt, added=[AddedCard(new, "NM")])
    pos = {c["content"]: i for i, c in enumerate(built.incident["evidence_cards"])}
    assert pos[new["content"]] == pos[anchor["content"]] + 1
    assert not built.pinned_source_handles
    assert check_case(inc, gt, built) == []


def test_new_origin_keeps_existing_source_handles(manifest, out_dir):
    case = "CVE-2019-9053"
    inc, gt = _load(manifest, case)
    new = _copy_of(inc["evidence_cards"][0], origin="aaa/first-in-sort-order.log", line=1, content="benign line")
    built = build_case(inc, gt, added=[AddedCard(new, "RAND")])
    row = write_case(out_dir, "PINTEST", manifest.row(case), inc, gt, built)
    assert row["n_added_cards"] == 1

    def handles(path):
        out = {}
        for line in path.read_text().splitlines():
            text = json.loads(line)["text"]
            content = text.split("content: ", 1)[1].split("\nclues:")[0]
            out[content] = text.split("source_handle: ", 1)[1].split("\n")[0]
        return out

    before, after = handles(manifest.path_of(case, "retrieval_docs")), handles(variant_paths(out_dir, "PINTEST", case)["retrieval_docs"])
    assert all(after[c] == h for c, h in before.items())
    assert after["benign line"] not in before.values()


def test_added_cards_get_diagchain_clues(manifest):
    from build_reconstruction_benchmark import extract_clues

    inc, gt = _load(manifest, "CVE-2018-17246")
    new = _copy_of(inc["evidence_cards"][0], line=987_654, content="GET /etc/passwd 10.0.0.9 cmd.exe")
    built = build_case(inc, gt, added=[AddedCard(new, "RAND")])
    card = next(c for c in built.incident["evidence_cards"] if c["content"] == new["content"])
    assert card["extracted_clues"] == extract_clues(new["content"])


# ------------------------------------------------------------------ transform (clocks)
def test_transform_reorders_and_answer_key_follows(manifest):
    case = "excytin-incident-38.alert-only"
    inc, gt = _load(manifest, case)
    first = inc["evidence_cards"][0]["evidence_id"]

    def push_first_to_end(card):
        if card["evidence_id"] != first:
            return card, None
        old = card["timestamp"]
        card["timestamp"] = "2099-01-01 00:00:00+00:00"
        return card, {"field": "timestamp", "old": old, "new": card["timestamp"]}

    built = build_case(inc, gt, transform=push_first_to_end)
    assert built.id_map[first] == f"E{len(inc['evidence_cards']):04d}"
    assert built.changed[0]["evidence_id"] == built.id_map[first]
    assert _proof_content(built.incident, built.gt) == _proof_content(inc, gt)
    assert check_case(inc, gt, built, allow_content_change=True) == []
    assert any("changed fields" in p for p in check_case(inc, gt, built))  # not allowed unless declared


# ------------------------------------------------------------------ known-bad inputs must fail
def test_rejects_duplicate_card(manifest):
    inc, gt = _load(manifest, "CVE-2019-9053")
    dup = _copy_of(inc["evidence_cards"][0])
    with pytest.raises(ValueError, match="share"):
        build_case(inc, gt, added=[AddedCard(dup, "RAND")])


def test_rejects_duplicate_line_number(manifest):
    inc, gt = _load(manifest, "CVE-2019-9053")
    c = next(x for x in inc["evidence_cards"] if isinstance(x["line"], int))
    with pytest.raises(ValueError, match="share line"):
        build_case(inc, gt, added=[AddedCard(_copy_of(c, content="different text"), "RAND")])


def test_rejects_incomplete_card(manifest):
    inc, gt = _load(manifest, "CVE-2019-9053")
    with pytest.raises(ValueError, match="missing card fields"):
        build_case(inc, gt, added=[AddedCard({"content": "x", "origin": "o"}, "RAND")])


def test_rejects_transform_that_changes_ids(manifest):
    inc, gt = _load(manifest, "CVE-2019-9053")
    with pytest.raises(ValueError, match="evidence_id"):
        build_case(inc, gt, transform=lambda c: ({**c, "evidence_id": "E9999"}, None))


def test_checks_catch_tampering(manifest):
    inc, gt = _load(manifest, "CVE-2023-38646")
    new = _copy_of(inc["evidence_cards"][0], line=777_777, content="benign")
    built = build_case(inc, gt, added=[AddedCard(new, "RAND")])
    assert check_case(inc, gt, built) == []

    bad = copy.deepcopy(built)
    step = sorted_steps(bad.gt)[0]
    step["supporting_evidence"] = list(step["supporting_evidence"]) + [bad.added[0]["evidence_id"]]
    assert any("cites added cards" in p for p in check_case(inc, gt, bad))

    bad = copy.deepcopy(built)
    cards = bad.incident["evidence_cards"]
    cards[0]["evidence_id"], cards[1]["evidence_id"] = cards[1]["evidence_id"], cards[0]["evidence_id"]
    assert any("E0001..En" in p for p in check_case(inc, gt, bad))

    bad = copy.deepcopy(built)
    bad.incident["targeted_edit_condition"] = "RAND-8"
    assert any("top-level fields" in p for p in check_case(inc, gt, bad))

    bad = copy.deepcopy(built)
    proof = next(iter(step_evidence_ids(sorted_steps(gt)[0])))
    target = next(c for c in bad.incident["evidence_cards"] if c["evidence_id"] == bad.id_map[proof])
    target["content"] += " tampered"
    problems = check_case(inc, gt, bad)
    assert any("content changed" in p for p in problems) and any("changed fields" in p for p in problems)


def test_card_keys_stay_unique(manifest, noop_manifest, out_dir):
    for case in SELECTED:
        cards = load_json(variant_paths(out_dir, "NOOP", case)["input"])["evidence_cards"]
        assert len({card_key(c) for c in cards}) == len(cards)
