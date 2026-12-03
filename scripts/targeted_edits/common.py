"""Shared helpers for the Targeted Case Edits pipeline.

Paths, manifest access, evidence-id handling and card identity live here so
that every stage (labeler, query log, generator, replay) agrees on them.
"""
from __future__ import annotations

import argparse
import ast
import csv
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

EID_RE = re.compile(r"^E\d{4,}$")
TOP_K = 32
BENCHMARK_ENV = "DIAGCHAIN_BENCHMARK"
BENCHMARK_REL = Path("attack_chain_generation") / "chain_reconstruction_benchmark"


# ------------------------------------------------------------ benchmark dir
# This package lives in the results repo, not in DiagChain. The DiagChain
# benchmark directory (attack_chain_generation/chain_reconstruction_benchmark
# inside a DiagChain checkout) comes from --benchmark-dir or $DIAGCHAIN_BENCHMARK.
_BENCHMARK_DIR: Path | None = None


def set_benchmark_dir(path: Path | str | None = None) -> Path:
    """Fix the benchmark dir (arg, else env) and put it on sys.path for imports."""
    global _BENCHMARK_DIR
    raw = path or os.environ.get(BENCHMARK_ENV)
    if not raw:
        raise SystemExit(
            f"DiagChain benchmark dir not set: pass --benchmark-dir or set ${BENCHMARK_ENV} "
            f"to <DiagChain checkout>/{BENCHMARK_REL}"
        )
    bdir = Path(raw).expanduser().resolve()
    if not (bdir / "evidence_centric_rag.py").exists() and (bdir / BENCHMARK_REL / "evidence_centric_rag.py").exists():
        bdir = bdir / BENCHMARK_REL  # accept the DiagChain checkout root too
    if not (bdir / "evidence_centric_rag.py").exists():
        raise SystemExit(f"{bdir} is not a DiagChain benchmark dir (no evidence_centric_rag.py)")
    _BENCHMARK_DIR = bdir
    if str(bdir) not in sys.path:
        sys.path.insert(0, str(bdir))
    return bdir


def benchmark_dir() -> Path:
    return _BENCHMARK_DIR or set_benchmark_dir()


def workspace_dir() -> Path:
    """The DiagChain checkout root (manifest paths are relative to it)."""
    return benchmark_dir().parents[1]


def default_manifest() -> Path:
    return benchmark_dir() / "data" / "main_experiment_manifest.json"


def add_benchmark_arg(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--benchmark-dir", type=Path, default=None,
        help=f"DiagChain {BENCHMARK_REL} dir (or checkout root); default ${BENCHMARK_ENV}",
    )


# --------------------------------------------------------------------------- io
def load_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text())


def write_json(path: Path | str, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def read_csv(path: Path | str) -> list[dict[str, str]]:
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path | str, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        fieldnames = []
        for row in rows:
            for key in row:
                if key not in fieldnames:
                    fieldnames.append(key)
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _cell(v) for k, v in row.items()})


def _cell(value: Any) -> Any:
    if isinstance(value, (list, tuple, set)):
        return ";".join(str(v) for v in (sorted(value) if isinstance(value, set) else value))
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value


def split_ids(value: str | None) -> list[str]:
    """Inverse of the ';'-joined list cells written by write_csv."""
    if not value:
        return []
    return [item for item in str(value).split(";") if item]


def resolve_path(value: str | Path | None, *search_dirs: Path) -> Path | None:
    """Resolve a path stored in a manifest or summary.csv.

    Stored paths are usually workspace-relative ("attack_chain_generation/...").
    Falls back to the same file name inside any of ``search_dirs`` so that run
    folders copied to another machine still resolve.
    """
    if not value:
        return None
    raw = Path(str(value))
    candidates = [raw] if raw.is_absolute() else [workspace_dir() / raw, benchmark_dir() / raw, Path.cwd() / raw]
    for cand in candidates:
        if cand.exists():
            return cand
    for folder in search_dirs:
        cand = Path(folder) / raw.name
        if cand.exists():
            return cand
    return None


def workspace_relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(workspace_dir().resolve()))
    except ValueError:
        return str(path)


# ----------------------------------------------------------------- parsing
def parse_listish(value: Any) -> Any:
    """Trace files store some fields as Python reprs ("['E0001', ...]")."""
    if isinstance(value, str):
        text = value.strip()
        if text[:1] in "[{(":
            try:
                return ast.literal_eval(text)
            except (ValueError, SyntaxError):
                try:
                    return json.loads(text)
                except json.JSONDecodeError:
                    return value
        if text in ("None", ""):
            return None
    return value


def as_evidence_ids(value: Any) -> list[str]:
    """Ordered, de-duplicated evidence ids from any nesting of str/list/dict."""
    value = parse_listish(value)
    out: list[str] = []

    def visit(item: Any) -> None:
        if item is None:
            return
        if isinstance(item, str):
            item = item.strip()
            if item and item not in out:
                out.append(item)
        elif isinstance(item, dict):
            for key in ("evidence_id", "id", "doc_id"):
                if item.get(key):
                    visit(str(item[key]))
        elif isinstance(item, (list, tuple, set)):
            for sub in item:
                visit(sub)

    visit(value)
    return out


def step_evidence_ids(step: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in ("supporting_evidence", "supporting_evidence_ids", "evidence", "evidence_ids"):
        ids.update(as_evidence_ids(step.get(key)))
    return ids


def sorted_steps(chain_obj: dict[str, Any]) -> list[dict[str, Any]]:
    steps = chain_obj.get("attack_chain", chain_obj.get("selected_steps", []))
    if not isinstance(steps, list):
        return []
    return sorted(
        [s for s in steps if isinstance(s, dict)],
        key=lambda s: (s.get("order", s.get("temporal_order", 10**9)), str(s.get("step_id", ""))),
    )


# ----------------------------------------------------------------- cards
def card_key(card: dict[str, Any]) -> tuple[str, Any, str]:
    """Identity of a log record across noise tiers (same raw line => same key)."""
    return (str(card.get("origin") or ""), card.get("line"), str(card.get("content") or ""))


def evidence_number(evidence_id: str) -> int:
    match = re.search(r"(\d+)$", evidence_id)
    return int(match.group(1)) if match else 10**9


def format_eid(n: int, width: int = 4) -> str:
    return f"E{n:0{width}d}"


def remap_ids(obj: Any, id_map: dict[str, str]) -> Any:
    """Recursively replace every string that is exactly an old evidence id."""
    if isinstance(obj, str):
        return id_map.get(obj, obj)
    if isinstance(obj, list):
        return [remap_ids(x, id_map) for x in obj]
    if isinstance(obj, dict):
        return {k: remap_ids(v, id_map) for k, v in obj.items()}
    return obj


# ----------------------------------------------------------------- manifest
class Manifest:
    """Index over a benchmark manifest (main 69 or a mutation manifest)."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else default_manifest()
        self.obj = load_json(self.path)
        self.rows: list[dict[str, Any]] = list(self.obj["incidents"] if isinstance(self.obj, dict) else self.obj)
        self.by_case = {str(r.get("benchmark_case_id") or r.get("incident_id")): r for r in self.rows}

    def row(self, case: str) -> dict[str, Any]:
        if case not in self.by_case:
            raise KeyError(f"case {case!r} not in {self.path}")
        return self.by_case[case]

    def path_of(self, case: str, field: str) -> Path:
        p = resolve_path(self.row(case).get(field))
        if p is None:
            raise FileNotFoundError(f"{field} for {case} not found ({self.row(case).get(field)})")
        return p

    def tier_row(self, source_incident_id: str, tier: str) -> dict[str, Any] | None:
        for r in self.rows:
            if r.get("source_incident_id") == source_incident_id and r.get("noise_tier") == tier:
                return r
        return None


def case_slug(case_id: str) -> str:
    return str(case_id).replace("/", "_").replace(" ", "_")


def iter_unique(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
