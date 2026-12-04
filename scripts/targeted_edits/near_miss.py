"""Near-miss copies (EVO-20): NM-light and NM-heavy.

A near-miss copy is a proof card of a targeted step with **one detail changed so
the copy is clearly harmless** (Dec 3 decision, "harmless payload"): the log
format, file, endpoint, process and timing stay; only the attack-specific part
(SQL injection, path traversal, injected code, the attacker's command, the
alert's malicious process) is replaced by a harmless value from the per-case
table below. An analyst can rule a copy out by reading that one detail.

* Count: 2 (NM-light) or 8 (NM-heavy) copies per targeted step, the same
  ``targets.csv`` the random-logs control uses. Light is the first 2 of heavy.
* Episodes: the step's anchor cards (its proof cards that carry the attack
  detail) are copied as a block, shifted together in time and line number, so
  a copied process run or request series stays coherent. Episodes go
  +1, -1, +2, -2 ... gaps away from the original.
* Lines and counters (``evt.num``, ``frame.number``) of a copy are free in every
  tier of the incident; ExCyTIn alert copies get new node ids.
* A step with no anchor card (for example the OFBiz JVM socket calls, or the
  Solr POST whose body is not logged) cannot be copied this way and is never a
  target (targets.py asks ``rewritable``).
"""
from __future__ import annotations

import hashlib
import math
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from .common import Manifest, load_json, resolve_path, split_ids
from .generator import PLANNERS, AddedCard
from .targets import DEFAULT_TARGETS, load_targets

PER_TARGET = {"NM-heavy": 8, "NM-light": 2}


# ------------------------------------------------------------------ rules
@dataclass(frozen=True)
class Rule:
    kind: str                                   # short label for the report
    detail: Callable[[str], str | None]         # the attack detail in a card, or None
    rewrite: Callable[[str, str], str]          # (content, harmless value) -> content
    values: tuple[str, ...]                     # harmless values, used in order
    skip: str | None = None                     # anchors to leave out (regex on content)

    def summary(self) -> str:
        return f"{self.kind}: " + ", ".join(self.values)


def param_rule(name: str, attack: str, values: tuple[str, ...]) -> Rule:
    """A URL/query parameter whose value carries the attack (SQL injection, traversal, code)."""
    pat = re.compile(rf"(?<![\w.]){re.escape(name)}=([^&\s\"]+)")
    atk = re.compile(attack)

    def detail(text: str) -> str | None:
        for m in pat.finditer(text):
            if atk.search(m.group(1)):
                return m.group(1)
        return None

    def rewrite(text: str, value: str) -> str:
        return pat.sub(lambda m: f"{name}={value}" if atk.search(m.group(1)) else m.group(0), text)

    return Rule(f"{name}= parameter", detail, rewrite, values)


_EXEC = re.compile(r'(solve exec\(")(.*)("\)\s*)$')


def code_rule(values: tuple[str, ...]) -> Rule:
    """python-demo: the code the attacker submits to the admin 'solve' endpoint."""
    def detail(text: str) -> str | None:
        m = _EXEC.search(text)
        return m.group(2) if m and m.group(2) not in values else None

    def rewrite(text: str, value: str) -> str:
        return _EXEC.sub(lambda m: m.group(1) + value + m.group(3), text)

    return Rule("submitted Python code", detail, rewrite, values)


def subs_rule(kind: str, marker: str, values: tuple[str, ...], pairs: Callable[[str], list[tuple[str, str]]],
              skip: str | None = None) -> Rule:
    """Plain substitutions (the attacker's command and the files it touches)."""
    def detail(text: str) -> str | None:
        return marker if marker in text else None

    def rewrite(text: str, value: str) -> str:
        for old, new in pairs(value):
            text = text.replace(old, new)
        return text

    return Rule(kind, detail, rewrite, values, skip=skip)


def touch_rule(path: str, values: tuple[str, ...]) -> Rule:
    return subs_rule("file the attacker's command creates", path, values, lambda v: [(path, v)])


def command_rule(cmd: str, values: tuple[str, ...], *, skip: str | None = None) -> Rule:
    """A process the exploit spawned (``"proc.cmdline": "id"``) -> a harmless command."""
    exe = cmd.split()[0]

    def pairs(v: str) -> list[tuple[str, str]]:
        out = [(f'"proc.cmdline": "{cmd}"', f'"proc.cmdline": "{v}"')]
        if v.split()[0] != exe:
            out += [(f'"proc.name": "{exe}"', f'"proc.name": "{v.split()[0]}"'),
                    (f'/bin/{exe}"', f'/bin/{v.split()[0]}"')]
        return out

    return subs_rule("command the exploit ran", f'"proc.cmdline": "{cmd}"', values, pairs, skip=skip)


# Alerts are rebuilt rather than edited: the stored text is cut at 1200 characters,
# often inside the entities, so severity and time may not be visible at all.
#
# The rule-out is the command line (decided Dec 4). Like the AutoLabel copies,
# an alert copy keeps the program the attacker ran and changes only what it was
# told to do, so it looks like the same kind of activity to a reader and to
# ECRAG (which rewards curl, powershell and URLs). Severity, alert name, host
# and accounts stay as in the original; attacker IOC entities (file, ip, url)
# are dropped. Programs with no harmless use (mimikatz) get a harmless system
# process instead. Before Dec 4, every copy got a harmless system process and
# severity Informational. That lost ECRAG's security bonus (3.0 -> 2.4) but hardly
# changed retrieval: in incident 5 the copies miss the top 32 because ECRAG
# reaches the proof through entities shared with other attack cards (7 of 17
# searches), which no harmless copy can follow (replay_copies.csv, found_by=link).
HARMLESS_COMMANDS: dict[str, tuple[str, ...]] = {
    "curl": ("curl http://www.msftconnecttest.com/connecttest.txt",
             "curl https://go.microsoft.com/fwlink/?linkid=2132700"),
    "powershell.exe": ("powershell.exe -noprofile -command get-date",
                       "powershell.exe -noprofile -command get-service wuauserv"),
    # vssblatemp.exe is the attacker's renamed vssadmin; listing shadow copies is harmless
    "vssadmin.exe": ("vssadmin.exe list shadows",),
    "vssblatemp.exe": ("vssadmin.exe list shadows",),
}
BENIGN_PROCESSES = (
    "svchost.exe -k netsvcs -p -s schedule",
    "mpcmdrun.exe -signatureupdate -mmpc",
    "onedrive.exe /background",
    "sihost.exe",
    "wmiprvse.exe -embedding",
    "taskhostw.exe",
    "msedge.exe --type=utility --utility-sub-type=network.mojom.networkservice",
    "backgroundtaskhost.exe -servername:backgroundtaskhost.webaccountprovider",
)
SYSTEM_PROGRAMS = frozenset({"svchost.exe", "wmiprvse.exe", "taskhostw.exe", "sihost.exe", "services.exe"})
HARMLESS_ALERT_VALUES = tuple(dict.fromkeys(v for vs in HARMLESS_COMMANDS.values() for v in vs)) + BENIGN_PROCESSES


def _alert_entities(text: str) -> dict[str, list[str]]:
    fields = _partial_json_fields(text)
    ents = fields.get("entities")
    if ents is None and '"entities": "' in text:
        # The entities string itself was cut off: unescape what is there.
        raw = text.split('"entities": "', 1)[1]
        ents = raw.replace('\\\\', '\x00').replace('\\"', '"').replace('\x00', '\\')
    if not ents:
        return {}
    try:
        parsed = json.loads(ents)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    # Cut-off entities: read each kind's entries by hand. The last entry may be
    # cut off; its visible part is kept (without DiagChain's " ...[truncated]").
    out: dict[str, list[str]] = {}
    for m in re.finditer(r'"(\w+)": \[((?:"(?:[^"\\]|\\.)*(?:"(?:, )?|$))*)', ents):
        items = []
        for x, closed in re.findall(r'"((?:[^"\\]|\\.)*)("|$)', m.group(2)):
            x = re.sub(r"\s*\.\.\.\[truncated\]$", "", x) if not closed else x
            try:
                items.append(json.loads(f'"{x}"'))
            except json.JSONDecodeError:
                items.append(x.rstrip("\\"))
        out[m.group(1)] = [i for i in items if i]
    return out


def alert_command(text: str) -> str | None:
    """The attack command of an alert: its first process command line
    (``pid__time__command``) that is not a standard system process (svchost.exe
    and the like appear as parents); else its first command or process name."""
    procs = [p for p in _alert_entities(text).get("process", []) if p]
    if not procs:
        return None
    full = [p.split("__", 2)[2].strip() for p in procs if p.count("__") >= 2]
    attack = [c for c in full if program(c) not in SYSTEM_PROGRAMS]
    return (attack or full or procs)[0].strip()


def program(command: str) -> str:
    first = command.strip().split()[0].strip('"\'') if command.strip() else ""
    return first.replace("\\", "/").rsplit("/", 1)[-1].lower()


def harmless_commands(attack_command: str) -> tuple[str, ...]:
    return HARMLESS_COMMANDS.get(program(attack_command), BENIGN_PROCESSES)


def _alert_detail(text: str) -> str | None:
    if '"alert_name"' not in text:
        return None
    cmd = alert_command(text)
    if not cmd or cmd in HARMLESS_ALERT_VALUES:
        return None
    return cmd


ALERT_RULE = Rule("alert command line", _alert_detail, lambda t, v: t, HARMLESS_ALERT_VALUES)

AUTOLABEL_SQLI = r"(?i)select|sleep|%28|\)\)|\+and\+"
NUMBERS = ("1", "2", "3", "4", "5", "6", "7", "8")

RULES: dict[str, list[Rule]] = {
    "python-demo": [code_rule((
        "global a;a=sum(range(10))", "global a;a=sorted([3,1,2])", "global a;a='hello'.upper()",
        "global a;a=len('admin')", "global a;a=max(4,9)", "global a;a=round(3.14159,2)",
        "global a;a=list(reversed('abc'))", "global a;a=2**10"))],
    "CVE-2021-26120-lab": [param_rule("m1_idlist", AUTOLABEL_SQLI, NUMBERS)],
    "CVE-2019-9053": [param_rule("m1_idlist", AUTOLABEL_SQLI, NUMBERS)],
    "CVE-2018-17246": [
        param_rule("apis", r"\.\.", ("es_6_0", "es_5_0", "es_2_0", "es_6_0,es_5_0")),
        command_rule("sh -c id", ("sh -c date", "sh -c sync")),
    ],
    "CVE-2024-36401": [param_rule("valueReference", r"exec\(", ("name", "cat", "str1", "the_geom"))],
    "CVE-2023-38646": [touch_rule("/tmp/success", ("/tmp/.cache", "/tmp/healthcheck"))],
    "CVE-2023-49070": [touch_rule("/tmp/success", ("/tmp/.cache", "/tmp/healthcheck"))],
    "CVE-2023-51467": [command_rule("id", ("date", "sync"), skip="libselinux")],
    "CVE-2024-38856": [command_rule("id", ("date", "sync"), skip="libselinux")],
    "excytin-incident-5.alert-only": [ALERT_RULE],
    "excytin-incident-55.alert-evidence": [ALERT_RULE],
}


def anchors(case: str, proof_cards: list[dict[str, Any]]) -> list[tuple[dict[str, Any], Rule, str]]:
    """Proof cards that carry an attack detail this case's rules can make harmless."""
    out = []
    for card in proof_cards:
        text = str(card.get("content") or "")
        for rule in RULES.get(case, []):
            d = rule.detail(text)
            if d and not (rule.skip and re.search(rule.skip, text)):
                out.append((card, rule, d))
                break
    return out


def anchor_ids(manifest: Manifest) -> Callable[[str, dict[str, Any]], frozenset[str]]:
    """For targets.py: the proof cards of a step that copies would be made from."""
    cache: dict[str, dict[str, dict[str, Any]]] = {}

    def ids(case: str, step_row: dict[str, Any]) -> frozenset[str]:
        if case not in cache:
            cache[case] = {c["evidence_id"]: c for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
        cards = [cache[case][e] for e in split_ids(step_row["proof_ids"]) if e in cache[case]]
        return frozenset(c["evidence_id"] for c, _, _ in anchors(case, cards))

    return ids


def rewritable(manifest: Manifest) -> Callable[[str, dict[str, Any]], bool]:
    """Predicate for targets.py: does this eligible step have an anchor card?"""
    cache: dict[str, dict[str, dict[str, Any]]] = {}

    def check(case: str, step_row: dict[str, Any]) -> bool:
        if case not in cache:
            cache[case] = {c["evidence_id"]: c for c in load_json(manifest.path_of(case, "input"))["evidence_cards"]}
        cards = [cache[case][e] for e in split_ids(step_row["proof_ids"]) if e in cache[case]]
        return bool(anchors(case, cards))

    return check


# ------------------------------------------------------------------ time and counters
_CLOCK = re.compile(r"^(?:(\d{4}-\d\d-\d\d)([ T]))?(\d\d):(\d\d):(\d\d)(?:([.,])(\d+))?$")


def shift_clock(s: str, seconds: float) -> str:
    """Shift 'YYYY-MM-DD HH:MM:SS.fff..' or 'HH:MM:SS.fff..' keeping its precision."""
    m = _CLOCK.match(s)
    if not m:
        raise ValueError(f"unknown clock format {s!r}")
    date, dsep, hh, mm, ss, fsep, frac = m.groups()
    base = datetime.strptime(date or "1900-01-01", "%Y-%m-%d") + timedelta(hours=int(hh), minutes=int(mm), seconds=int(ss))
    n = len(frac or "")
    units = 10 ** n
    total = int(frac or 0) + round(seconds * units)
    base += timedelta(seconds=total // units)
    out = (f"{base:%Y-%m-%d}{dsep}" if date else "") + f"{base:%H:%M:%S}"
    return out + (f"{fsep}{total % units:0{n}d}" if n else "")


def shift_epoch(s: str, seconds: float) -> str:
    whole, _, frac = s.partition(".")
    n = len(frac)
    total = int(whole) * 10 ** n + int(frac or 0) + round(seconds * 10 ** n)
    return f"{total // 10 ** n}.{total % 10 ** n:0{n}d}" if n else str(total)


_APACHE = re.compile(r"\[(\d\d/\w{3}/\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\]")


def _shift_apache(m: re.Match, seconds: float) -> str:
    t = datetime.strptime(f"{m.group(1)}:{m.group(2)}", "%d/%b/%Y:%H:%M:%S") + timedelta(seconds=round(seconds))
    return f"[{t:%d/%b/%Y:%H:%M:%S} {m.group(3)}]"


def log_format(card: dict[str, Any]) -> str:
    text = str(card.get("content") or "")
    if '"evt.type"' in text:
        return "sysdig"
    if '"frame.time_epoch"' in text:
        return "tshark"
    if '"alert_name"' in text:
        return "alert"
    if re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ", text):
        return "app"
    if _APACHE.search(text):
        return "access"
    raise ValueError(f"no time handler for card {card.get('evidence_id')}: {text[:80]!r}")


# Episode spacing in seconds, by format (about one request or process run apart):
# the most a copy episode is spaced. Each original scales it down (anchor_spacing) so its
# copies stay inside the step's own time neighbourhood (decided Dec 3: AutoLabel
# attacks run within about a second, and fixed spacing put every copy after the
# whole attack, so streaming delivered copies many windows after the real card).
GAP = {"sysdig": 0.5, "tshark": 1.0, "app": 2.0, "access": 2.0, "alert": 300.0}
# Finest time a format can show; spacing never goes below it.
RESOLUTION = {"sysdig": 1e-6, "tshark": 1e-6, "app": 0.001, "access": 1.0, "alert": 1.0}


def card_resolution(card: dict[str, Any]) -> float:
    """RESOLUTION, except that an alert shows microseconds when its own timestamp
    does (ExCyTIn incident 5: "08:51:07.052079"; incident 55: whole seconds)."""
    fmt = log_format(card)
    if fmt == "alert" and re.search(r"\d:\d\d\.\d+", str(card.get("timestamp") or "")):
        return 1e-6
    return RESOLUTION[fmt]


def stream_clock(incident: dict[str, Any], gt: dict[str, Any]) -> dict[str, float | None]:
    """Seconds of every card on the streaming timeline (stream_order.py: one clock
    across sources, per-source offsets corrected)."""
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "streaming"))
    from stream_order import build_stream_order

    return build_stream_order(incident, gt)["epoch_adjusted"]


def anchor_spacing(fmt: str, t: float | None, others: list[float], episodes: int,
                   res: float | None = None) -> tuple[float, str, bool]:
    """Episode spacing and side for the copies of one original.

    Copies go on both sides of the original, the farthest within half the time to
    the nearest card of another step on the streaming timeline (never above GAP).
    If that would take the spacing below the format's resolution, so that copies
    would cross another step's card (python-demo: each attack request comes 1-2 ms
    after its own login line), all episodes go on the side with room. Returns
    (gap in seconds, "both" | "after" | "before", whether the copies fit without
    crossing another step's card)."""
    res = RESOLUTION[fmt] if res is None else res
    if t is None or not others:
        return GAP[fmt], "both", True
    before = min((t - o for o in others if o < t), default=math.inf)
    after = min((o - t for o in others if o > t), default=math.inf)
    both = min(GAP[fmt], min(before, after) / 2 / -(-episodes // 2))
    if both >= res:
        return round(both, 6), "both", True
    side, room = ("after", after) if after >= before else ("before", before)
    one = min(GAP[fmt], room / 2 / episodes)
    if one >= res:
        return round(one, 6), side, True
    return res, side, False          # no room anywhere: the side with more of it


def _nth_offset(e: int, sides: str) -> int:
    """Episode e's multiple of the gap: 1, -1, 2, -2, ... or 1, 2, ... or -1, -2, ..."""
    if sides == "both":
        return (e // 2 + 1) * (1 if e % 2 == 0 else -1)
    return (e + 1) * (1 if sides == "after" else -1)


def shift_card(card: dict[str, Any], seconds: float, count_delta: int) -> dict[str, Any]:
    """Move a card in time; shift its event counter by count_delta."""
    out = dict(card)
    text = str(card.get("content") or "")
    ts = card.get("timestamp")
    fmt = log_format(card)
    if fmt == "sysdig":
        def sub_clock(key: str, t: str) -> str:
            return re.sub(rf'("{re.escape(key)}": ")([^"]+)(")', lambda m: m.group(1) + shift_clock(m.group(2), seconds) + m.group(3), t)
        text = sub_clock("evt.datetime", sub_clock("evt.time", text))
        text = re.sub(r'("evt.num": )(\d+)', lambda m: f"{m.group(1)}{int(m.group(2)) + count_delta}", text)
        ts = shift_clock(ts, seconds) if ts else ts
    elif fmt == "tshark":
        text = re.sub(r'("frame.time_epoch": ")([^"]+)(")', lambda m: m.group(1) + shift_epoch(m.group(2), seconds) + m.group(3), text)
        text = re.sub(r'("frame.number": ")(\d+)(")', lambda m: f"{m.group(1)}{int(m.group(2)) + count_delta}{m.group(3)}", text)
        if '"frame.time":' in text:
            raise ValueError("frame.time strings are not handled; add a handler before using this card")
        ts = shift_epoch(ts, seconds) if ts else ts
    elif fmt == "app":
        old = text[:23]
        text = shift_clock(old, seconds) + text[23:]
        ts = shift_clock(ts, seconds) if ts else ts
    elif fmt == "access":
        text = _APACHE.sub(lambda m: _shift_apache(m, seconds), text, count=1)
        if ts:
            raise ValueError("access-log cards are expected to have no timestamp field")
    else:
        raise ValueError(f"{fmt} cards are rebuilt, not shifted")
    out["content"], out["timestamp"] = text, ts
    return out


_COUNTER = re.compile(r'"(?:evt\.num|frame\.number)": "?(\d+)')


def counter_of(card: dict[str, Any]) -> int | None:
    m = _COUNTER.search(str(card.get("content") or ""))
    return int(m.group(1)) if m else None


# ------------------------------------------------------------------ alerts
def _partial_json_fields(text: str) -> dict[str, Any]:
    """Fields of a sorted-key JSON object whose text may be cut off."""
    dec = json.JSONDecoder()
    out: dict[str, Any] = {}
    i = text.find("{") + 1
    while True:
        while i < len(text) and text[i] in " ,":
            i += 1
        try:
            key, i = dec.raw_decode(text, i)
            while text[i] in " :":
                i += 1
            val, i = dec.raw_decode(text, i)
        except (json.JSONDecodeError, IndexError):
            return out
        out[key] = val


def _entity_lists(entities: str) -> dict[str, list[str]]:
    try:
        parsed = json.loads(entities)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        out = {}
        for key, body in re.findall(r'"(\w+)": (\[[^\]]*\])', entities or ""):
            try:
                out[key] = json.loads(body)
            except json.JSONDecodeError:
                pass
        return out


def alert_severity(card: dict[str, Any], case_cards: Iterable[dict[str, Any]]) -> tuple[str | None, str]:
    """The source alert's severity and where it came from. Long alerts are cut off
    before ``severity``; the raw graphs are not shipped, so fall back to the same
    alert name elsewhere in the case, then to the case's most common severity."""
    own = _partial_json_fields(str(card["content"]))
    if own.get("severity"):
        return own["severity"], "shown"
    seen: dict[str, Counter] = defaultdict(Counter)
    for c in case_cards:
        f = _partial_json_fields(str(c.get("content") or ""))
        if f.get("alert_name") and f.get("severity"):
            seen[f["alert_name"]][f["severity"]] += 1
    if seen.get(own.get("alert_name")):
        return seen[own["alert_name"]].most_common(1)[0][0], "same alert name"
    total = sum(seen.values(), Counter())
    return (total.most_common(1)[0][0], "case most common") if total else (None, "unknown")


def build_alert_copy(card: dict[str, Any], *, node_id: str, seconds: float, process: str,
                     severity: str | None = None) -> dict[str, Any]:
    """Same alert (name, severity, host, accounts), but its process runs the harmless
    command ``process``. Attacker IOCs (other processes, file, ip, url) are dropped."""
    from build_excytin_reconstruction_benchmark import (  # DiagChain, on sys.path via set_benchmark_dir
        clean_scalar, compact_jsonish, redact_model_visible_answer_markers, truncate_text)

    text = str(card["content"])
    old = _partial_json_fields(text)
    ts = shift_clock(str(card["timestamp"]).replace("+00:00", ""), seconds) + "+00:00"
    ents = _alert_entities(text)
    exe = process.split()[0]
    pid = int(hashlib.sha256(f"{node_id}:{process}".encode()).hexdigest()[:4], 16) % 9000 + 1000
    stamp = datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S") - timedelta(seconds=7)
    new_ents = {k: ents[k] for k in ("account", "host") if k in ents}
    new_ents["process"] = [f"{pid}__{stamp:%Y-%m-%dt%H:%M:%S}.{pid * 997 % 10**7:07d}z__{process}", exe]
    fields = {
        "alert_node_id": node_id, "time": ts, "display_name": old.get("display_name"),
        "alert_name": old.get("alert_name"), "severity": old.get("severity") or severity, "description": old.get("description"),
        "provider": old.get("provider", "MDATP"), "vendor": old.get("vendor", "Microsoft"),
        "product": old.get("product", "Microsoft Defender Advanced Threat Protection"),
        "alert_type": old.get("alert_type"), "status": old.get("status", "Resolved"),
        "compromised_entity": old.get("compromised_entity"), "entities": json.dumps(new_ents),
    }
    cleaned = {k: compact_jsonish(v, max_chars=650) if k == "entities" else clean_scalar(v, max_chars=650) for k, v in fields.items()}
    cleaned = {k: v for k, v in cleaned.items() if v not in (None, "", "{}")}
    content = truncate_text(redact_model_visible_answer_markers(json.dumps(cleaned, ensure_ascii=False, sort_keys=True)), max_chars=1200)
    out = dict(card)
    out["content"], out["timestamp"] = content, ts
    out["origin"] = re.sub(r"#node=[^#]+$", f"#node={node_id}", str(card["origin"]))
    return out


# ------------------------------------------------------------------ planning
def _incident_cards(manifest: Manifest, case: str) -> list[dict[str, Any]]:
    src = manifest.row(case)["source_incident_id"]
    cards: list[dict[str, Any]] = []
    for row in manifest.rows:
        if row.get("source_incident_id") == src:
            cards += load_json(resolve_path(row["input"]))["evidence_cards"]
    return cards


def order_time(card: dict[str, Any]) -> str | None:
    """Sortable time of a card within its file (access logs keep it only in the text)."""
    if card.get("timestamp"):
        return str(card["timestamp"])
    m = _APACHE.search(str(card.get("content") or ""))
    return f"{datetime.strptime(m.group(1) + ':' + m.group(2), '%d/%b/%Y:%H:%M:%S'):%Y-%m-%d %H:%M:%S}" if m else None


class Ledger:
    """Lines, counters and node ids already used by any tier of the incident or by a copy.

    A copy's line must be free and must sit between the lines of its nearest known
    neighbours in time, so the file's line order agrees with its time order there.
    """

    def __init__(self, cards: list[dict[str, Any]]):
        self.lines: dict[str, dict[int, str | None]] = {}
        self.counters: set[tuple[str, int]] = set()
        self.nodes: dict[str, set[int]] = {}
        self.take(cards)
        for c in cards:
            m = re.search(r"^(.*)#node=(\d+)$", str(c.get("origin")))
            if m:
                self.nodes.setdefault(m.group(1), set()).add(int(m.group(2)))

    def bounds(self, origin: str, t: str | None, sign: int) -> tuple[float, float]:
        """Open interval of lines for a card at time t: between the lines of its
        nearest known neighbours in time. Some source files are not in time order
        (python-demo's app log mixes two days); then only the neighbour on the side
        of the shift binds."""
        known = [(kt, kl) for kl, kt in self.lines.get(origin, {}).items() if kt]
        if t is None or not known:
            return float("-inf"), float("inf")
        before = max(((kt, kl) for kt, kl in known if kt < t), default=None)
        after = min(((kt, kl) for kt, kl in known if kt > t), default=None)
        lo = before[1] if before else float("-inf")
        hi = after[1] if after else float("inf")
        if lo >= hi:
            return (lo, float("inf")) if sign > 0 else (float("-inf"), hi)
        return lo, hi

    def in_order(self, origin: str, line: int, t: str | None) -> bool:
        """Do the nearest timed lines above and below agree with time t?"""
        known = self.lines.get(origin, {})
        below = max((ln for ln, kt in known.items() if kt and ln < line), default=None)
        above = min((ln for ln, kt in known.items() if kt and ln > line), default=None)
        return t is None or ((below is None or known[below] <= t) and (above is None or known[above] >= t))

    def free(self, cards: list[dict[str, Any]]) -> bool:
        ls = [(str(c["origin"]), c["line"]) for c in cards]
        if len(set(ls)) != len(ls):
            return False
        if any((str(c["origin"]), counter_of(c)) in self.counters for c in cards if counter_of(c) is not None):
            return False
        return all(c["line"] not in self.lines.get(str(c["origin"]), {}) for c in cards)

    def take(self, cards: list[dict[str, Any]]) -> None:
        for c in cards:
            if isinstance(c.get("line"), int):
                self.lines.setdefault(str(c["origin"]), {})[c["line"]] = order_time(c)
            if counter_of(c) is not None:
                self.counters.add((str(c["origin"]), counter_of(c)))

    def new_node(self, graph: str) -> str:
        used = self.nodes.setdefault(graph, set())
        n = max(used, default=0) + 1
        used.add(n)
        return str(n)


def plan_step(case: str, step: dict[str, str], cards: dict[str, dict[str, Any]], ledger: Ledger,
              n: int, timeline: tuple[list[str], dict[str, float | None]] | None = None) -> list[AddedCard]:
    """``timeline``: (proof ids of the other steps, stream clock) to scale the spacing."""
    proof = [cards[e] for e in split_ids(step["proof_ids"])]
    anc = anchors(case, proof)
    if not anc:
        raise ValueError(f"{case} {step['step_id']}: no proof card carries a detail the rules can make harmless")
    # Originals with no room for copies on either side (another step's card a
    # few ms away) get none; their share goes to the step's other originals.
    fmt = log_format(anc[0][0])
    others = [timeline[1][e] for e in timeline[0] if timeline[1].get(e) is not None] if timeline else []

    def spacing(block_: list) -> dict[str, tuple[float, str, bool]]:
        episodes = -(-n // len(block_))
        return {c["evidence_id"]: (anchor_spacing(fmt, timeline[1].get(c["evidence_id"]), others, episodes,
                                                  card_resolution(c))
                                   if timeline else (GAP[fmt], "both", True)) for c, _, _ in block_}

    block = anc[:n]
    for _ in range(3):
        sp = spacing(anc)
        roomy = [a for a in anc if sp[a[0]["evidence_id"]][2]][:n]
        if not roomy or roomy == block:
            break
        block = roomy
    space = spacing(block)
    # Cards with the same attack detail are one request or one process run (seen in
    # two captures, or as several syscalls): they get the same harmless value.
    distinct = list(dict.fromkeys(d for _, _, d in block))

    def value_for(rule: Rule, e: int, d: str) -> str:
        return rule.values[(e * len(distinct) + distinct.index(d)) % len(rule.values)]

    out: list[AddedCard] = []
    severity_from: dict[str, str] = {}
    e = 0
    while len(out) < n:
        take = block[: n - len(out)]

        def shift(card: dict[str, Any]) -> tuple[int, float]:
            gap, sides, _ = space[card["evidence_id"]]
            k = _nth_offset(e, sides)
            return k, k * gap
        if fmt == "alert":
            copies = []
            for j, (card, rule, d) in enumerate(take):
                options = harmless_commands(d)
                value = options[(e * len(block) + j) % len(options)]  # one card per alert
                graph = str(card["origin"]).rsplit("#node=", 1)[0]
                sev, sev_from = alert_severity(card, cards.values())
                severity_from[card["evidence_id"]] = sev_from
                _, seconds = shift(card)
                copies.append((build_alert_copy(card, node_id=ledger.new_node(graph), seconds=seconds, process=value,
                                                severity=sev),
                               card, rule, d, value, 0, True, seconds))
        else:
            # Each copy takes the smallest line shift, in the direction of the time shift,
            # where its line is free and in time order with the file's known lines
            # (including copies already placed, so a copied run keeps its order).
            copies = []
            for card, rule, d in take:
                k, seconds = shift(card)
                sign = 1 if k > 0 else -1
                value = value_for(rule, e, d)
                lo, hi = ledger.bounds(str(card["origin"]), order_time(shift_card(card, seconds, 0)), sign)
                d_lo, d_hi = lo - card["line"] + 1, hi - card["line"] - 1
                if sign > 0:
                    start = max(1, d_lo)
                    candidates = range(int(start), int(min(d_hi, start + 200_000)) + 1)
                else:
                    start = min(-1, d_hi)
                    candidates = range(int(start), int(max(d_lo, start - 200_000)) - 1, -1)
                # Fallback when no free line sits between the time neighbours (dense
                # attack windows): nearest free line on the shift side, flagged.
                fallback = range(sign, sign * 200_000, sign)
                origin = str(card["origin"])
                near = range(sign, sign * 2_000, sign)
                for need_order, deltas in ((True, candidates), (True, near), (False, fallback)):
                    for delta in deltas:
                        c = shift_card(card, seconds, delta)
                        c["content"] = rule.rewrite(c["content"], value)
                        c["line"] = card["line"] + delta
                        if ledger.free([c]) and (not need_order or ledger.in_order(origin, c["line"], order_time(c))):
                            break
                    else:
                        continue
                    break
                else:
                    raise RuntimeError(f"{case} {step['step_id']}: no free line for a copy of {card['evidence_id']}")
                ordered = ledger.in_order(origin, c["line"], order_time(c))
                ledger.take([c])
                copies.append((c, card, rule, d, value, delta, ordered, seconds))
        for c, card, rule, d, value, delta, ordered, seconds in copies:
            gap, sides, fits = space[card["evidence_id"]]
            if d in c["content"] or c["content"] == card["content"] or rule.detail(c["content"]) is not None:
                raise AssertionError(f"{case} {step['step_id']}: copy of {card['evidence_id']} still carries {d[:60]!r}")
            out.append(AddedCard(
                card={k2: v for k2, v in c.items() if k2 not in ("evidence_id", "extracted_clues")},
                edit="NM", target_step=step["step_id"],
                provenance={"anchor_evidence_id": card["evidence_id"], "rule": rule.kind,
                            "attack_detail": d[:200], "harmless_value": value, "episode": e,
                            "time_offset_s": seconds, "line_offset": delta, "line_in_time_order": ordered,
                            "step_gap_s": gap, "sides": sides, "room_for_copies": fits,
                            **({"severity_from": severity_from[card["evidence_id"]]} if fmt == "alert" else {})},
            ))
        e += 1
    # Light keeps the first copies: order them so the first anchor gets one copy
    # before and one after the original, then the next anchor, then wider episodes.
    # (By episode distance, not seconds: each original has its own spacing.)
    order = {id(a): (abs(_nth_offset(a.provenance["episode"], a.provenance["sides"])), _anchor_rank(a, block),
                     -a.provenance["time_offset_s"]) for a in out}
    return sorted(out[:n], key=lambda a: order[id(a)])


def _anchor_rank(a: AddedCard, block: list) -> int:
    ids = [c["evidence_id"] for c, _, _ in block]
    return ids.index(a.provenance["anchor_evidence_id"])


def plan_near_miss(case: str, row: dict[str, Any], incident: dict[str, Any], gt: dict[str, Any], *,
                   condition: str, context: dict[str, Any]) -> dict[str, Any]:
    if condition not in PER_TARGET:
        raise ValueError(f"unknown near-miss condition {condition!r} (known: {sorted(PER_TARGET)})")
    targets = load_targets(context.get("targets") or DEFAULT_TARGETS, edit="NM", case=case)
    if not targets:
        raise ValueError(f"{case}: no near-miss targets")
    manifest: Manifest = context["manifest"]
    cards = {c["evidence_id"]: c for c in incident["evidence_cards"]}
    ledger = Ledger(_incident_cards(manifest, case))
    n = PER_TARGET[condition]
    # Always plan heavy and cut, so light is exactly the first copies of heavy.
    added: list[AddedCard] = []
    from .common import sorted_steps, step_evidence_ids

    proof_of = {str(st["step_id"]): step_evidence_ids(st) for st in sorted_steps(gt)}
    clock = stream_clock(incident, gt)
    for t in targets:
        others = [e for sid, ids in proof_of.items() if sid != t["step_id"] for e in ids
                  if e in cards and e not in proof_of.get(t["step_id"], set())]
        added += plan_step(case, t, cards, ledger, PER_TARGET["NM-heavy"], (others, clock))[:n]
    return {"added": added, "meta": {
        "per_target": n, "n_targets": len(targets), "target_steps": [t["step_id"] for t in targets],
        "rules": sorted({r.summary() for r in RULES[case]}),
    }}


PLANNERS["NM"] = plan_near_miss
