"""Render a DiagChain agent trace into a readable markdown rollout (supports streaming-mode traces)."""
import json, sys
from pathlib import Path

prefix = Path(sys.argv[1])            # path without .trace.json
gt_path = Path(sys.argv[2])
out = Path(sys.argv[3])
trace = json.load(open(str(prefix) + ".trace.json"))
pred = json.load(open(str(prefix) + ".prediction.json"))
metrics = json.load(open(str(prefix) + ".metrics.json"))
gt = json.load(open(gt_path))
inc = json.load(open(sys.argv[4])) if len(sys.argv) > 4 else {}
cards_by_id = {c["evidence_id"]: c for c in inc.get("evidence_cards", []) if isinstance(c, dict)}

L = []
w = L.append
cfg = trace.get("config", {})
stream_meta = (trace.get("final_metadata") or {}).get("stream") or {}
stream_events = trace.get("stream_events") or []
streaming = bool(stream_meta.get("enabled"))

w(f"# Agent rollout: {prefix.name.split('.')[0]}" + (" (streaming delivery)" if streaming else ""))
w(f"model=`{cfg.get('model')}` provider=`{cfg.get('provider')}` kernel=`{cfg.get('retrieval_kernel')}` "
  f"method=`{cfg.get('agent_method')}` action_mode=`{cfg.get('action_mode')}` max_turns={cfg.get('max_turns')} top_k={cfg.get('top_k_per_query')}")
w(f"latency_sec={trace.get('latency_sec'):.1f}\n")

if streaming:
    cov = stream_meta.get("coverage_at_submit")
    w("## Streaming summary\n")
    sched = stream_meta.get("schedule") or "uniform"
    sizes = stream_meta.get("window_sizes") or []
    per_turn = (f"{stream_meta.get('window_size')} per turn" if sched == "uniform"
                else f"on a {sched} schedule ({', '.join(map(str, sizes))} per turn)")
    vis = stream_meta.get("visibility") or "push"
    if vis == "search":
        w("**Search-only visibility:** new cards enter the time-gated search index but are never shown to the agent; "
          "it only sees what its own typed lookups return. Card IDs listed per turn below are what became searchable.\n")
    w(f"Cards arrive in time order, {per_turn}, {stream_meta.get('windows_total')} windows in total. "
      f"Delivered {stream_meta.get('windows_delivered')} windows ({stream_meta.get('cards_arrived')} of {stream_meta.get('cards_total')} cards, "
      f"coverage {cov:.0%}) before the final submit. Feed exhausted: {stream_meta.get('stream_exhausted')}. "
      f"Clock offsets applied per source: {len([v for v in (stream_meta.get('source_offsets_sec') or {}).values() if v])}.\n")
    w("### Live assessment per turn\n")
    w("| turn | new cards | arrived | agent action | current assessment |\n|---|---|---|---|---|")
    acts = {t.get("turn"): (t.get("action_type") or t.get("action")) for t in trace.get("turns", [])}
    for e in stream_events:
        new = ", ".join(e.get("new_evidence_ids") or []) or "(quiet)"
        w(f"| {e.get('turn')} | {new[:60]} | {e.get('arrived_total')}/{e.get('cards_total')} | {acts.get(e.get('turn'), '')} | {str(e.get('current_assessment') or '')[:300]} |")
    w("")

obs = trace.get("observations", [])
raw = trace.get("raw_responses", [])
events_by_turn = {e.get("turn"): e for e in stream_events}
w("## Turns\n")
for t in trace.get("turns", []):
    n = t.get("turn")
    w(f"### Turn {n}: action=`{t.get('action_type') or t.get('action')}`  (latency {t.get('latency_sec', 0):.1f}s)")
    ev = events_by_turn.get(n)
    if ev is not None:
        if ev.get("new_evidence_ids"):
            verb = "became searchable (not shown to the agent)" if (stream_meta.get("visibility") == "search") else "arrived"
            w(f"**Stream window {ev.get('window_index')}:** {len(ev['new_evidence_ids'])} new cards {verb} "
              f"({', '.join(ev['new_evidence_ids'])}); {ev.get('arrived_total')} of {ev.get('cards_total')} arrived so far.")
        else:
            w(f"**Stream:** no new cards this turn (feed quiet); {ev.get('arrived_total')} of {ev.get('cards_total')} arrived.")
        if ev.get("current_assessment"):
            w(f"**Current assessment:** {ev['current_assessment']}")
    if t.get("thought"):
        w(f"**Thought:** {t['thought']}")
    if t.get("query_intent"):
        w(f"**Query:** {t['query_intent']}")
    ids = t.get("selected_evidence_ids") or []
    if ids:
        w(f"**Retrieved evidence:** {', '.join(ids)}")
    if t.get("parse_error"):
        w(f"**Parse error:** {t['parse_error']}")
    for o in obs:
        if o.get("turn") == n:
            is_stream = o.get("kernel") == "STREAM"
            cards = [cards_by_id.get(i, {"evidence_id": i}) for i in (o.get("selected_evidence_ids") or [])]
            if o.get("retrieval_note") and not is_stream:
                w(f"_Retrieval note: {o['retrieval_note']}_")
            if cards:
                label = "Stream window cards" if is_stream else "Observation"
                w(f"\n<details><summary>{label}: {len(cards)} evidence cards</summary>\n")
                for c in cards[:40]:
                    if isinstance(c, dict):
                        w(f"- `{c.get('evidence_id')}` [{c.get('card_type','')}] {str(c.get('content',''))[:220]}")
                    else:
                        w(f"- {str(c)[:220]}")
                w("\n</details>")
            elif not is_stream:
                keys = [k for k in o.keys() if k != "turn"]
                w(f"_Observation keys: {keys}_")
    w("")

refl = trace.get("reflection_events", [])
if refl:
    w("## Reflection events\n")
    for r in refl:
        w("```json\n" + json.dumps({k: v for k, v in r.items() if k not in ('prompt',)}, indent=1)[:3000] + "\n```")

w("## Raw model responses\n")
for i, r in enumerate(raw, 1):
    if isinstance(r, dict):
        body = r.get("response") or r.get("raw") or r.get("text") or json.dumps(r)
        tag = f"(turn {r.get('turn')}, phase={r.get('phase')})"
    else:
        body, tag = str(r), ""
    w(f"<details><summary>Model call {i} {tag}</summary>\n\n```\n{str(body)[:4000]}\n```\n</details>\n")

def chain_rows(d):
    steps = d.get("attack_chain") or d.get("steps") or d.get("chain") or []
    rows = []
    for i, s in enumerate(steps, 1):
        ev = s.get("evidence_ids") or s.get("supporting_evidence") or s.get("evidence") or []
        rows.append(f"| {i} | {s.get('tactic','')} | {s.get('technique') or s.get('technique_id','')} | {str(s.get('title') or s.get('attack_step') or s.get('name',''))[:70]} | {', '.join(map(str, ev))[:80]} |")
    return rows

w("## Final predicted chain\n")
w("| # | tactic | technique | step | evidence |\n|---|---|---|---|---|")
L.extend(chain_rows(pred))
w("\n## Gold chain\n")
w("| # | tactic | technique | step | evidence |\n|---|---|---|---|---|")
L.extend(chain_rows(gt))

w("\n## Metrics\n")
m = metrics.get("metrics", {}); sc = metrics.get("scorecard", {})
def fmt(v): return f"{v:.3f}" if isinstance(v, float) else str(v)
w("### Paper headline metrics (Table 3)\n")
w("| metric | value | meaning |\n|---|---|---|")
for k, meaning in [
    ("retrieval_step_coverage", "fraction of gold steps whose evidence the agent ever retrieved"),
    ("grouping_bcubed_f1", "how well cited evidence is grouped into the same steps as gold"),
    ("ordering_pairwise_accuracy", "fraction of matched step pairs in the same relative order as gold"),
    ("grounding_step_evidence_f1", "per-step evidence citation F1 against gold"),
    ("attribution_gap_rate", "share of observed gold evidence never cited in a step"),
]:
    if k in sc: w(f"| {k} | {fmt(sc[k])} | {meaning} |")
w("\n### Label and position accuracy (matched steps compared position by position)\n")
w("| metric | value |\n|---|---|")
for k in ["aligned_steps", "position_tactic_accuracy", "position_technique_accuracy",
          "attack_step_title_token_f1", "step_description_token_f1", "n_pred_steps", "n_gold_steps"]:
    if k in m: w(f"| {k} | {fmt(m[k])} |")
w("\n### Matching-based coverage and evidence totals\n")
w("| metric | value | caution |\n|---|---|---|")
for k, note in [
    ("step_coverage_score", "1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored"),
    ("unmatched_gold_step_rate", ""), ("extra_pred_step_rate", ""),
    ("evidence_precision", "over the union of all cited evidence IDs"), ("evidence_recall", "over the union of all gold evidence IDs"), ("evidence_f1", ""),
    ("causal_edge_f1_order_aligned", "position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain"),
]:
    if k in m: w(f"| {k} | {fmt(m[k])} | {note} |")
out.write_text("\n".join(L))
print(f"wrote {out} ({len(L)} lines)")
