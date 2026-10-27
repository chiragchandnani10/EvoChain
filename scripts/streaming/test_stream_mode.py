"""Tests for streaming delivery mode: time ordering with clock alignment, prefix-only retrieval,
checkpoint semantics for submits while the feed is live, and final submit once the feed is quiet."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from agentic_reconstruction import (
    AgenticController,
    PaperRetrievalKernel,
    default_agentic_config,
    plan_stream_windows,
)
from run_chain_reconstruction_paper_systems import build_state
from stream_order import build_stream_order

ROOT = Path(__file__).resolve().parent
CASE = "CVE-2017-12629-RCE"


def _case_state():
    return build_state(
        ROOT / f"data/incidents/{CASE}.input.json",
        ROOT / f"data/retrieval_docs/{CASE}.docs.jsonl",
        ROOT / f"data/retrieval_graphs/{CASE}.input_graph.json",
    )


class StreamOrderTests(unittest.TestCase):
    def test_timezone_like_skew_is_aligned_and_order_is_complete(self) -> None:
        incident = json.loads((ROOT / f"data/incidents/{CASE}.input.json").read_text(encoding="utf-8"))
        gold = json.loads((ROOT / f"data/ground_truth/{CASE}.gt.json").read_text(encoding="utf-8"))
        data = build_stream_order(incident, gold)
        ids = {card["evidence_id"] for card in incident["evidence_cards"]}
        self.assertEqual(set(data["order"]), ids)
        self.assertEqual(len(data["order"]), len(ids))
        applied = {src: off for src, off in data["source_offsets_sec"].items() if off}
        # The sysdig container clock is 8 hours away from the web/packet clocks in this scenario.
        self.assertTrue(applied, "expected a timezone-like offset to be detected")
        self.assertTrue(all(abs(off) == 28800 for off in applied.values()), applied)
        self.assertEqual(data["report"]["gold_adjacent_concordance_adjusted"], 1.0)

    def test_order_without_ground_truth_is_still_complete(self) -> None:
        incident = json.loads((ROOT / f"data/incidents/{CASE}.input.json").read_text(encoding="utf-8"))
        data = build_stream_order(incident, None)
        self.assertEqual(len(data["order"]), len(incident["evidence_cards"]))
        self.assertFalse(any(data["source_offsets_sec"].values()))


class StreamScheduleTests(unittest.TestCase):
    def test_uniform_schedule_matches_equal_windows(self) -> None:
        self.assertEqual(plan_stream_windows(12, windows=4, cap=32), [3, 3, 3, 3])
        self.assertEqual(plan_stream_windows(45, windows=12, cap=32), [4] * 11 + [1])
        sizes = plan_stream_windows(401, windows=12, cap=32)
        self.assertEqual(sum(sizes), 401)
        self.assertEqual(max(sizes), 32)

    def test_phased_schedule_starts_small_and_delivers_everything_that_fits(self) -> None:
        sizes = plan_stream_windows(45, windows=12, cap=32, schedule="phased")
        self.assertEqual(len(sizes), 14)
        self.assertEqual(sum(sizes), 45)
        self.assertEqual(sizes[:3], [1, 2, 2])
        self.assertTrue(all(a <= b for a, b in zip(sizes, sizes[1:])), sizes)
        self.assertLess(sum(sizes[:3]), sum(sizes[-3:]))
        # One card per window when the case is tiny; never an empty window.
        self.assertEqual(plan_stream_windows(12, windows=12, cap=32, schedule="phased"), [1] * 12)
        # The cap bounds every window and the remainder is simply not delivered.
        big = plan_stream_windows(1500, windows=12, cap=32, schedule="phased")
        self.assertEqual(big, [32] * 14)
        full = plan_stream_windows(443, windows=12, cap=32, schedule="phased")
        self.assertEqual(sum(full), 443)
        self.assertEqual(max(full), 32)

    def test_phased_controller_uses_fourteen_windows(self) -> None:
        st = _case_state()
        config = default_agentic_config(
            retrieval_kernel="ECRAG",
            planner="llm",
            provider="ollama",
            model="fake",
            prompt_profile="visible_anchor",
            agent_method="plain",
            action_mode="typed",
            max_turns=15,
            top_k_per_query=32,
            timeout=10,
            stream=True,
            stream_windows=12,
            stream_window_cap=32,
            stream_schedule="phased",
            stream_phases="2,2,2",
            stream_phase_weights="1,2,3",
            stream_order_dir=str(ROOT / "data/stream_orders"),
        )
        controller = AgenticController(st, PaperRetrievalKernel("ECRAG", st, top_k=32), config)
        state = controller.stream_state
        assert state is not None
        self.assertEqual(state["schedule"], "phased")
        self.assertEqual(state["windows_total"], 6)
        self.assertEqual(sum(state["window_sizes"]), 12)
        self.assertEqual(state["window_sizes"], [1, 1, 2, 2, 3, 3])
        obs = controller._stream_advance(turn=1)
        self.assertEqual(len(obs.selected_evidence_ids), 1)
        obs = controller._stream_advance(turn=2)
        self.assertEqual(len(obs.selected_evidence_ids), 1)
        obs = controller._stream_advance(turn=3)
        self.assertEqual(len(obs.selected_evidence_ids), 2)
        self.assertEqual(controller._stream_summary()["window_sizes"], [1, 1, 2, 2, 3, 3])


class StreamSearchVisibilityTests(unittest.TestCase):
    def test_search_visibility_never_shows_a_window_but_lookups_find_arrived_cards(self) -> None:
        st = _case_state()
        config = default_agentic_config(
            retrieval_kernel="ECRAG",
            planner="llm",
            provider="ollama",
            model="fake",
            prompt_profile="visible_anchor",
            agent_method="plain",
            action_mode="typed",
            investigation_memory=True,
            support_audit=True,
            grounding_check=True,
            max_turns=15,
            top_k_per_query=32,
            timeout=10,
            stream=True,
            stream_windows=3,
            stream_window_cap=32,
            stream_visibility="search",
            stream_order_dir=str(ROOT / "data/stream_orders"),
        )
        controller = AgenticController(st, PaperRetrievalKernel("ECRAG", st, top_k=32), config)
        assert controller.stream_state is not None
        first_ids = controller.stream_state["order"][:1]

        def envelope(action: str, step_ids: list[str], query: str = "") -> str:
            chain = {
                "incident_summary": "test",
                "attack_chain": [
                    {
                        "step_id": "S1",
                        "order": 1,
                        "attack_step": "Post to Solr",
                        "step_description": "test",
                        "tactic": "Initial Access",
                        "technique_id": "T1190",
                        "technique_name": "Exploit Public-Facing Application",
                        "entities": {"files": [], "processes": [], "hosts": [], "urls": [], "accounts": []},
                        "supporting_evidence": step_ids,
                        "confidence": "medium",
                    }
                ]
                if step_ids
                else [],
                "causal_edges": [],
            }
            return json.dumps(
                {"thought": "t", "action": action, "query_intent": query, "current_assessment": "a", "working_chain": chain}
            )

        responses = iter(
            [
                envelope("observe", []),  # turn 1: nothing shown, nothing cited
                envelope("query_evidence", [], "solr config update execve touch /tmp/success"),  # turn 2: lookup
                envelope("observe", []),  # turn 3: last window arrives
                envelope("submit", first_ids),  # turn 4: feed quiet -> final
            ]
        )
        prompts: list[str] = []

        def fake_call(prompt, *args, **kwargs):
            prompts.append(str(prompt))
            return next(responses)

        with patch("agentic_reconstruction.call_model", side_effect=fake_call):
            prediction, trace = controller.run()

        meta = prediction["metadata"]["stream"]
        self.assertEqual(meta["visibility"], "search")
        self.assertEqual(meta["coverage_at_submit"], 1.0)
        kernels = [obs.get("kernel") for obs in trace["observations"]]
        self.assertNotIn("STREAM", kernels)  # windows are never observations in search mode
        self.assertIn("ECRAG", kernels)  # the turn-2 lookup is the only observation
        lookup = [obs for obs in trace["observations"] if obs.get("kernel") == "ECRAG"][0]
        arrived_by_turn2 = set(controller.stream_state["order"][: 2 * controller.stream_state["window_size"]])
        self.assertTrue(set(lookup["selected_evidence_ids"]) <= arrived_by_turn2)
        self.assertTrue(lookup["selected_evidence_ids"])
        self.assertNotIn("FULL_EVIDENCE_CARDS_NEWEST_WINDOW", prompts[0])
        self.assertIn("NOT shown", prompts[0])
        events = trace["stream_events"]
        self.assertEqual([e["turn"] for e in events], [1, 2, 3, 4])
        self.assertTrue(all(e["new_evidence_ids"] for e in events[:3]))
        self.assertFalse(events[3]["new_evidence_ids"])  # turn 4 is the quiet turn with the final submit


class StreamControllerTests(unittest.TestCase):
    def _controller(self, max_turns: int = 15, stream_windows: int = 4) -> AgenticController:
        st = _case_state()
        config = default_agentic_config(
            retrieval_kernel="ECRAG",
            planner="llm",
            provider="ollama",
            model="fake",
            prompt_profile="visible_anchor",
            agent_method="plain",
            action_mode="typed",
            investigation_memory=True,
            support_audit=True,
            grounding_check=True,
            max_turns=max_turns,
            top_k_per_query=32,
            timeout=10,
            stream=True,
            stream_windows=stream_windows,
            stream_window_cap=32,
            stream_order_dir=str(ROOT / "data/stream_orders"),
        )
        kernel = PaperRetrievalKernel("ECRAG", st, top_k=32)
        return AgenticController(st, kernel, config)

    def test_prefix_state_hides_cards_that_have_not_arrived(self) -> None:
        controller = self._controller(stream_windows=4)
        state = controller.stream_state
        assert state is not None
        self.assertEqual(state["cards_total"], 12)
        self.assertEqual(state["window_size"], 3)
        self.assertEqual(controller.st.cards_by_id, {})
        obs = controller._stream_advance(turn=1)
        self.assertEqual(obs.kernel, "STREAM")
        self.assertEqual(len(obs.selected_evidence_ids), 3)
        self.assertEqual(set(controller.st.cards_by_id), set(obs.selected_evidence_ids))
        # Retrieval over the prefix cannot surface a card that has not arrived yet.
        lookup = controller.kernel.query("solr config update execve touch /tmp/success", turn=1, working_chain={})
        self.assertTrue(set(lookup.selected_evidence_ids) <= set(obs.selected_evidence_ids))
        for node in controller.st.graph["nodes"]:
            if node.get("node_type") == "event":
                self.assertIn(node["id"], obs.selected_evidence_ids)

    def test_submit_is_checkpoint_while_feed_is_live_and_final_once_quiet(self) -> None:
        controller = self._controller(stream_windows=3)
        assert controller.stream_state is not None
        self.assertEqual(controller.stream_state["windows_total"], 3)

        def envelope(action: str, step_ids: list[str]) -> str:
            chain = {
                "incident_summary": "test",
                "attack_chain": [
                    {
                        "step_id": "S1",
                        "order": 1,
                        "attack_step": "Post to Solr",
                        "step_description": "test",
                        "tactic": "Initial Access",
                        "technique_id": "T1190",
                        "technique_name": "Exploit Public-Facing Application",
                        "entities": {"files": [], "processes": [], "hosts": [], "urls": [], "accounts": []},
                        "supporting_evidence": step_ids,
                        "confidence": "medium",
                    }
                ],
                "causal_edges": [],
            }
            return json.dumps(
                {
                    "thought": "t",
                    "action": action,
                    "query_intent": "",
                    "current_assessment": f"assessment for {action}",
                    "working_chain": chain,
                }
            )

        first_ids = controller.stream_state["order"][:1]
        responses = iter(
            [
                envelope("submit", first_ids),  # turn 1: feed live -> checkpoint, stream continues
                envelope("observe", first_ids),  # turn 2: wait for next window
                envelope("submit", first_ids),  # turn 3: last window arrived -> feed quiet -> final submit
            ]
        )
        with patch("agentic_reconstruction.call_model", side_effect=lambda *args, **kwargs: next(responses)):
            prediction, trace = controller.run()

        meta = prediction["metadata"]
        self.assertEqual(meta["termination_reason"], "submit")
        self.assertEqual(meta["stream"]["windows_delivered"], 3)
        self.assertEqual(meta["stream"]["coverage_at_submit"], 1.0)
        self.assertTrue(meta["stream"]["stream_exhausted"])
        action_types = [turn["action_type"] for turn in trace["turns"]]
        self.assertEqual(action_types, ["checkpoint_submit", "observe", "submit"])
        events = trace["stream_events"]
        self.assertEqual([event["turn"] for event in events], [1, 2, 3])
        self.assertEqual(events[0]["wait_type"], "checkpoint_submit")
        self.assertEqual(events[1]["wait_type"], "observe")
        self.assertEqual(events[2]["current_assessment"], "assessment for submit")
        self.assertEqual(len(prediction["attack_chain"]), 1)


if __name__ == "__main__":
    unittest.main()
