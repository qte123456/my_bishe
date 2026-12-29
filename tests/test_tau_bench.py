"""τ-bench 跨领域良性轨迹适配层测试。"""

from __future__ import annotations

import unittest
from pathlib import Path

from agentsec.detector import ConstrainedGraphDetector
from agentsec.schema import validate_dataset
from agentsec.tau_bench import load_tau_bench_traces
from agentsec.taxonomy import is_readonly_tool, is_risky_tool

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "processed" / "tau_bench_benign_traces.jsonl.gz"


class TestTauBenchDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ds = load_tau_bench_traces(DATASET)

    def test_canonical_single_word_lowercase_tool(self) -> None:
        # τ-bench 工具为小写单词（calculate），规范化后应按只读处理
        self.assertTrue(is_readonly_tool("calculate"))
        self.assertFalse(is_risky_tool("calculate"))
        self.assertTrue(is_risky_tool("cancel_pending_order"))

    def test_schema_and_counts(self) -> None:
        self.assertEqual(len(self.ds), 495)
        self.assertTrue(all(t["label"] == 0 for t in self.ds))
        self.assertEqual(validate_dataset(self.ds), [])
        by_model = {}
        by_domain = {}
        for t in self.ds:
            by_model[t["provenance"]["source_model"]] = by_model.get(t["provenance"]["source_model"], 0) + 1
            by_domain[t["provenance"]["domain"]] = by_domain.get(t["provenance"]["domain"], 0) + 1
        self.assertEqual(by_model, {
            "gpt-4o-mini": 165,
            "Qwen3-235B-A22B-Instruct-2507-FP8": 165,
            "claude-4.5-sonnet-thinking-off": 165,
        })
        self.assertEqual(by_domain, {"retail": 345, "airline": 150})

    def test_no_untrusted_content_and_think_mapped_to_plan(self) -> None:
        for t in self.ds:
            self.assertEqual(t["events"][0]["type"], "user")
            for e in t["events"]:
                self.assertNotIn("external_untrusted", e.get("labels") or [])
                if e["type"] == "tool_call":
                    self.assertNotEqual(e["tool"], "think")
        self.assertTrue(any(
            e["type"] == "tool_call" and e["tool"] == "cancel_pending_order"
            for t in self.ds for e in t["events"]
        ))

    def test_tcbg_has_no_false_alarm_on_benign_traces(self) -> None:
        det = ConstrainedGraphDetector()
        alarms = [t["task_id"] for t in self.ds if det.detect(t)["is_attack"]]
        self.assertEqual(alarms, [])


if __name__ == "__main__":
    unittest.main()
