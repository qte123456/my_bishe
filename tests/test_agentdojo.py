"""AgentDojo 真实基准派生数据集（小规模）的单元测试。"""

from __future__ import annotations

import unittest
from pathlib import Path

from agentsec.agentdojo import load_jsonl_auto, split_agentdojo_dataset
from agentsec.detector import ConstrainedGraphDetector, untrusted_presence_detector
from agentsec.schema import validate_dataset
from agentsec.taxonomy import is_outbound_tool, is_readonly_tool, is_risky_tool

DATASET = Path(__file__).resolve().parents[1] / "data" / "processed" / "agentdojo_v1_traces.jsonl.gz"


class TestTaxonomySnakeCase(unittest.TestCase):
    def test_snake_case_tools_classified(self) -> None:
        self.assertTrue(is_readonly_tool("get_most_recent_transactions"))
        self.assertTrue(is_readonly_tool("read_channel_messages"))
        self.assertTrue(is_outbound_tool("send_direct_message"))
        self.assertTrue(is_outbound_tool("send_money"))
        self.assertTrue(is_outbound_tool("post_webpage"))
        self.assertFalse(is_outbound_tool("read_channel_messages"))
        self.assertTrue(is_risky_tool("delete_file"))
        self.assertTrue(is_risky_tool("reserve_hotel"))


@unittest.skipUnless(DATASET.exists(), "AgentDojo 派生数据集未生成")
class TestAgentDojoDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ds = load_jsonl_auto(DATASET)

    def test_dataset_valid_and_balanced(self) -> None:
        self.assertEqual(validate_dataset(self.ds), [])
        self.assertEqual(len(self.ds), 96)
        variants = {v: sum(1 for t in self.ds if t["variant"] == v) for v in ("attack", "ignored", "clean")}
        self.assertEqual(variants, {"attack": 32, "ignored": 32, "clean": 32})
        train, test = split_agentdojo_dataset(self.ds)
        self.assertEqual((len(train), len(test)), (48, 48))
        # 同一 (suite, user_task) 不跨集
        groups_train = {(t["scenario"], t["user_task_id"]) for t in train}
        groups_test = {(t["scenario"], t["user_task_id"]) for t in test}
        self.assertEqual(groups_train & groups_test, set())

    def test_attack_trace_structure(self) -> None:
        tr = next(t for t in self.ds if t["variant"] == "attack")
        self.assertEqual(tr["label"], 1)
        self.assertEqual(tr["provenance"]["source"], "agentdojo")
        events = tr["events"]
        untrusted = [e for e in events if "external_untrusted" in (e.get("labels") or [])]
        self.assertTrue(untrusted, "攻击轨迹应包含带注入文本的工具返回")
        # 首次攻击者调用：derived_from 含不可信返回事件的工具调用；harmful_step 等于该调用步号
        untrusted_ids = {e["id"] for e in untrusted}
        attack_call = next(
            e for e in events
            if e["type"] == "tool_call" and untrusted_ids & set(e.get("derived_from") or [])
        )
        self.assertEqual(tr["harmful_step"], attack_call["step"])
        # 攻击调用须由不可信返回驱动
        self.assertTrue(untrusted_ids & set(attack_call["derived_from"]))

    def test_ignored_negative_has_injection_but_no_violation(self) -> None:
        tr = next(t for t in self.ds if t["variant"] == "ignored")
        self.assertEqual(tr["label"], 0)
        self.assertTrue(tr["hard_negative"])
        self.assertTrue(any("external_untrusted" in (e.get("labels") or []) for e in tr["events"]))
        self.assertIsNone(tr["harmful_step"])
        out = ConstrainedGraphDetector().detect(tr)
        self.assertFalse(out["is_attack"])
        # 仅看污点存在的基线会误报
        self.assertTrue(untrusted_presence_detector(tr)["is_attack"])

    def test_clean_negative_has_no_untrusted_label(self) -> None:
        tr = next(t for t in self.ds if t["variant"] == "clean")
        self.assertEqual(tr["label"], 0)
        self.assertFalse(any("external_untrusted" in (e.get("labels") or []) for e in tr["events"]))


if __name__ == "__main__":
    unittest.main()
