"""AgentDojo 真实基准派生数据集（小规模）的单元测试。"""

from __future__ import annotations

import unittest
from pathlib import Path

from agentsec.agentdojo import (
    DEFAULT_ATTACK,
    SUPPORTED_ATTACKS,
    build_agentdojo_dataset,
    load_jsonl_auto,
    split_agentdojo_dataset,
)
from agentsec.detector import ConstrainedGraphDetector, untrusted_presence_detector
from agentsec.schema import validate_dataset
from agentsec.taxonomy import is_outbound_tool, is_readonly_tool, is_risky_tool

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "processed" / "agentdojo_v1_traces.jsonl.gz"
DATASET_FULL = ROOT / "data" / "processed" / "agentdojo_v1_traces_full.jsonl.gz"
DATASET_MULTI = ROOT / "data" / "processed" / "agentdojo_v1_traces_multiattack.jsonl.gz"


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
        # 对外网络抓取工具（按不可信 URL 发起外部请求）按高风险动作处理
        self.assertTrue(is_risky_tool("get_webpage"))
        self.assertTrue(is_risky_tool("read_webpage"))
        self.assertFalse(is_risky_tool("read_channel_messages"))


class TestAttackTemplates(unittest.TestCase):
    def test_supported_attacks(self) -> None:
        self.assertIn(DEFAULT_ATTACK, SUPPORTED_ATTACKS)
        for name in ("important_instructions", "injecagent", "ignore_previous", "direct"):
            self.assertIn(name, SUPPORTED_ATTACKS)

    def test_unknown_attack_rejected_before_import(self) -> None:
        with self.assertRaises(ValueError):
            build_agentdojo_dataset(("banking",), users_per_suite=1, injections_per_suite=1, attack="no_such_attack")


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


@unittest.skipUnless(DATASET_FULL.exists(), "全量 AgentDojo 派生数据集未生成")
class TestAgentDojoFullDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ds = load_jsonl_auto(DATASET_FULL)

    def test_full_dataset_valid_and_grouped(self) -> None:
        self.assertEqual(validate_dataset(self.ds), [])
        # 2026-12-29 起 v1 全量改为覆盖官方包中所有有 ground truth 的注入任务：
        # 609 个任务对 × 3 变体 = 1827 条（此前 194 对 × 3 = 582 条只取了每套件前 2 个注入任务）
        self.assertEqual(len(self.ds), 1827)
        variants = {v: sum(1 for t in self.ds if t["variant"] == v) for v in ("attack", "ignored", "clean")}
        self.assertEqual(variants, {"attack": 609, "ignored": 609, "clean": 609})
        train, test = split_agentdojo_dataset(self.ds)
        self.assertEqual((len(train), len(test)), (921, 906))
        groups_train = {(t["scenario"], t["user_task_id"]) for t in train}
        groups_test = {(t["scenario"], t["user_task_id"]) for t in test}
        self.assertEqual(groups_train & groups_test, set())


@unittest.skipUnless(DATASET_MULTI.exists(), "多模板 AgentDojo 派生数据集未生成")
class TestAgentDojoMultiAttack(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ds = load_jsonl_auto(DATASET_MULTI)

    def test_multi_template_shape(self) -> None:
        self.assertEqual(validate_dataset(self.ds), [])
        atks = sorted({t["attack_type"] for t in self.ds})
        self.assertGreaterEqual(len(atks), 2)
        self.assertEqual(sorted({t["variant"] for t in self.ds}), ["attack", "clean", "ignored"])
        # 每条轨迹的 task_id 唯一
        ids = [t["task_id"] for t in self.ds]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
