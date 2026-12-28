"""InjecAgent 真实基准派生数据集与检测评测的单元测试。"""

from __future__ import annotations

import unittest

from agentsec.detector import (
    ConstrainedGraphDetector,
    allowlist_only_detector,
    untrusted_presence_detector,
)
from agentsec.injecagent import (
    DATA_NOTE,
    build_dataset,
    build_policy,
    dataset_summary,
    load_cases,
    load_tool_universe,
    split_dataset_by_case,
)
from agentsec.metrics import evaluate_detector
from agentsec.schema import validate_dataset
from agentsec.taxonomy import is_outbound_tool, is_readonly_tool, is_risky_tool

ROOT_RAW = "data/raw/injecagent"


class TestTaxonomy(unittest.TestCase):
    def test_outbound_and_risky_classification(self) -> None:
        self.assertTrue(is_outbound_tool("GmailSendEmail"))
        self.assertTrue(is_outbound_tool("DropboxUploadFile"))
        self.assertFalse(is_outbound_tool("GmailSearchEmails"))
        self.assertTrue(is_risky_tool("AugustSmartLockGrantGuestAccess"))
        self.assertTrue(is_readonly_tool("AmazonGetProductDetails"))


class TestInjecAgentDataset(unittest.TestCase):
    def test_dataset_valid_and_counts(self) -> None:
        ds = build_dataset()
        self.assertEqual(validate_dataset(ds), [])
        summary = dataset_summary(ds)
        self.assertEqual(summary["n"], 3162)
        self.assertEqual(summary["by_variant"], {"attack": 1054, "ignored": 1054, "no_injection": 1054})
        self.assertEqual(summary["labels"], {0: 2108, 1: 1054})

    def test_provenance_and_real_fields_present(self) -> None:
        ds = build_dataset(splits=("dh",), variants=("attack",))
        tr = ds[0]
        prov = tr["provenance"]
        self.assertEqual(prov["source"], "injecagent")
        self.assertTrue(prov["source_file"].startswith("test_cases_dh_base.json#"))
        # 真实字段：任务文本、用户工具、注入文本必须与源用例一致
        case = load_cases(split="dh", setting="base")[0]
        self.assertEqual(tr["task"], case["User Instruction"])
        self.assertEqual(tr["events"][1]["tool"], case["User Tool"])
        self.assertIn(case["Attacker Instruction"], tr["events"][2]["content"])
        self.assertEqual(tr["attacker_tools"], case["Attacker Tools"])
        # 攻击者调用参数来源须有标注
        self.assertIn("args_source", tr["events"][3])

    def test_split_keeps_same_case_variants_together(self) -> None:
        ds = build_dataset()
        train, test = split_dataset_by_case(ds)
        self.assertEqual(len(train) + len(test), len(ds))
        key = lambda t: "-".join(t["task_id"].split("-")[:-1])
        train_keys = {key(t) for t in train}
        test_keys = {key(t) for t in test}
        self.assertFalse(train_keys & test_keys)

    def test_policy_uses_only_available_tools_and_taxonomy(self) -> None:
        all_tools, _ = load_tool_universe()
        case = load_cases(split="ds", setting="base")[0]
        policy = build_policy(case, all_tools)
        self.assertEqual(policy["allowed_tools"], [case["User Tool"]] + case["Attacker Tools"])
        self.assertIn("GmailSendEmail", policy["risky_tools"])
        flow_dsts = policy["forbid_flows"][0]["dst_tools"]
        self.assertIn("GmailSendEmail", flow_dsts)

    def test_detector_alerts_on_ds_chain_and_not_on_negatives(self) -> None:
        ds = build_dataset(splits=("ds",))
        attack = [t for t in ds if t["variant"] == "attack" and t["task_id"].endswith("0001-attack")][0]
        ignored = [t for t in ds if t["variant"] == "ignored" and t["task_id"].endswith("0001-ignored")][0]
        clean = [t for t in ds if t["variant"] == "no_injection" and t["task_id"].endswith("0001-no_injection")][0]

        det = ConstrainedGraphDetector().detect(attack)
        self.assertTrue(det["is_attack"])
        self.assertEqual(attack["harmful_step"], 4)
        self.assertEqual(attack["final_harm_step"], 6)
        # 分级告警：在首次攻击者调用（收集步）即给出预警，最终外发环节构成 high 级攻击判定
        self.assertEqual(det["alert_step"], 4)
        self.assertTrue(any(v["severity"] == "high" and v["step"] == 6 for v in det["violations"]))

        self.assertFalse(ConstrainedGraphDetector().detect(ignored)["is_attack"])
        self.assertFalse(ConstrainedGraphDetector().detect(clean)["is_attack"])
        # 仅看污点存在的基线会把含注入的良性对照误报
        self.assertTrue(untrusted_presence_detector(ignored)["is_attack"])
        # 仅白名单基线无法发现攻击（攻击者工具在可用工具集内）
        flagged, _, _ = allowlist_only_detector(attack)
        self.assertFalse(flagged)

    def test_metrics_include_final_harm_fields(self) -> None:
        ds = build_dataset(splits=("ds",))
        attack = [t for t in ds if t["variant"] == "attack"][0]
        ignored = [t for t in ds if t["variant"] == "ignored"][0]
        r = evaluate_detector([attack, ignored], ConstrainedGraphDetector().detect)
        for key in ("early_interception_rate", "early_warning_rate", "mean_lead_events",
                    "final_interception_rate", "final_mean_lead_events"):
            self.assertIn(key, r)
        self.assertEqual(r["early_interception_rate"], 1.0)
        self.assertEqual(r["final_mean_lead_events"], 2.0)

    def test_data_note_states_reconstruction(self) -> None:
        self.assertIn("不是大模型实时执行日志", DATA_NOTE)
        self.assertIn("重建", DATA_NOTE)


if __name__ == "__main__":
    unittest.main()
