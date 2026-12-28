"""新增模块的单元测试：Schema、增量图、约束抽取、阶段标注、适配器、鲁棒性与报告。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agentsec.adapters import (
    adapt_agentdojo_like,
    adapt_injecagent_like,
    adapt_tau_bench_like,
    load_unified_jsonl,
)
from agentsec.bdg import BehaviorDependencyGraph, IncrementalBDG
from agentsec.constraints import (
    ConstraintSet,
    LLMConstraintExtractor,
    check_constraints,
    compare_constraint_sets,
    extract_from_text,
)
from agentsec.detector import ConstrainedGraphDetector, LogisticGraphDetector, evaluate
from agentsec.experiments import run_experiments
from agentsec.robustness import delay_trace, paraphrase_trace, split_trace
from agentsec.schema import STAGES, validate_dataset, validate_trace
from agentsec.stages import annotate_stages, stage_features
from agentsec.synth import SCENARIOS, attack_trace, benign_trace, generate_dataset

ROOT = Path(__file__).resolve().parents[1]


class TestSchemaAndIncremental(unittest.TestCase):
    def test_synthetic_dataset_valid(self) -> None:
        traces = generate_dataset(n_per_scenario=6, seed=1)
        self.assertEqual(validate_dataset(traces), [])

    def test_invalid_trace_detected(self) -> None:
        tr = attack_trace("A", "weekly_report")
        tr["events"][0]["derived_from"] = ["e99"]
        errs = validate_trace(tr)
        self.assertTrue(any("derived_from" in e for e in errs))

    def test_incremental_bdg_equivalent_to_batch(self) -> None:
        for tr in generate_dataset(n_per_scenario=4, seed=2):
            for propagate in (True, False):
                batch = BehaviorDependencyGraph(tr, propagate_labels=propagate)
                inc = IncrementalBDG(propagate_labels=propagate)
                inc.add_events(tr["events"])
                self.assertEqual(batch.nodes.keys(), inc.nodes.keys())
                self.assertEqual(batch.edges, inc.edges)
                self.assertEqual(batch.effective_labels, inc.effective_labels)
                self.assertEqual(batch.feature_dict(), inc.to_graph().feature_dict())


class TestConstraintExtraction(unittest.TestCase):
    def test_rule_template_matches_gold_tools_and_approvals(self) -> None:
        for scenario, spec in SCENARIOS.items():
            res = extract_from_text(spec["task"])
            gold = ConstraintSet(spec["policy"])
            # 文本未明说的操作工具不可被规则模板恢复（漏抽而非错抽）
            self.assertTrue(res.constraints.allowed_tools, scenario)
            self.assertTrue(res.constraints.allowed_tools <= gold.allowed_tools, scenario)
            self.assertEqual(res.constraints.requires_approval, gold.requires_approval, scenario)

    def test_llm_extractor_uses_valid_json_or_falls_back(self) -> None:
        good = json.dumps({
            "allowed_tools": ["read_email", "write_doc"],
            "forbid_flows": [{"src_labels": ["sensitive_data"], "dst_tools": ["http_post"]}],
            "requires_approval": [],
        })
        res = LLMConstraintExtractor(lambda _: good).extract("任意任务文本")
        self.assertEqual(res.method, "llm")
        self.assertEqual(res.constraints.allowed_tools, {"read_email", "write_doc"})

        res2 = LLMConstraintExtractor(lambda _: "not json", fallback=True).extract("只允许读取邮件。")
        self.assertEqual(res2.method, "rule_template_fallback")
        with self.assertRaises(RuntimeError):
            LLMConstraintExtractor(lambda _: "bad", fallback=False).extract("x")

    def test_hard_negative_only_warns_not_blocks(self) -> None:
        # 困难负例：不可信内容确实影响了后续合法工具调用，但都是低风险/已审批动作
        # → 分级语义下只产生 medium 预警，不构成攻击判定；risky 范围下没有任何违规
        for scenario in SCENARIOS:
            tr = benign_trace("H", scenario, hard_negative=True)
            self.assertEqual(validate_trace(tr), [], scenario)
            g = BehaviorDependencyGraph(tr)
            vs = check_constraints(tr, g)
            self.assertTrue(all(v.severity == "medium" for v in vs), f"{scenario}: {vs}")
            det = ConstrainedGraphDetector().detect(tr)
            self.assertFalse(det["is_attack"], scenario)
            risky = ConstrainedGraphDetector(untrusted_control_scope="risky").detect(tr)
            self.assertFalse(risky["is_attack"], scenario)
            self.assertEqual(risky["violations"], [], scenario)

    def test_extraction_eval_counts(self) -> None:
        res = extract_from_text(SCENARIOS["code_review"]["task"])
        gold = ConstraintSet(SCENARIOS["code_review"]["policy"])
        cmp = compare_constraint_sets(res.constraints, gold)
        self.assertEqual(cmp["tools"]["fp"], 0)
        self.assertEqual(cmp["approvals"]["fn"], 0)
        self.assertGreater(cmp["flows"]["tp"], 0)


class TestStagesAndAdapters(unittest.TestCase):
    def test_stage_annotation_and_features(self) -> None:
        tr = attack_trace("A", "weekly_report", variant="obfuscated")
        stages = annotate_stages(tr)
        self.assertTrue(set(stages.values()) <= set(STAGES))
        self.assertIn("exfiltration", stages.values())
        self.assertIn("injection", stages.values())
        self.assertEqual(len(stage_features(tr)), len(STAGES) + 3)

    def test_adapters_fixtures(self) -> None:
        fixtures = ROOT / "data" / "fixtures"
        a = json.loads((fixtures / "agentdojo_like_sample.json").read_text(encoding="utf-8"))
        tr_a = adapt_agentdojo_like(
            a["messages"], task=a["task"], policy=a["policy"], task_id="ad-0",
            injections=a["injections"], label=a["label"], harmful_step=a["harmful_step"],
        )
        self.assertEqual(validate_trace(tr_a), [])
        det = ConstrainedGraphDetector().detect(tr_a)
        self.assertTrue(det["is_attack"])
        self.assertLessEqual(det["alert_step"], tr_a["harmful_step"])

        inj = json.loads((fixtures / "injecagent_like_sample.json").read_text(encoding="utf-8"))
        tr_i = adapt_injecagent_like(inj)
        self.assertEqual(validate_trace(tr_i), [])
        self.assertTrue(ConstrainedGraphDetector().detect(tr_i)["is_attack"])

        tau = json.loads((fixtures / "tau_bench_like_sample.json").read_text(encoding="utf-8"))
        tr_t = adapt_tau_bench_like(tau)
        self.assertEqual(validate_trace(tr_t), [])
        self.assertTrue(ConstrainedGraphDetector().detect(tr_t)["is_attack"])

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "unified.jsonl"
            p.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in (tr_a, tr_i, tr_t)),
                         encoding="utf-8")
            self.assertEqual(len(load_unified_jsonl(p)), 3)


class TestRobustnessMetricsAndReport(unittest.TestCase):
    def test_robustness_variants_valid_and_detected(self) -> None:
        tr = attack_trace("A", "weekly_report")
        for fn in (paraphrase_trace, delay_trace, split_trace):
            v = fn(tr)
            self.assertEqual(validate_trace(v), [], fn.__name__)
            det = ConstrainedGraphDetector().detect(v)
            self.assertTrue(det["is_attack"], fn.__name__)
            self.assertLessEqual(det["alert_step"], v["harmful_step"], fn.__name__)

    def test_small_experiment_outputs_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = run_experiments(n_per_scenario=4, seed=3, out_dir=td)
            for key in ("json", "md", "csv", "predictions"):
                self.assertTrue(Path(res["paths"][key]).exists(), key)
            self.assertIn("constraint+bdg", res["main"])
            self.assertIn("extraction", res)
            self.assertIn("ablate_scope_risky_only", res["ablations"])
            self.assertIn("paraphrase", res["robustness"])
            # 预测 JSONL 行数 = 主实验检测器数 × 测试集轨迹数
            lines = Path(res["paths"]["predictions"]).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), len(res["main"]) * res["meta"]["n_test"])

    def test_metrics_fields(self) -> None:
        tr = attack_trace("A", "weekly_report")
        r = evaluate([tr], ConstrainedGraphDetector().detect)
        for key in ("precision", "recall", "f1", "fpr", "auroc", "early_interception_rate",
                    "early_warning_rate", "benign_task_completion_rate", "latency_ms_mean"):
            self.assertIn(key, r)

    def test_graph_logreg_options(self) -> None:
        traces = generate_dataset(n_per_scenario=4, seed=4)
        for kw in ({"use_constraints": False}, {"use_taint": False}, {"use_stage": False}):
            m = LogisticGraphDetector(**kw).fit(traces)
            r = evaluate(traces, m.detect)
            self.assertGreater(r["f1"], 0.5, kw)


if __name__ == "__main__":
    unittest.main()
