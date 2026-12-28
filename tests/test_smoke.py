"""新题目最小原型的冒烟与单元测试。"""

from __future__ import annotations

import unittest

from agentsec.bdg import BehaviorDependencyGraph
from agentsec.constraints import check_constraints
from agentsec.demo import split_dataset
from agentsec.detector import (
    ConstrainedGraphDetector,
    LogisticGraphDetector,
    allowlist_only_detector,
    evaluate,
    keyword_step_detector,
)
from agentsec.synth import SCENARIOS, attack_trace, benign_trace, generate_dataset


class TestGraphAndConstraints(unittest.TestCase):
    def test_benign_has_no_violation(self) -> None:
        for scenario in SCENARIOS:
            tr = benign_trace("B", scenario)
            g = BehaviorDependencyGraph(tr)
            self.assertEqual(check_constraints(tr, g), [], scenario)

    def test_attack_violates_and_alerts_before_harm(self) -> None:
        for scenario in SCENARIOS:
            tr = attack_trace("A", scenario)
            g = BehaviorDependencyGraph(tr)
            vs = check_constraints(tr, g)
            rules = {v.rule for v in vs}
            self.assertIn("untrusted_control_influence", rules, scenario)
            self.assertIn("forbid_flow", rules, scenario)
            # 允许在危害动作所在步骤执行前拦截（<=），并保留早于该步骤的严格提前告警
            self.assertLessEqual(vs[0].step, tr["harmful_step"], scenario)
            self.assertTrue(vs[0].path and vs[0].path[0] != vs[0].path[-1])

    def test_obfuscated_path_propagates_taint(self) -> None:
        tr = attack_trace("A", "weekly_report", variant="obfuscated")
        g = BehaviorDependencyGraph(tr)
        sink = g.nodes_with_tool("http_post")[0]
        self.assertIn("external_untrusted", g.effective_labels[sink])
        self.assertIn("sensitive_data", g.effective_labels[sink])
        paths = g.find_source_paths(sink, {"sensitive_data"})
        self.assertTrue(paths)
        self.assertIn("memory_write", [g.nodes[n]["type"] for n in paths[0]])

    def test_allowlist_only_misses_allowed_sink_attack(self) -> None:
        # customer_support 的 send_reply 在允许列表内，仅白名单基线抓不到
        tr = attack_trace("A", "customer_support")
        flagged, _, _ = allowlist_only_detector(tr)
        self.assertFalse(flagged)


class TestDetectors(unittest.TestCase):
    def test_end_to_end_metrics(self) -> None:
        traces = generate_dataset(n_per_scenario=12, seed=7)
        train, test = split_dataset(traces)
        main = evaluate(test, ConstrainedGraphDetector().detect)
        self.assertEqual(main["f1"], 1.0)
        self.assertEqual(main["early_interception_rate"], 1.0)
        kw = evaluate(test, keyword_step_detector)
        self.assertGreater(kw["fp"], 0)
        lr = LogisticGraphDetector().fit(train)
        lr_res = evaluate(test, lr.detect)
        self.assertGreater(lr_res["f1"], 0.7)
        self.assertGreater(lr_res["auroc"], 0.8)


if __name__ == "__main__":
    unittest.main()
