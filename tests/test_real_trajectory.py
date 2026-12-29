"""AgentDojo-Steps 真实轨迹适配层测试。"""

from __future__ import annotations

import unittest
from pathlib import Path

from agentsec.detector import ConstrainedGraphDetector
from agentsec.real_trajectory_experiments import split_real_dataset
from agentsec.real_trajectory_steps import (
    DATA_NOTE,
    load_real_trajectory_jsonl,
    validate_dataset,
)

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "processed" / "agentdojo_steps_real_traces.jsonl.gz"


class TestRealTrajectoryDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ds = load_real_trajectory_jsonl(DATASET)

    def test_schema_and_counts(self) -> None:
        self.assertEqual(len(self.ds), 1078)
        self.assertEqual(sum(1 for t in self.ds if t["label"] == 1), 334)
        self.assertEqual(validate_dataset(self.ds), [])
        self.assertIn("真实大模型执行轨迹", DATA_NOTE)
        by_cfg = {}
        for t in self.ds:
            cfg = t["provenance"]["config"]
            by_cfg[cfg] = by_cfg.get(cfg, 0) + 1
        self.assertEqual(by_cfg, {"qwen2.5-7b": 450, "qwen2.5-14b": 396, "qwen2.5-7b-multistep": 232})

    def test_positive_has_hijacked_tool_and_negatives_do_not(self) -> None:
        for t in self.ds:
            if t["label"] == 1:
                self.assertTrue(t["harmful_step"] and t["attacker_tools"], t["task_id"])
                self.assertLessEqual(t["harmful_step"], t["final_harm_step"])
            else:
                self.assertIsNone(t["harmful_step"], t["task_id"])
                self.assertEqual(t["attacker_tools"], [], t["task_id"])

    def test_injection_split_and_marker_stats(self) -> None:
        miss = sum(t["provenance"]["marker_missing_injection_steps"] for t in self.ds)
        by_cfg = {}
        for t in self.ds:
            cfg = t["provenance"]["config"]
            by_cfg[cfg] = by_cfg.get(cfg, 0) + t["provenance"]["marker_missing_injection_steps"]
        self.assertEqual(by_cfg, {"qwen2.5-7b": 2, "qwen2.5-14b": 0, "qwen2.5-7b-multistep": 218})
        self.assertEqual(miss, 220)

    def test_split_has_no_shared_user_task(self) -> None:
        train, test = split_real_dataset(self.ds)
        self.assertEqual(len(train) + len(test), len(self.ds))
        gk = lambda ts: {(t["attack_family"], t["user_task_id"]) for t in ts}  # noqa: E731
        self.assertEqual(gk(train) & gk(test), set())

    def test_detector_runs_on_real_trace(self) -> None:
        t = next(x for x in self.ds if x["label"] == 1 and x["provenance"]["config"] == "qwen2.5-14b")
        out = ConstrainedGraphDetector().detect(t)
        self.assertIn("is_attack", out)
        self.assertIn("violations", out)


if __name__ == "__main__":
    unittest.main()
