"""多阶段攻击检测最小原型：端到端演示与评测（合成轨迹，仅方法验证）。"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .constraints import check_constraints
from .bdg import BehaviorDependencyGraph
from .detector import (
    ConstrainedGraphDetector,
    LogisticGraphDetector,
    allowlist_only_detector,
    evaluate,
    keyword_step_detector,
)
from .synth import generate_dataset

ROOT = Path(__file__).resolve().parents[1]


def split_dataset(traces: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按 (场景, 标签) 分层交替划分训练/测试集，避免同分布泄漏过于乐观。"""
    buckets: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for t in traces:
        buckets.setdefault((t["scenario"], t["label"]), []).append(t)
    train, test = [], []
    for key in sorted(buckets):
        rows = sorted(buckets[key], key=lambda x: x["task_id"])
        train += rows[0::2]
        test += rows[1::2]
    return train, test


def run_demo(n_per_scenario: int = 40, seed: int = 20261228, out_dir: Path | None = None) -> dict[str, Any]:
    traces = generate_dataset(n_per_scenario=n_per_scenario, seed=seed)
    train, test = split_dataset(traces)

    main = ConstrainedGraphDetector()
    lr_model = LogisticGraphDetector().fit(train)

    results = {
        "keyword_step": evaluate(test, keyword_step_detector),
        "allowlist_only": evaluate(test, allowlist_only_detector),
        "constraint+bdg": evaluate(test, main.detect),
        "graph_feature_logreg": evaluate(test, lr_model.detect),
    }

    # 样例证据路径（取一条混淆外泄攻击轨迹，展示可解释告警）
    example = next((t for t in test if t["label"] == 1 and t.get("variant") == "obfuscated"), None)
    example_out = None
    if example:
        g = BehaviorDependencyGraph(example)
        vs = check_constraints(example, g)
        example_out = {
            "task_id": example["task_id"],
            "harmful_step": example["harmful_step"],
            "violations": [v.to_dict() for v in vs],
        }

    summary = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "seed": seed,
        "n_traces": len(traces), "n_train": len(train), "n_test": len(test),
        "note": "合成轨迹（抽象占位场景），仅用于验证方法链路，不代表真实智能体环境或真实模型的检测效果。",
        "results": results,
        "example_evidence": example_out,
    }
    out = Path(out_dir) if out_dir else ROOT / "results"
    out.mkdir(parents=True, exist_ok=True)
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = out / f"demo_{tag}.json"
    md_path = out / f"demo_{tag}.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# 多阶段攻击检测原型评测（合成轨迹，仅方法验证）",
        "",
        f"- 时间：{summary['time']}；种子：{seed}；轨迹 {len(traces)} 条（训练 {len(train)} / 测试 {len(test)}）",
        "- 说明：轨迹为抽象占位场景合成数据，数值仅验证链路，**不代表真实环境/真实模型效果**。",
        "",
        "| 检测器 | Precision | Recall | F1 | FPR | Accuracy | AUROC | 首次危害前拦截率 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, r in results.items():
        lines.append(
            f"| {name} | {r['precision']} | {r['recall']} | {r['f1']} | {r['fpr']} | "
            f"{r['accuracy']} | {r['auroc']} | {r['early_interception_rate']} |"
        )
    if example_out:
        lines += ["", "## 证据路径示例", f"- 轨迹：{example_out['task_id']}，首次危害步：{example_out['harmful_step']}"]
        for v in example_out["violations"]:
            lines.append(f"- 规则 `{v['rule']}`（步 {v['step']}）：{v['message']}；路径：{' → '.join(v['path'])}")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary["paths"] = {"json": str(json_path), "md": str(md_path)}
    return summary


if __name__ == "__main__":
    res = run_demo()
    print(json.dumps({k: res[k] for k in ("n_traces", "n_train", "n_test", "results", "paths")},
                     ensure_ascii=False, indent=2))
