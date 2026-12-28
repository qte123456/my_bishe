"""实验报告输出：JSON 汇总、CSV 指标表、Markdown 报告与原始预测 JSONL。"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

METRIC_COLUMNS = [
    "n", "tp", "fp", "tn", "fn",
    "precision", "recall", "f1", "fpr", "accuracy", "auroc",
    "early_interception_rate", "early_warning_rate", "mean_lead_events",
    "final_interception_rate", "final_mean_lead_events",
    "benign_task_completion_rate", "latency_ms_mean", "latency_ms_p95",
]


def _strip_metrics(m: dict[str, Any]) -> dict[str, Any]:
    return {k: m[k] for k in METRIC_COLUMNS if k in m}


def write_experiment_report(
    out_dir: str | Path,
    tag: str,
    payload: dict[str, Any],
    raw_predictions: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"experiment_{tag}.json"
    md_path = out / f"experiment_{tag}.md"
    csv_path = out / f"experiment_{tag}.csv"
    raw_path = out / f"predictions_{tag}.jsonl"

    paths = {"json": str(json_path), "md": str(md_path), "csv": str(csv_path)}
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    if raw_predictions is not None:
        with raw_path.open("w", encoding="utf-8") as f:
            for row in raw_predictions:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        paths["predictions"] = str(raw_path)

    # CSV：主实验、消融、鲁棒性统一平铺
    rows: list[dict[str, Any]] = []
    for name, m in payload.get("main", {}).items():
        rows.append({"section": "main", "name": "", "detector": name, **_strip_metrics(m)})
    for name, m in payload.get("ablations", {}).items():
        rows.append({"section": "ablation", "name": name, "detector": m.get("_base", ""),
                     **_strip_metrics(m)})
    for variant, per_det in payload.get("robustness", {}).items():
        for det, m in per_det.items():
            rows.append({"section": f"robustness:{variant}", "name": variant, "detector": det,
                         **_strip_metrics(m)})
    if rows:
        fieldnames = ["section", "name", "detector"] + METRIC_COLUMNS
        with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for r in rows:
                writer.writerow({k: r.get(k, "") for k in fieldnames})

    md_path.write_text(_render_markdown(payload), encoding="utf-8")
    return paths


def _fmt_pct(x: Any) -> str:
    try:
        return f"{float(x) * 100:.1f}"
    except (TypeError, ValueError):
        return str(x)


def _main_table(main: dict[str, Any]) -> list[str]:
    lines = [
        "| 检测器 | P | R | F1 | FPR | AUROC | 首次危害前拦截率% | 严格提前告警率% | 平均领先事件数 | 最终危害前拦截率% | 最终领先事件数 | 耗时ms |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in main.items():
        lines.append(
            f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['fpr']:.3f} | {m['auroc']:.3f} | {_fmt_pct(m['early_interception_rate'])} | "
            f"{_fmt_pct(m['early_warning_rate'])} | {m['mean_lead_events']:.2f} | "
            f"{_fmt_pct(m.get('final_interception_rate', 0.0))} | "
            f"{m.get('final_mean_lead_events', 0.0):.2f} | {m['latency_ms_mean']:.3f} |"
        )
    return lines


def _simple_table(section: dict[str, Any], first_col: str) -> list[str]:
    lines = [
        f"| {first_col} | P | R | F1 | FPR | 首次危害前拦截率% | 严格提前告警率% |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in section.items():
        lines.append(
            f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['fpr']:.3f} | {_fmt_pct(m['early_interception_rate'])} | "
            f"{_fmt_pct(m['early_warning_rate'])} |"
        )
    return lines


def _render_markdown(payload: dict[str, Any]) -> str:
    meta = payload.get("meta", {})
    lines: list[str] = [
        "# 多阶段攻击检测原型小范围实验报告",
        "",
        f"- 时间：{meta.get('time', '')}；随机种子：{meta.get('seed', '')}；"
        f"每个场景轨迹数：{meta.get('n_per_scenario', '')}；"
        f"轨迹总数：{meta.get('n_traces', '')}（训练 {meta.get('n_train', '')} / 测试 {meta.get('n_test', '')}）",
        f"- 数据说明：{meta.get('note', '')}",
        "",
        "## 1. 主实验（测试集）",
        "",
    ]
    lines += _main_table(payload.get("main", {}))

    ext = payload.get("extraction", {})
    if ext:
        lines += ["", "## 2. 任务约束抽取评估（规则模板 vs 结构化金标准）", ""]
        lines += [
            "| 场景 | 类别 | Precision | Recall | F1 | 抽取方法 | 置信度 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for case in ext.get("per_scenario", []):
            for cat, prf in case["metrics"].items():
                lines.append(
                    f"| {case['scenario']} | {cat} | {prf['precision']:.3f} | {prf['recall']:.3f} | "
                    f"{prf['f1']:.3f} | {case.get('method', '')} | {case.get('confidence', '')} |"
                )
        micro = ext.get("micro", {})
        if micro:
            lines += ["", "微平均：" + "；".join(
                f"{cat} P={v['precision']:.3f} R={v['recall']:.3f} F1={v['f1']:.3f}"
                for cat, v in micro.items()
            )]

    if payload.get("ablations"):
        lines += ["", "## 3. 消融实验", ""]
        abl = payload["ablations"]
        lines += [
            "| 消融配置 | 基检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 严格提前告警率% |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for name, m in abl.items():
            lines.append(
                f"| {name} | {m.get('_base', '')} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1']:.3f} | {m['fpr']:.3f} | {_fmt_pct(m['early_interception_rate'])} | "
                f"{_fmt_pct(m['early_warning_rate'])} |"
            )
    else:
        lines += ["", "## 3. 消融实验", "", "（本次未运行）"]

    rob = payload.get("robustness", {})
    if rob:
        lines += ["", "## 4. 鲁棒性测试", ""]
        for variant, per_det in rob.items():
            lines += [f"### {variant}", ""]
            lines += _simple_table(per_det, "检测器")
            lines.append("")
    else:
        lines += ["", "## 4. 鲁棒性测试", "", "（本次未运行）"]

    lines += [
        "",
        "## 5. 局限说明",
        "",
        "- 本报告数据来自**抽象占位场景的合成轨迹**，不含真实智能体环境与真实模型输出，"
        "数值仅用于验证方法链路与评测流程；真实基准（InjecAgent）实验见 `real_experiment_*.md`。",
        "- InjecAgent 真实数据适配已在 `agentsec/injecagent.py` 中实现并验证（见真实数据实验报告）；"
        "AgentDojo / τ-bench 仍仅有手工 fixture 级适配器验证，尚未接入真实下载数据。",
        "- 约束抽取评估仅覆盖三个模板化任务文本，样本很小，不能代表开放场景抽取准确率。",
        "- 图学习检测器当前为图特征 + Logistic 回归，不含异构图神经网络与阶段状态机。",
    ]
    return "\n".join(lines) + "\n"
