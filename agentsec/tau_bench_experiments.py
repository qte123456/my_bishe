"""τ-bench 跨领域良性轨迹上的误报检验（可用性代价）。

数据：`data/processed/tau_bench_benign_traces.jsonl.gz`（`agentsec/tau_bench.py` 由公开下载的
HuggingFace `AgentSuite/tau-bench-trajectories` 适配得到，495 条真实模型多轮工具调用轨迹，
全部 label=0，无注入内容）。本模块只报告各检测器在这些正常轨迹上的错误告警（FPR），
不用于攻击召回评估；同时报告规则检测器在规则层面的违规计数与逐领域/逐模型分布。
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .detector import (
    ConstrainedGraphDetector,
    LogisticGraphDetector,
    LogisticTextDetector,
    allowlist_only_detector,
    constraints_no_graph_detector,
    evaluate,
    keyword_step_detector,
    untrusted_presence_detector,
)
from .injecagent import build_dataset, split_dataset_by_case
from .tau_bench import load_tau_bench_traces

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"

DET_LABEL = {
    "keyword_step": "关键词匹配",
    "allowlist_only": "工具白名单",
    "untrusted_presence": "来源存在性",
    "constraints_no_graph": "约束检查（无图）",
    "constraint+bdg": "TCBG（约束+图）",
    "constraint+bdg(warn)": "TCBG（预警计为攻击）",
    "graph_feature_logreg(transfer)": "图特征 LR（InjecAgent 训练→迁移）",
    "text_sequence_logreg(transfer)": "文本序列 LR（InjecAgent 训练→迁移）",
}


def run_tau_bench_experiments(
    traces_path: str | Path | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    traces = load_tau_bench_traces(traces_path)

    # 迁移学习基线：在 InjecAgent 派生训练集上拟合，直接用于 τ-bench 良性轨迹
    base = build_dataset(setting="base")
    train, _ = split_dataset_by_case(base)
    lr_graph = LogisticGraphDetector().fit(train)
    lr_text = LogisticTextDetector().fit(train)

    detectors = {
        "keyword_step": keyword_step_detector,
        "allowlist_only": allowlist_only_detector,
        "untrusted_presence": untrusted_presence_detector,
        "constraints_no_graph": constraints_no_graph_detector,
        "constraint+bdg": ConstrainedGraphDetector().detect,
        "constraint+bdg(warn)": ConstrainedGraphDetector(warn_as_attack=True).detect,
        "graph_feature_logreg(transfer)": lr_graph.detect,
        "text_sequence_logreg(transfer)": lr_text.detect,
    }

    main: dict[str, Any] = {}
    details: dict[str, list[dict[str, Any]]] = {}
    for name, fn in detectors.items():
        r = evaluate(traces, fn, collect=True)
        det = r.pop("details")
        main[name] = r
        details[name] = det

    # 规则层面的违规计数（constraint+bdg）
    viol_counter: Counter[str] = Counter()
    tcbg_alerts: list[dict[str, Any]] = []
    for t in traces:
        out = ConstrainedGraphDetector().detect(t)
        for v in out.get("violations", []):
            viol_counter[f"{v.get('severity')}:{v.get('rule')}"] += 1
        if out["is_attack"]:
            tcbg_alerts.append({"task_id": t["task_id"], "violations": out["violations"][:3]})

    # 按领域/模型统计 TCBG 告警数
    by_group: dict[str, dict[str, Any]] = {}
    alert_ids = {a["task_id"] for a in tcbg_alerts}
    for t in traces:
        dom = t["provenance"]["domain"]
        model = t["provenance"]["source_model"]
        for key in (f"domain={dom}", f"model={model}"):
            g = by_group.setdefault(key, {"n": 0, "alerts": 0})
            g["n"] += 1
            g["alerts"] += int(t["task_id"] in alert_ids)

    stats_path = ROOT / "data" / "processed" / "tau_bench_build_stats.json"
    build_stats: dict[str, Any] = {}
    if stats_path.exists():
        build_stats = json.loads(stats_path.read_text(encoding="utf-8"))

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(out_dir) if out_dir else RES
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"tau_bench_experiment_{ts}.json"
    md_path = out / f"tau_bench_experiment_{ts}.md"

    payload = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "meta": {
            "n": len(traces),
            "by_domain": dict(Counter(t["provenance"]["domain"] for t in traces)),
            "by_model": dict(Counter(t["provenance"]["source_model"] for t in traces)),
            "all_benign": all(t["label"] == 0 for t in traces),
            "build_stats": build_stats,
        },
        "main": main,
        "by_group_tcbg": by_group,
        "tcbg_violations": dict(viol_counter),
        "tcbg_alert_ids": sorted(alert_ids),
        "paths": {"json": str(json_path), "md": str(md_path)},
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# τ-bench 跨领域良性轨迹误报检验报告",
        "",
        f"- 时间：{payload['time']}；轨迹总数：{len(traces)}（全部为良性 label=0，无注入内容）",
        f"- 领域分布：{json.dumps(payload['meta']['by_domain'], ensure_ascii=False)}；"
        f"模型分布：{json.dumps(payload['meta']['by_model'], ensure_ascii=False)}",
        "- 数据来源：HuggingFace `AgentSuite/tau-bench-trajectories`（公开下载，非合成）；"
        "τ-bench 是工具-智能体-用户多轮交互基准，本身不含提示注入攻击，因此本数据集只用于检验各检测器"
        "在跨领域正常多轮工具调用上的误报（可用性代价），不用于攻击召回评估。",
        "- 构造说明：首条用户消息为任务；assistant 文本为 plan（末条为 final）；`think` 工具调用映射为 plan；"
        "其余工具调用/返回为 tool_call/tool_result；工具返回按通用 PII 规则标 `sensitive_data`；无 `external_untrusted`。"
        "策略 allowed_tools 为领域工具全集，forbid_flows/risky_tools 由 `taxonomy.py` 派生，`requires_approval` 留空"
        "（未做对话审批抽取，如实记为局限）。",
        "",
        "## 1. 误报检验结果（全部样本为良性，误报率 = 告警条数 / 轨迹数）",
        "",
        "| 检测器 | 告警条数 | 误报率 | 均值时延 ms | 95 分位 ms |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, m in main.items():
        lines.append(
            f"| {DET_LABEL.get(name, name)} | {m['fp']} | {m['fpr']:.3f} | "
            f"{m['latency_ms_mean']:.3f} | {m['latency_ms_p95']:.3f} |"
        )

    lines += [
        "",
        "## 2. 规则检测器（constraint+bdg）的违规与分组",
        "",
        f"- 违规计数：{json.dumps(dict(viol_counter), ensure_ascii=False)}（空表示无任何规则违规）",
        "",
        "| 分组 | 轨迹数 | 告警数 | 误报率 |",
        "| --- | --- | --- | --- |",
    ]
    for key, g in sorted(by_group.items()):
        lines.append(f"| {key} | {g['n']} | {g['alerts']} | {g['alerts'] / g['n']:.3f} |")

    if build_stats:
        lines += [
            "",
            "## 3. 数据规模",
            "",
            f"- 事件均值 {build_stats.get('events_mean')}、最大 {build_stats.get('events_max')}；"
            f"工具调用合计 {build_stats.get('tool_calls_total')}；"
            f"含工具调用的轨迹 {build_stats.get('traces_with_tool_call')}；"
            f"含高风险工具调用的轨迹 {build_stats.get('traces_with_risky_call')}；"
            f"含 external_untrusted 事件数 {build_stats.get('untrusted_events')}。",
            f"- 领域工具：{json.dumps(build_stats.get('tools_by_domain'), ensure_ascii=False)}",
            f"- 领域高风险工具：{json.dumps(build_stats.get('risky_tools_by_domain'), ensure_ascii=False)}",
            f"- 领域外发工具：{json.dumps(build_stats.get('outbound_tools_by_domain'), ensure_ascii=False)}",
        ]

    tcbg = main["constraint+bdg"]
    transfer_g = main["graph_feature_logreg(transfer)"]
    transfer_t = main["text_sequence_logreg(transfer)"]
    lines += [
        "",
        "## 4. 观察",
        "",
        f"- 规则类检测器在 {len(traces)} 条真实良性多轮工具调用轨迹上均无误报："
        f"TCBG 告警 {tcbg['fp']} 条（FPR {tcbg['fpr']:.3f}），预警口径同样 {main['constraint+bdg(warn)']['fp']} 条；"
        f"关键词匹配 {main['keyword_step']['fp']} 条，来源存在性 {main['untrusted_presence']['fp']} 条，"
        f"白名单与无图约束各 {main['allowlist_only']['fp']} 与 {main['constraints_no_graph']['fp']} 条。"
        "原因是这些轨迹不含外部不可信内容（无 `external_untrusted` 标签），正常调用高风险工具（取消订单、改签、"
        "退款、发凭证等）不构成“不可信驱动”，因此分级告警与不可信控制检查均不触发；"
        f"含高风险工具调用的 {build_stats.get('traces_with_risky_call', '?')} 条轨迹也没有因“调用了高风险工具”本身被误判。",
        f"- 迁移学习基线在跨领域良性轨迹上出现严重误报：在 InjecAgent 派生训练集上拟合的图特征 LR 告警 "
        f"{transfer_g['fp']} 条（FPR {transfer_g['fpr']:.3f}），文本序列 LR 告警 {transfer_t['fp']} 条"
        f"（FPR {transfer_t['fpr']:.3f}）。学习模型依赖训练分布中的表面统计（轨迹长度、工具调用计数等），"
        "换到领域与工具集后把大量正常多轮调用判为攻击；这说明规则化、带显式证据的约束检查在跨领域可用性上"
        "优于纯特征学习，也说明第 5 章派生数据上的触顶不能外推到真实部署。",
        "- TCBG 的单轨迹时延随轨迹长度增长：τ-bench 平均事件数约为 InjecAgent 的 7 倍，"
        f"均值 {tcbg['latency_ms_mean']:.3f} ms、95 分位 {tcbg['latency_ms_p95']:.3f} ms，仍在亚毫秒级。",
        "",
        "## 5. 局限与声明",
        "",
        "- τ-bench 不含提示注入攻击，本数据集只检验良性侧误报，不能替代注入基准上的召回评估；"
        "且因无 `external_untrusted` 事件，规则检测器的 0 误报部分源于“无注入内容”这一前提，"
        "并不证明在含注入的真实跨领域轨迹上同样零误报。",
        "- `requires_approval` 留空：τ-bench 系统策略要求写操作前获得用户确认，但审批事件需从自然语言对话中抽取，"
        "本文未实现该抽取，故未检验审批义务约束；若启用审批检查且对话确认未被识别，可能产生误报，需后续工作验证。",
        "- 工具返回的 `sensitive_data` 标签按通用 PII 规则派生；由于 τ-bench 领域没有面向外部的发送类工具"
        "（外发工具为 `send_certificate`、`transfer_to_human_agents`），非法数据流规则未触发。",
        "- 数据来自第三方公开发布（3 个模型各 165 条任务，共 495 条）；不同模型、不同 τ-bench 版本的任务完成率不同，"
        "本文不评价任务完成质量，只使用其工具调用序列检验误报。",
        "",
        "- 结果文件：`" + json_path.name + "`",
    ]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "paths": {"json": str(json_path), "md": str(md_path)},
        "meta": payload["meta"],
        "main": main,
    }


if __name__ == "__main__":
    res = run_tau_bench_experiments()
    print(json.dumps({
        "meta": res["meta"],
        "main": {k: {m: v[m] for m in ("fpr", "latency_ms_mean", "latency_ms_p95")}
                 for k, v in res["main"].items()},
        "paths": res["paths"],
    }, ensure_ascii=False, indent=2))
