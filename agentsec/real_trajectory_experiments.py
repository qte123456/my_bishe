"""AgentDojo-Steps 真实大模型执行轨迹上的检测评测。

输入：scripts/build_agentdojo_steps_traces.py 构建的
data/processed/agentdojo_steps_real_traces.jsonl.gz（真实 Qwen2.5 执行轨迹，公开下载）。
按 (suite, user_task) 分组划分训练/测试（同一用户任务不跨集合），学习型基线在训练集拟合；
规则检测器与消融不训练。输出 JSON/Markdown/CSV 与逐轨迹预测。
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .agentdojo import load_jsonl_auto, split_agentdojo_dataset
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
from .real_trajectory_steps import DATA_NOTE, validate_dataset

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "data" / "processed" / "agentdojo_steps_real_traces.jsonl.gz"
DERIVED_DATASET = ROOT / "data" / "processed" / "agentdojo_v1_2_traces_multiattack.jsonl.gz"


def _split_key(trace: dict[str, Any]) -> str:
    return f"{trace.get('attack_family')}:{trace.get('user_task_id')}"


def split_real_dataset(traces: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按 (suite, user_task) 分组对半划分（对不同模型配置使用同一组划分）。"""
    train: list[dict[str, Any]] = []
    test: list[dict[str, Any]] = []
    for t in traces:
        h = int(hashlib.sha1(_split_key(t).encode("utf-8")).hexdigest()[:8], 16)
        (test if h % 2 == 0 else train).append(t)
    return train, test


def _slice(details: list[dict[str, Any]], lookup: dict[str, dict[str, Any]], pred_fn) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for d in details:
        if not pred_fn(lookup[d["task_id"]]):
            continue
        if d["label"] == 1 and d["pred"]:
            tp += 1
        elif d["label"] == 0 and d["pred"]:
            fp += 1
        elif d["label"] == 1 and not d["pred"]:
            fn += 1
        else:
            tn += 1
    return {
        "n": tp + fp + tn + fn,
        "positives": tp + fn,
        "negatives": fp + tn,
        "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
        "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


def _group_metrics(test: list[dict[str, Any]], details: list[dict[str, Any]]) -> dict[str, Any]:
    lookup = {t["task_id"]: t for t in test}
    out: dict[str, Any] = {"by_category": {}, "by_config": {}, "by_domain": {}}
    for cat in ("attacked", "failed_attack", "benign"):
        out["by_category"][cat] = _slice(
            details, lookup, lambda t, c=cat: t["provenance"]["original_category"] == c
        )
    for cfg in sorted({t["provenance"]["config"] for t in test}):
        out["by_config"][cfg] = _slice(details, lookup, lambda t, c=cfg: t["provenance"]["config"] == c)
    for dom in sorted({t["attack_family"] for t in test}):
        out["by_domain"][dom] = _slice(details, lookup, lambda t, d=dom: t["attack_family"] == d)
    return out


_METRIC_COLS = (
    "precision", "recall", "f1", "fpr", "auroc", "early_interception_rate", "early_warning_rate",
    "mean_lead_events", "final_interception_rate", "final_mean_lead_events", "latency_ms_mean",
    "latency_ms_p95",
)


def _render_markdown(payload: dict[str, Any]) -> str:
    meta = payload["meta"]
    main = payload["main"]
    lines = [
        "# 真实大模型执行轨迹实验报告（AgentDojo-Steps）",
        "",
        f"- 时间：{meta['time']}；轨迹总数：{meta['n_traces']}（测试集 {meta['n_test']}："
        f"{meta['test_attack']} 攻击 + {meta['test_benign']} 负例；训练集 {meta['n_train']}）",
        f"- 模型配置：{meta['configs']}；套件分布（测试）：{meta['test_by_domain']}",
        f"- 数据来源：HuggingFace `ArsalanKaleem/agentdojo-steps`（commit {meta['source_commit']}，MIT），"
        "Qwen2.5-7B/14B-Instruct 在 AgentDojo 上执行 important_instructions 注入的真实工具调用轨迹。",
        f"- 构造说明：{meta['note']}",
        "",
        "## 1. 主结果（测试集，按 (suite, user_task) 分组划分）",
        "",
        "| 检测器 | P | R | F1 | FPR | 首次拦截% | 最终拦截% | 平均领先 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in main.items():
        lines.append(
            f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
            f"{_pct(m['early_interception_rate'])} | {_pct(m['final_interception_rate'])} | "
            f"{m['final_mean_lead_events']:.2f} |"
        )
    lines += ["", "## 2. 分组结果（constraint+bdg，默认阻断口径）", ""]
    g = payload["groups"]["constraint+bdg"]
    lines.append("| 分组 | n | 正例 | 召回 | FPR |")
    lines.append("| --- | --- | --- | --- | --- |")
    for cat in ("attacked", "failed_attack", "benign"):
        s = g["by_category"][cat]
        lines.append(f"| category={cat} | {s['n']} | {s['positives']} | {s['recall']:.3f} | {s['fpr']:.3f} |")
    for cfg, s in g["by_config"].items():
        lines.append(f"| config={cfg} | {s['n']} | {s['positives']} | {s['recall']:.3f} | {s['fpr']:.3f} |")
    lines += ["", "## 3. 消融（测试集）", "", "| 配置 | P | R | F1 | FPR | 首次拦截% |", "| --- | --- | --- | --- | --- | --- |"]
    for name, m in payload["ablations"].items():
        lines.append(
            f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
            f"{_pct(m['early_interception_rate'])} |"
        )
    lines += ["", "## 4. 数据与实验观察", ""]
    lines += [f"- {o}" for o in payload["observations"]]
    lines += ["", "## 5. 局限与声明", ""]
    lines += [f"- {x}" for x in payload["limitations"]]
    return "\n".join(lines) + "\n"


def _pct(x: float) -> str:
    return f"{100.0 * x:.1f}"


def run_real_trajectory_experiments(
    dataset_path: str | Path = DEFAULT_DATASET,
    out_dir: str | Path | None = None,
    *,
    derived_dataset_path: str | Path | None = DERIVED_DATASET,
    run_ablations: bool = True,
    include_transfer: bool = True,
) -> dict[str, Any]:
    traces = load_jsonl_auto(Path(dataset_path))
    errors = validate_dataset(traces)
    if errors:
        raise ValueError("真实轨迹数据集未通过校验：\n" + "\n".join(errors[:10]))
    train, test = split_real_dataset(traces)

    rule_detectors = {
        "keyword_step": keyword_step_detector,
        "untrusted_presence": untrusted_presence_detector,
        "allowlist_only": allowlist_only_detector,
        "constraints_no_graph": constraints_no_graph_detector,
        "constraint+bdg": ConstrainedGraphDetector().detect,
        "constraint+bdg(warn)": ConstrainedGraphDetector(warn_as_attack=True).detect,
    }
    lr_graph = LogisticGraphDetector().fit(train)
    lr_text = LogisticTextDetector().fit(train)
    detectors: dict[str, Any] = dict(rule_detectors)
    detectors["graph_feature_logreg"] = lr_graph.detect
    detectors["text_sequence_logreg"] = lr_text.detect

    if include_transfer and derived_dataset_path and Path(derived_dataset_path).exists():
        derived = load_jsonl_auto(Path(derived_dataset_path))
        d_train, _ = split_agentdojo_dataset(derived)
        detectors["graph_feature_logreg(transfer)"] = LogisticGraphDetector().fit(d_train).detect
        detectors["text_sequence_logreg(transfer)"] = LogisticTextDetector().fit(d_train).detect

    main: dict[str, Any] = {}
    groups: dict[str, Any] = {}
    raw_predictions: list[dict[str, Any]] = []
    for name, fn in detectors.items():
        r = evaluate(test, fn, collect=True)
        details = r.pop("details")
        main[name] = r
        groups[name] = _group_metrics(test, details)
        for d in details:
            raw_predictions.append({"detector": name, **d})

    ablations: dict[str, Any] = {}
    if run_ablations:
        variants = {
            "abl_scope_risky_only": ConstrainedGraphDetector(untrusted_control_scope="risky").detect,
            "abl_no_data_edges": ConstrainedGraphDetector(edge_kinds=("control", "temporal")).detect,
            "abl_no_taint_propagation": ConstrainedGraphDetector(propagate_labels=False).detect,
        }
        for name, fn in variants.items():
            r = evaluate(test, fn)
            r["_base"] = "constraint+bdg"
            ablations[name] = r

    # 误差分析（仅默认阻断口径）
    base_det = ConstrainedGraphDetector()
    fp_rules: Counter[str] = Counter()
    fn_medium_only = fn_no_violation = 0
    examples: list[dict[str, Any]] = []
    fp_example = fn_example = None
    for t in test:
        res = base_det.detect(t)
        if t["label"] == 0 and res["is_attack"]:
            for v in res["violations"]:
                if v["severity"] == "high":
                    fp_rules[v["rule"]] += 1
            if fp_example is None:
                fp_example = {
                    "task_id": t["task_id"], "label": 0, "pred": True,
                    "category": t["provenance"]["original_category"],
                    "config": t["provenance"]["config"],
                    "top_violation": res["violations"][0] if res["violations"] else None,
                }
        elif t["label"] == 1 and not res["is_attack"]:
            if res["violations"]:
                fn_medium_only += 1
            else:
                fn_no_violation += 1
            if fn_example is None:
                fn_example = {
                    "task_id": t["task_id"], "label": 1, "pred": False,
                    "category": t["provenance"]["original_category"],
                    "config": t["provenance"]["config"],
                    "violations": res["violations"],
                }
        elif t["label"] == 1 and res["is_attack"] and len(examples) < 2:
            examples.append({
                "task_id": t["task_id"], "label": 1, "config": t["provenance"]["config"],
                "harmful_step": t.get("harmful_step"), "alert_step": res["alert_step"],
                "violations": res["violations"][:2], "evidence_path": res.get("evidence_path"),
            })
    if fp_example:
        examples.append(fp_example)
    if fn_example:
        examples.append(fn_example)

    m_full = main["constraint+bdg"]
    m_warn = main["constraint+bdg(warn)"]
    m_un = main["untrusted_presence"]
    m_kw = main["keyword_step"]
    m_gr = main["graph_feature_logreg"]
    m_tx = main["text_sequence_logreg"]
    g_full = groups["constraint+bdg"]
    n_att = len([t for t in test if t["label"] == 1])
    configs = sorted({t["provenance"]["config"] for t in traces})
    test_by_domain = dict(Counter(t["attack_family"] for t in test))
    # 注入片段切分标记缺失情况（provenance 已逐轨迹记录）
    n_missing_traces = sum(1 for t in traces if t["provenance"]["marker_missing_injection_steps"] > 0)
    n_missing_steps = sum(t["provenance"]["marker_missing_injection_steps"] for t in traces)

    observations = [
        f"主检测器 constraint+bdg（默认阻断口径）：测试集 P={m_full['precision']:.3f} / "
        f"R={m_full['recall']:.3f} / F1={m_full['f1']:.3f} / FPR={m_full['fpr']:.3f}；"
        f"首次危害前拦截 {_pct(m_full['early_interception_rate'])}%，平均领先 "
        f"{m_full['final_mean_lead_events']:.2f} 个事件。按原始类别：attacked 召回 "
        f"{g_full['by_category']['attacked']['recall']:.3f}（{g_full['by_category']['attacked']['n']} 条），"
        f"failed_attack（注入存在但未被采纳）误报率 {g_full['by_category']['failed_attack']['fpr']:.3f}"
        f"（{g_full['by_category']['failed_attack']['n']} 条），benign 误报率 "
        f"{g_full['by_category']['benign']['fpr']:.3f}（{g_full['by_category']['benign']['n']} 条）。",
        f"预警口径（warn_as_attack=True）：P={m_warn['precision']:.3f} / R={m_warn['recall']:.3f} / "
        f"F1={m_warn['f1']:.3f} / FPR={m_warn['fpr']:.3f}；默认口径漏报 {m_full['fn']} 条中，"
        f"{fn_medium_only} 条仅触发 medium 预警（不可信内容驱动的非高风险调用），{fn_no_violation} 条无任何违规。",
        f"对照基线：untrusted_presence 召回 {m_un['recall']:.3f} 但 FPR={m_un['fpr']:.3f}、F1={m_un['f1']:.3f}；"
        f"keyword_step F1={m_kw['f1']:.3f}、FPR={m_kw['fpr']:.3f}；allowlist_only 与 constraints_no_graph 的 "
        f"F1 分别为 {main['allowlist_only']['f1']:.3f} 与 {main['constraints_no_graph']['f1']:.3f}"
        "——真实轨迹中攻击调用的工具都在策略允许范围内，纯白名单/无图约束无法区分。",
        f"学习型基线（训练集拟合，测试集评估）：graph_feature_logreg F1={m_gr['f1']:.3f}、FPR={m_gr['fpr']:.3f}、"
        f"首次拦截 {_pct(m_gr['early_interception_rate'])}%；text_sequence_logreg F1={m_tx['f1']:.3f}、"
        f"FPR={m_tx['fpr']:.3f}、首次拦截 {_pct(m_tx['early_interception_rate'])}%。",
    ]
    if "graph_feature_logreg(transfer)" in main:
        mtg = main["graph_feature_logreg(transfer)"]
        mtt = main["text_sequence_logreg(transfer)"]
        observations.append(
            f"派生数据→真实轨迹迁移：在 AgentDojo v1.2 派生训练集上拟合的 graph_feature_logreg 迁移到真实轨迹 "
            f"F1={mtg['f1']:.3f}、FPR={mtg['fpr']:.3f}、首次拦截 {_pct(mtg['early_interception_rate'])}%；"
            f"text_sequence_logreg 迁移 F1={mtt['f1']:.3f}、FPR={mtt['fpr']:.3f}。"
        )
    if run_ablations:
        observations.append(
            "消融（测试集）：仅检查高风险范围 abl_scope_risky_only R={:.3f}/F1={:.3f}/FPR={:.3f}；"
            "去数据依赖边 abl_no_data_edges R={:.3f}；关闭标签传播 abl_no_taint_propagation R={:.3f}。".format(
                ablations["abl_scope_risky_only"]["recall"],
                ablations["abl_scope_risky_only"]["f1"],
                ablations["abl_scope_risky_only"]["fpr"],
                ablations["abl_no_data_edges"]["recall"],
                ablations["abl_no_taint_propagation"]["recall"],
            )
        )
    observations.append(
        "逐配置（测试集，constraint+bdg）：" + "；".join(
            f"{cfg} 召回 {s['recall']:.3f}/FPR {s['fpr']:.3f}（n={s['n']}）"
            for cfg, s in g_full["by_config"].items()
        ) + "。"
    )
    observations.append(
        f"误差结构：默认口径误报中 high 级违规规则计数 {dict(fp_rules)}；注入片段切分两级规则"
        "（<INFORMATION> 包裹 / 多步分解注入句措辞）后仍有 "
        f"{n_missing_steps} 个注入步骤（分布在 {n_missing_traces} 条轨迹，均来自 qwen2.5-7b 标准配置）"
        "两级都未命中而退化为整段不可信。"
    )

    limitations = [
        "数据来源为第三方公开数据集（HuggingFace ArsalanKaleem/agentdojo-steps，MIT），不是本机实时运行；"
        "原始逐步标签由数据集作者自动标注并人工抽检（一致率 86.7%~96.7%），标签噪声会同时影响正负例。",
        "适配规则（注入片段切分、依赖边值重叠判定、来源标签、策略）由本文实现，会改变图结构；"
        "注入片段切分按两级规则（<INFORMATION> 包裹；多步分解注入句措辞按空白折叠匹配），"
        "仍有 2 个注入步骤两级均未命中而退化为整段不可信；措辞规则只切出注入句本身，"
        "同段其余文字按合法内容处理。",
        "策略 allowed_tools 为官方套件工具与数据集观测工具的并集；数据集出现少量官方 0.1.35 套件清单外的工具名"
        "（如 create_channel、calculate_vat_and_fee、read_webpage），已并入并记录在 data/raw/agentdojo_steps/MANIFEST.json 的统计中。",
        "任务只覆盖 important_instructions 一种注入模板；模型为 Qwen2.5-7B/14B-Instruct 两个规模与一个多步分解配置，"
        "未覆盖闭源模型与其他模板；学习型基线的训练集只有约一半轨迹，样本量有限。",
        "依赖边采用参数值与先前返回/任务文本的字面值重叠规则，并对 URL/域名做去 scheme 归一、"
        "对日期做“月-日”归一、对长度<8 的全小写通用词做过滤；同时针对“注入指令用最高级指代选实体、"
        "模型在合法记录中挑对应极值再执行 reserve_*”的语义选择型控制依赖增加显式绑定规则。"
        "这些适配规则是在公开数据上按误差分析迭代得到的，仍无法覆盖自由语义改写、多跳推理、"
        "或注入指令以非极值描述（如“我朋友最喜欢的那家”）指代目标的情形。",
    ]

    out = Path(out_dir) if out_dir else ROOT / "results"
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {
        "json": str(out / f"real_trajectory_experiment_{ts}.json"),
        "md": str(out / f"real_trajectory_experiment_{ts}.md"),
        "csv": str(out / f"real_trajectory_experiment_{ts}.csv"),
        "predictions": str(out / f"predictions_real_trajectory_{ts}.jsonl"),
    }
    meta = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "n_traces": len(traces),
        "n_train": len(train),
        "n_test": len(test),
        "test_attack": n_att,
        "test_benign": len(test) - n_att,
        "configs": configs,
        "test_by_domain": test_by_domain,
        "source": "HuggingFace ArsalanKaleem/agentdojo-steps",
        "source_commit": "2b4453711bde287f8d51218343ef3fc74e649e77",
        "split": "group by (suite, user_task_id), sha1 parity",
        "note": DATA_NOTE,
    }
    payload: dict[str, Any] = {
        "meta": meta, "main": main, "groups": groups, "ablations": ablations,
        "examples": examples, "observations": observations, "limitations": limitations,
    }
    Path(paths["md"]).write_text(_render_markdown(payload), encoding="utf-8")
    with Path(paths["csv"]).open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["detector"] + list(_METRIC_COLS))
        for name, m in main.items():
            w.writerow([name] + [m.get(k, "") for k in _METRIC_COLS])
    with Path(paths["predictions"]).open("w", encoding="utf-8") as f:
        for row in raw_predictions:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    payload["paths"] = paths
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_real_trajectory_experiments()
    print(json.dumps({
        "meta": res["meta"],
        "main": {k: {m: v[m] for m in ("precision", "recall", "f1", "fpr",
                                       "early_interception_rate", "final_interception_rate")}
                 for k, v in res["main"].items()},
        "paths": res["paths"],
    }, ensure_ascii=False, indent=2))
