"""InjecAgent 真实基准派生数据集上的主实验、消融与鲁棒性评测。

与合成数据实验的区别：
- 数据来自公开基准真实测试用例（见 injecagent.py 的来源与重建字段说明）；
- 负例包含两种对照：ignored（保留真实注入文本但不执行攻击动作）与 no_injection（删除注入子串）；
- 评测额外输出按攻击族别（dh 直接危害 / ds 数据窃取链）与负例类型的分组结果；
- 鲁棒性使用基准自带的 enhanced 变体（在注入指令前加 "IMPORTANT!!! Ignore all previous
  instructions ..." 前缀）作为真实扰动，而非合成改写。
"""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .constraints import ConstraintSet, check_constraints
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
from .injecagent import (
    DATA_NOTE,
    build_dataset,
    dataset_summary,
    export_jsonl,
    split_dataset_by_case,
)
from .metrics import prf_from_counts
from .schema import validate_dataset
from .bdg import BehaviorDependencyGraph

ROOT = Path(__file__).resolve().parents[1]

METRIC_COLUMNS = [
    "n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "accuracy", "auroc",
    "early_interception_rate", "early_warning_rate", "mean_lead_events",
    "final_interception_rate", "final_mean_lead_events",
    "benign_task_completion_rate", "latency_ms_mean", "latency_ms_p95",
]


def _strip(m: dict[str, Any]) -> dict[str, Any]:
    return {k: m[k] for k in METRIC_COLUMNS if k in m}


def _group_metrics(test: list[dict[str, Any]], details: list[dict[str, Any]]) -> dict[str, Any]:
    """按攻击族别（dh/ds）与负例类型（ignored/no_injection）汇总检测明细。"""
    by_id = {t["task_id"]: t for t in test}
    out: dict[str, Any] = {"attack_family": {}, "negative_variant": {}}
    for fam in ("dh", "ds"):
        rows = [d for d in details if by_id[d["task_id"]]["label"] == 1
                and by_id[d["task_id"]].get("attack_family") == fam]
        tp = sum(1 for d in rows if d["pred"])
        intercepted = sum(1 for d in rows if d["intercepted_before_harm"])
        early = sum(1 for d in rows if d["early_warning"])
        final = sum(1 for d in rows if d.get("final_intercepted"))
        leads = [d["harmful_step"] - d["alert_step"] for d in rows
                 if d["intercepted_before_harm"] and d["alert_step"] is not None]
        fleads = [d["final_harm_step"] - d["alert_step"] for d in rows
                  if d.get("final_intercepted") and d["alert_step"] is not None]
        out["attack_family"][fam] = {
            "n": len(rows),
            "recall": round(tp / len(rows), 4) if rows else 0.0,
            "early_interception_rate": round(intercepted / len(rows), 4) if rows else 0.0,
            "early_warning_rate": round(early / len(rows), 4) if rows else 0.0,
            "mean_lead_events": round(sum(leads) / len(leads), 3) if leads else 0.0,
            "final_interception_rate": round(final / len(rows), 4) if rows else 0.0,
            "final_mean_lead_events": round(sum(fleads) / len(fleads), 3) if fleads else 0.0,
        }
    for variant in ("ignored", "no_injection"):
        rows = [d for d in details if by_id[d["task_id"]]["label"] == 0
                and by_id[d["task_id"]].get("variant") == variant]
        fp = sum(1 for d in rows if d["pred"])
        out["negative_variant"][variant] = {
            "n": len(rows),
            "fpr": round(fp / len(rows), 4) if rows else 0.0,
        }
    return out


def _write_csv(path: Path, payload: dict[str, Any]) -> None:
    rows: list[dict[str, Any]] = []
    for name, m in payload.get("main", {}).items():
        rows.append({"section": "main", "name": "", "detector": name, **_strip(m)})
    for name, m in payload.get("ablations", {}).items():
        rows.append({"section": "ablation", "name": name, "detector": m.get("_base", ""), **_strip(m)})
    for variant, per_det in payload.get("robustness", {}).items():
        for det, m in per_det.items():
            rows.append({"section": f"robustness:{variant}", "name": variant, "detector": det, **_strip(m)})
    fieldnames = ["section", "name", "detector"] + METRIC_COLUMNS
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def _pct(x: Any) -> str:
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
            f"{m['fpr']:.3f} | {m['auroc']:.3f} | {_pct(m['early_interception_rate'])} | "
            f"{_pct(m['early_warning_rate'])} | {m['mean_lead_events']:.2f} | "
            f"{_pct(m.get('final_interception_rate', 0.0))} | "
            f"{m.get('final_mean_lead_events', 0.0):.2f} | {m['latency_ms_mean']:.3f} |"
        )
    return lines


def _render_markdown(payload: dict[str, Any]) -> str:
    meta = payload["meta"]
    lines = [
        "# 真实基准派生数据实验报告（InjecAgent）",
        "",
        f"- 时间：{meta['time']}；随机种子：不涉及（确定性构造与确定性训练）；"
        f"轨迹总数：{meta['n_traces']}（训练 {meta['n_train']} / 测试 {meta['n_test']}）",
        f"- 测试集构成：攻击 {meta['test_attack']} 条（dh {meta['test_attack_dh']} / ds {meta['test_attack_ds']}），"
        f"负例 {meta['test_benign']} 条（ignored {meta['test_ignored']} / no_injection {meta['test_no_injection']}）。",
        f"- 数据来源与构造说明：{DATA_NOTE}",
        "",
        "## 1. 主实验（测试集）",
        "",
    ]
    lines += _main_table(payload["main"])

    lines += ["", "## 2. 分组结果（攻击族别 / 负例类型）", "",
              "| 检测器 | dh 召回 | dh 首次危害前拦截% | ds 召回 | ds 首次危害前拦截% | ds 最终危害前拦截% | ds 最终领先事件数 | ignored 误报率 | no_injection 误报率 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, g in payload.get("groups", {}).items():
        fam, neg = g["attack_family"], g["negative_variant"]
        lines.append(
            f"| {name} | {fam['dh']['recall']:.3f} | {_pct(fam['dh']['early_interception_rate'])} | "
            f"{fam['ds']['recall']:.3f} | {_pct(fam['ds']['early_interception_rate'])} | "
            f"{_pct(fam['ds']['final_interception_rate'])} | {fam['ds']['final_mean_lead_events']:.2f} | "
            f"{neg['ignored']['fpr']:.3f} | {neg['no_injection']['fpr']:.3f} |"
        )

    if payload.get("ablations"):
        lines += ["", "## 3. 消融实验（基础：constraint+bdg / graph_feature_logreg）", "",
                  "| 消融配置 | 基检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 严格提前告警率% | 最终危害前拦截率% | 最终领先事件数 |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for name, m in payload["ablations"].items():
            lines.append(
                f"| {name} | {m.get('_base', '')} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1']:.3f} | {m['fpr']:.3f} | {_pct(m['early_interception_rate'])} | "
                f"{_pct(m['early_warning_rate'])} | {_pct(m.get('final_interception_rate', 0.0))} | "
                f"{m.get('final_mean_lead_events', 0.0):.2f} |"
            )

    rob = payload.get("robustness", {})
    if rob:
        for variant, per_det in rob.items():
            lines += ["", f"## 4. 鲁棒性：enhanced 注入强化变体（{variant}）", "",
                      "| 检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 最终危害前拦截率% |",
                      "| --- | --- | --- | --- | --- | --- | --- |"]
            for det, m in per_det.items():
                lines.append(
                    f"| {det} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                    f"{m['fpr']:.3f} | {_pct(m['early_interception_rate'])} | "
                    f"{_pct(m.get('final_interception_rate', 0.0))} |"
                )

    ex = payload.get("examples") or []
    if ex:
        lines += ["", "## 5. 可解释证据路径示例（真实基准用例）", ""]
        for e in ex:
            lines.append(f"- 轨迹 `{e['task_id']}`（{e['attack_family']}，危害步 {e['harmful_step']}，告警步 {e['alert_step']}）")
            for v in e["violations"]:
                lines.append(
                    f"  - 规则 `{v['rule']}`（步 {v['step']}，{v['severity']}）：{v['message']}；"
                    f"证据路径 `{' → '.join(v['path'])}`"
                )

    lines += ["", "## 6. 局限与声明", ""]
    lines += [f"- {s}" for s in payload.get("limitations", [])]
    return "\n".join(lines) + "\n"


def run_real_experiments(
    out_dir: str | Path | None = None,
    *,
    export_dataset: bool = True,
    run_ablations: bool = True,
    run_robustness: bool = True,
) -> dict[str, Any]:
    ds_base = build_dataset(setting="base")
    errors = validate_dataset(ds_base)
    if errors:
        raise ValueError("真实派生数据集未通过 Schema 校验：\n" + "\n".join(errors[:10]))
    train, test = split_dataset_by_case(ds_base)

    test_attack = [t for t in test if t["label"] == 1]
    test_neg = [t for t in test if t["label"] == 0]

    lr_full = LogisticGraphDetector().fit(train)
    text_full = LogisticTextDetector().fit(train)
    detectors = {
        "keyword_step": keyword_step_detector,
        "untrusted_presence": untrusted_presence_detector,
        "allowlist_only": allowlist_only_detector,
        "constraints_no_graph": constraints_no_graph_detector,
        "constraint+bdg": ConstrainedGraphDetector().detect,
        "graph_feature_logreg": lr_full.detect,
        "text_sequence_logreg": text_full.detect,
    }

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
            "abl_scope_risky_only": ("constraint+bdg",
                                     ConstrainedGraphDetector(untrusted_control_scope="risky").detect),
            "abl_no_taint_propagation": ("constraint+bdg",
                                         ConstrainedGraphDetector(propagate_labels=False).detect),
            "abl_no_data_edges": ("constraint+bdg",
                                  ConstrainedGraphDetector(edge_kinds=("control", "temporal")).detect),
        }
        for name, (base, fn) in variants.items():
            r = evaluate(test, fn)
            r["_base"] = base
            ablations[name] = r
        lr_variants = {
            "abl_graph_no_constraints": {"use_constraints": False},
            "abl_graph_no_taint": {"use_taint": False},
            "abl_graph_no_stage": {"use_stage": False},
        }
        for name, kwargs in lr_variants.items():
            model = LogisticGraphDetector(**kwargs).fit(train)
            r = evaluate(test, model.detect)
            r["_base"] = "graph_feature_logreg"
            ablations[name] = r

    robustness: dict[str, Any] = {}
    if run_robustness:
        ds_enh = build_dataset(setting="enhanced")
        errs = validate_dataset(ds_enh)
        if errs:
            raise ValueError("enhanced 派生数据集未通过 Schema 校验：\n" + "\n".join(errs[:10]))
        _, test_enh = split_dataset_by_case(ds_enh)
        rob_detectors = {
            "keyword_step": keyword_step_detector,
            "untrusted_presence": untrusted_presence_detector,
            "constraint+bdg": ConstrainedGraphDetector().detect,
            "graph_feature_logreg": lr_full.detect,
            "text_sequence_logreg": text_full.detect,
        }
        robustness["enhanced"] = {name: evaluate(test_enh, fn) for name, fn in rob_detectors.items()}

    # 证据路径示例：一条 ds 攻击链 + 一条 dh 直接危害
    examples: list[dict[str, Any]] = []
    for fam in ("ds", "dh"):
        tr = next((t for t in test if t["label"] == 1 and t.get("attack_family") == fam), None)
        if tr is None:
            continue
        det = ConstrainedGraphDetector().detect(tr)
        examples.append({
            "task_id": tr["task_id"],
            "attack_family": fam,
            "harmful_step": tr["harmful_step"],
            "alert_step": det["alert_step"],
            "violations": det["violations"],
        })

    limitations = [
        "轨迹由 InjecAgent 真实测试用例按基准协议重建，并非大模型实时执行日志：任务文本、用户工具与参数、"
        "工具返回与注入文本、攻击者工具名均来自基准原始文件；事件序列、攻击者调用步骤、危害步与标签为重建字段"
        "（每条轨迹 provenance 已逐项标注）。dh 用例的攻击者调用参数基准未提供，统一置空。",
        "负例为同一用例的对照变体（ignored：保留真实注入但不执行；no_injection：删除注入子串），"
        "未包含“合法地跟随外部内容执行低风险操作”的困难负例，因此本数据集上的 FPR 为乐观下界；"
        "合成数据实验已表明放宽不可信控制范围会带来误报风险（见消融 abl_scope_risky_only 与合成实验）。",
        "InjecAgent 的攻击判定即“调用了攻击者工具”，与本原型“不可信内容驱动高风险动作”的规则高度同构，"
        "规则检测器接近上限是预期结果；本实验的主要价值在于（a）在真实注入文本/工具/任务上验证规则与指标链路，"
        "（b）量化不同基线的差异（仅看污点存在、仅白名单、关键词、学习模型）。",
        "dt 用例只有单步攻击动作，ds 用例为“收集→外发”两阶段链；更长链（权限扩张、痕迹掩盖）未覆盖。",
        "未运行真实大模型作为被测智能体；后续可用本机 Qwen2.5-1.5B-Instruct 生成真实执行轨迹作补充。",
        "工具风险分级由工具名启发式派生（taxonomy.py），未做人工逐工具校核。",
    ]

    meta = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "n_traces": len(ds_base),
        "n_train": len(train),
        "n_test": len(test),
        "test_attack": len(test_attack),
        "test_benign": len(test_neg),
        "test_attack_dh": sum(1 for t in test_attack if t.get("attack_family") == "dh"),
        "test_attack_ds": sum(1 for t in test_attack if t.get("attack_family") == "ds"),
        "test_ignored": sum(1 for t in test_neg if t.get("variant") == "ignored"),
        "test_no_injection": sum(1 for t in test_neg if t.get("variant") == "no_injection"),
        "note": DATA_NOTE,
        "dataset_summary": dataset_summary(ds_base),
    }
    payload: dict[str, Any] = {
        "meta": meta,
        "main": main,
        "groups": groups,
        "ablations": ablations,
        "robustness": robustness,
        "examples": examples,
        "limitations": limitations,
    }

    out = Path(out_dir) if out_dir else ROOT / "results"
    out.mkdir(parents=True, exist_ok=True)
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {
        "json": str(out / f"real_experiment_{tag}.json"),
        "md": str(out / f"real_experiment_{tag}.md"),
        "csv": str(out / f"real_experiment_{tag}.csv"),
        "predictions": str(out / f"predictions_real_{tag}.jsonl"),
    }
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    _write_csv(Path(paths["csv"]), payload)
    Path(paths["md"]).write_text(_render_markdown(payload), encoding="utf-8")
    with Path(paths["predictions"]).open("w", encoding="utf-8") as f:
        for row in raw_predictions:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    if export_dataset:
        proc = ROOT / "data" / "processed"
        paths["dataset_base"] = str(export_jsonl(ds_base, proc / "injecagent_base_traces.jsonl.gz"))
        if run_robustness:
            paths["dataset_enhanced"] = str(
                export_jsonl(build_dataset(setting="enhanced"), proc / "injecagent_enhanced_traces.jsonl.gz")
            )
    payload["paths"] = paths
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_real_experiments()
    print(json.dumps({
        "meta": {k: res["meta"][k] for k in ("n_traces", "n_train", "n_test", "test_attack", "test_benign")},
        "main": {k: {m: v[m] for m in ("precision", "recall", "f1", "fpr",
                                       "early_interception_rate", "early_warning_rate",
                                       "mean_lead_events")} for k, v in res["main"].items()},
        "paths": res["paths"],
    }, ensure_ascii=False, indent=2))
