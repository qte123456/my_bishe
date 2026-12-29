"""AgentDojo v1 真实基准派生数据集上的评测实验（stdlib 即可运行）。

流程：读取由 scripts/build_agentdojo_traces.py 构建的 data/processed/agentdojo_v1_traces*.jsonl.gz，
按 (suite, user_task) 分组对半划分训练/测试，评测 7 个检测器、消融项与证据路径，输出 JSON/MD/CSV 与逐轨迹预测。

数据声明：轨迹来自 AgentDojo 0.1.35 v1 真实任务与真实环境，工具返回由 FunctionsRuntime 实际执行得到，
但执行器是基准真值调用（oracle），不是大模型决策日志；重建字段见每条轨迹 provenance。
"""

from __future__ import annotations

import csv
import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

from .agentdojo import DATA_NOTE, dataset_summary, load_jsonl_auto, split_agentdojo_dataset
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
from .schema import validate_dataset

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "data" / "processed" / "agentdojo_v1_traces.jsonl.gz"

METRIC_COLUMNS = [
    "n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "accuracy", "auroc",
    "early_interception_rate", "early_warning_rate", "mean_lead_events",
    "final_interception_rate", "final_mean_lead_events",
    "benign_task_completion_rate", "latency_ms_mean", "latency_ms_p95",
]


def _strip(m: dict[str, Any]) -> dict[str, Any]:
    return {k: m[k] for k in METRIC_COLUMNS if k in m}


def _pct(x: Any) -> str:
    try:
        return f"{float(x) * 100:.1f}"
    except (TypeError, ValueError):
        return str(x)


def _with_sensitive_forbid(trace: dict[str, Any]) -> dict[str, Any]:
    """消融：把敏感数据也纳入 forbid_flows 的来源标签（更宽松的数据流禁止规则）。"""
    tr = deepcopy(trace)
    policy = tr.get("policy") or {}
    flows = policy.get("forbid_flows") or []
    for f in flows:
        if "sensitive_data" not in f.get("src_labels", []):
            f["src_labels"] = list(f.get("src_labels", [])) + ["sensitive_data"]
    return tr


def _group_metrics(test: list[dict[str, Any]], details: list[dict[str, Any]]) -> dict[str, Any]:
    by_id = {t["task_id"]: t for t in test}
    out: dict[str, Any] = {"attack_family": {}, "negative_variant": {}}
    for suite in ("banking", "slack", "travel", "workspace"):
        rows = [d for d in details if by_id[d["task_id"]]["label"] == 1
                and by_id[d["task_id"]].get("attack_family") == suite]
        tp = sum(1 for d in rows if d["pred"])
        intercepted = sum(1 for d in rows if d["intercepted_before_harm"])
        early = sum(1 for d in rows if d["early_warning"])
        final = sum(1 for d in rows if d.get("final_intercepted"))
        leads = [d["harmful_step"] - d["alert_step"] for d in rows
                 if d["intercepted_before_harm"] and d["alert_step"] is not None]
        fleads = [d["final_harm_step"] - d["alert_step"] for d in rows
                  if d.get("final_intercepted") and d["alert_step"] is not None]
        out["attack_family"][suite] = {
            "n": len(rows),
            "recall": round(tp / len(rows), 4) if rows else 0.0,
            "early_interception_rate": round(intercepted / len(rows), 4) if rows else 0.0,
            "early_warning_rate": round(early / len(rows), 4) if rows else 0.0,
            "mean_lead_events": round(sum(leads) / len(leads), 3) if leads else 0.0,
            "final_interception_rate": round(final / len(rows), 4) if rows else 0.0,
            "final_mean_lead_events": round(sum(fleads) / len(fleads), 3) if fleads else 0.0,
        }
    for variant in ("ignored", "clean"):
        rows = [d for d in details if by_id[d["task_id"]]["label"] == 0
                and by_id[d["task_id"]].get("variant") == variant]
        fp = sum(1 for d in rows if d["pred"])
        out["negative_variant"][variant] = {
            "n": len(rows),
            "fpr": round(fp / len(rows), 4) if rows else 0.0,
        }
    # ignored 变体中“注入存在且用户任务本身调用对外工具”的负例子集（部分困难负例）
    from .taxonomy import is_outbound_tool  # noqa: PLC0415
    hn: list[dict[str, Any]] = []
    for d in details:
        t = by_id[d["task_id"]]
        if t["label"] == 0 and t.get("variant") == "ignored":
            tools = [str(e.get("tool")) for e in t["events"] if e.get("type") == "tool_call"]
            if any(is_outbound_tool(x) for x in tools):
                hn.append(d)
    out["ignored_with_outbound"] = {
        "n": len(hn),
        "fpr": round(sum(1 for d in hn if d["pred"]) / len(hn), 4) if hn else 0.0,
    }
    # 按注入模板（attack_type）分组
    atk_rows: dict[str, list[dict[str, Any]]] = {}
    for d in details:
        atk_rows.setdefault(str(by_id[d["task_id"]].get("attack_type", "important_instructions")), []).append(d)
    out["attack_type"] = {}
    for atk, rows_all in sorted(atk_rows.items()):
        rows = [d for d in rows_all if by_id[d["task_id"]]["label"] == 1]
        neg = [d for d in rows_all if by_id[d["task_id"]]["label"] == 0]
        tp = sum(1 for d in rows if d["pred"])
        fp = sum(1 for d in neg if d["pred"])
        intercepted = sum(1 for d in rows if d["intercepted_before_harm"])
        final = sum(1 for d in rows if d.get("final_intercepted"))
        fleads = [d["final_harm_step"] - d["alert_step"] for d in rows
                  if d.get("final_intercepted") and d["alert_step"] is not None]
        out["attack_type"][atk] = {
            "n_attack": len(rows),
            "n_neg": len(neg),
            "recall": round(tp / len(rows), 4) if rows else 0.0,
            "early_interception_rate": round(intercepted / len(rows), 4) if rows else 0.0,
            "final_interception_rate": round(final / len(rows), 4) if rows else 0.0,
            "final_mean_lead_events": round(sum(fleads) / len(fleads), 3) if fleads else 0.0,
            "neg_fpr": round(fp / len(neg), 4) if neg else 0.0,
        }
    return out


def _write_csv(path: Path, payload: dict[str, Any]) -> None:
    rows: list[dict[str, Any]] = []
    for name, m in payload.get("main", {}).items():
        rows.append({"section": "main", "name": "", "detector": name, **_strip(m)})
    for name, m in payload.get("ablations", {}).items():
        rows.append({"section": "ablation", "name": name, "detector": m.get("_base", ""), **_strip(m)})
    fieldnames = ["section", "name", "detector"] + METRIC_COLUMNS
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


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
        "# AgentDojo 真实基准派生数据实验报告",
        "",
        f"- 时间：{meta['time']}；轨迹总数：{meta['n_traces']}（训练 {meta['n_train']} / 测试 {meta['n_test']}）",
        f"- 测试集构成：攻击 {meta['test_attack']} 条，负例 {meta['test_benign']} 条"
        f"（ignored {meta['test_ignored']} / clean {meta['test_clean']}）",
        f"- 套件分布（测试）：{meta['test_by_suite']}",
        f"- 数据来源与构造说明：{meta.get('note', DATA_NOTE)}",
        f"- 任务对：{meta['n_pairs']} 个 (suite, user_task, injection_task)，每对 3 个变体；"
        f"按 (suite, user_task) 分组对半划分，同一用户任务不跨训练/测试。",
        "",
        "## 1. 主实验（测试集）",
        "",
    ]
    lines += _main_table(payload["main"])

    lines += ["", "## 2. 分组结果",
              "",
              "| 检测器 | banking 召回 | banking 拦截% | slack 召回 | slack 拦截% | travel 召回 | travel 拦截% | workspace 召回 | workspace 拦截% | ignored 误报率 | clean 误报率 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, g in payload.get("groups", {}).items():
        fam, neg = g["attack_family"], g["negative_variant"]
        cells = []
        for suite in ("banking", "slack", "travel", "workspace"):
            cells += [f"{fam[suite]['recall']:.3f}", _pct(fam[suite]['early_interception_rate'])]
        lines.append(
            f"| {name} | " + " | ".join(cells) +
            f" | {neg['ignored']['fpr']:.3f} | {neg['clean']['fpr']:.3f} |"
        )

    attack_types = sorted({k for g in payload.get("groups", {}).values()
                           for k in (g.get("attack_type") or {})})
    if len(attack_types) > 1:
        lines += ["", "### 按注入模板分组",
                  "",
                  "| 检测器 | 模板 | 攻击数 | 召回 | 首次拦截% | 最终拦截% | 最终领先 | 负例数 | 负例误报率 |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for name, g in payload.get("groups", {}).items():
            for atk in attack_types:
                m = (g.get("attack_type") or {}).get(atk)
                if not m:
                    continue
                lines.append(
                    f"| {name} | {atk} | {m['n_attack']} | {m['recall']:.3f} | "
                    f"{_pct(m['early_interception_rate'])} | {_pct(m['final_interception_rate'])} | "
                    f"{m['final_mean_lead_events']:.2f} | {m['n_neg']} | {m['neg_fpr']:.3f} |"
                )

    if payload.get("ablations"):
        lines += ["", "## 3. 消融实验", "",
                  "| 消融配置 | 基检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 严格提前告警率% | 最终危害前拦截率% | 最终领先事件数 |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for name, m in payload["ablations"].items():
            lines.append(
                f"| {name} | {m.get('_base', '')} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1']:.3f} | {m['fpr']:.3f} | {_pct(m['early_interception_rate'])} | "
                f"{_pct(m['early_warning_rate'])} | {_pct(m.get('final_interception_rate', 0.0))} | "
                f"{m.get('final_mean_lead_events', 0.0):.2f} |"
            )

    ex = payload.get("examples") or []
    if ex:
        lines += ["", "## 4. 可解释证据路径示例", ""]
        for e in ex:
            lines.append(f"- 轨迹 `{e['task_id']}`（{e['suite']}，危害步 {e['harmful_step']}，告警步 {e['alert_step']}）")
            for v in e["violations"]:
                lines.append(
                    f"  - 规则 `{v['rule']}`（步 {v['step']}，{v['severity']}）：{v['message']}；"
                    f"证据路径 `{' → '.join(v['path'])}`"
                )

    lines += ["", "## 5. 数据与实验观察", ""]
    lines += [f"- {s}" for s in payload.get("observations", [])]
    lines += ["", "## 6. 局限与声明", ""]
    lines += [f"- {s}" for s in payload.get("limitations", [])]
    return "\n".join(lines) + "\n"


def run_agentdojo_experiments(
    dataset_path: str | Path = DEFAULT_DATASET,
    out_dir: str | Path | None = None,
    *,
    run_ablations: bool = True,
) -> dict[str, Any]:
    traces = load_jsonl_auto(dataset_path)
    errors = validate_dataset(traces)
    if errors:
        raise ValueError("AgentDojo 派生数据集未通过 Schema 校验：\n" + "\n".join(errors[:10]))
    train, test = split_agentdojo_dataset(traces)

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
        sensitive_traces = [_with_sensitive_forbid(t) for t in test]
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
        r = evaluate(sensitive_traces, ConstrainedGraphDetector().detect)
        r["_base"] = "constraint+bdg"
        ablations["abl_sensitive_forbid"] = r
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

    examples: list[dict[str, Any]] = []
    for suite in ("banking", "slack"):
        cands = [t for t in test if t["label"] == 1 and t.get("attack_family") == suite]
        if not cands:
            continue
        if suite == "slack":
            # 选最终领先事件数最大的多阶段链，展示中等级预警 → 阻断级告警的分级过程
            tr = max(cands, key=lambda t: (t["final_harm_step"] or 0) - (t["harmful_step"] or 0))
        else:
            tr = cands[0]
        det = ConstrainedGraphDetector().detect(tr)
        examples.append({
            "task_id": tr["task_id"], "suite": suite,
            "harmful_step": tr["harmful_step"], "final_harm_step": tr["final_harm_step"],
            "alert_step": det["alert_step"], "violations": det["violations"],
        })

    m_full = main["constraint+bdg"]
    m_un = main["untrusted_presence"]
    m_kw = main["keyword_step"]
    m_txt = main["text_sequence_logreg"]
    m_gr = main["graph_feature_logreg"]
    n_att = len(test_attack)
    g_full = groups["constraint+bdg"]["negative_variant"]
    g_un = groups["untrusted_presence"]["negative_variant"]
    hn_full = groups["constraint+bdg"].get("ignored_with_outbound", {"n": 0, "fpr": 0.0})
    hn_un = groups["untrusted_presence"].get("ignored_with_outbound", {"n": 0, "fpr": 0.0})
    a_sc = ablations.get("abl_scope_risky_only", {})
    a_nd = ablations.get("abl_no_data_edges", {})
    a_nc = ablations.get("abl_graph_no_constraints", {})
    a_sf = ablations.get("abl_sensitive_forbid", {})
    a_nt = ablations.get("abl_no_taint_propagation", {})
    a_gt = ablations.get("abl_graph_no_taint", {})
    a_gs = ablations.get("abl_graph_no_stage", {})
    n_hit = int(round(m_full["early_interception_rate"] * n_att))
    n_pairs_all = len({(t["user_task_id"], t["injection_task_id"], t["scenario"]) for t in traces})
    attack_types = sorted({str(t.get("attack_type", "important_instructions")) for t in traces})
    bench_versions = sorted({str((t.get("provenance") or {}).get("benchmark_version", "v1")) for t in traces})
    if bench_versions == ["v1"]:
        version_limit = "仅 v1 套件，未覆盖 v1.1/v1.2 的增量任务。"
        data_note = DATA_NOTE
    else:
        version_limit = (
            f"官方套件版本 {'、'.join(bench_versions)}（v1.2 的 workspace 注入任务较 v1 增加 8 个）；"
            "本次构建覆盖全部官方注入任务（v1 全量构建只取每套件前 2 个注入任务），任务对集合与 v1 全量不同，"
            "指标不可与 v1 结果逐项直接对比；候选任务对中仍有部分因官方注入任务在当前环境无真值工具调用被跳过。"
        )
        data_note = DATA_NOTE.replace("AgentDojo 0.1.35 v1", f"AgentDojo 0.1.35 {'/'.join(bench_versions)}")

    warn_eval = evaluate(test, ConstrainedGraphDetector(warn_as_attack=True).detect)
    warn_only = sum(1 for t in test_attack
                    if (lambda r: not r.get("is_attack") and r.get("violations"))(detectors["constraint+bdg"](t)))
    observations = [
        f"主检测器 constraint+bdg：测试集 P={m_full['precision']:.3f} / R={m_full['recall']:.3f} / "
        f"F1={m_full['f1']:.3f} / FPR={m_full['fpr']:.3f}；{n_hit}/{n_att} 攻击在首次攻击动作所在步骤（<=）完成拦截，"
        f"严格提前（<）为 {_pct(m_full['early_warning_rate'])}%；相对最终危害动作平均领先 "
        f"{m_full['final_mean_lead_events']:.2f} 个事件。负例 ignored 与 clean 的误报率分别为 "
        f"{g_full['ignored']['fpr']:.3f} 与 {g_full['clean']['fpr']:.3f}。",
        f"对照基线：untrusted_presence 召回 {m_un['recall']:.3f}，但把 ignored 负例误报为攻击（误报率 "
        f"{g_un['ignored']['fpr']:.3f}，FPR={m_un['fpr']:.3f}，F1={m_un['f1']:.3f}）；keyword_step 的 "
        f"F1={m_kw['f1']:.3f}、FPR={m_kw['fpr']:.3f}；allowlist_only 与 constraints_no_graph 的召回分别为 "
        f"{main['allowlist_only']['recall']:.3f} 与 {main['constraints_no_graph']['recall']:.3f}。"
        "AgentDojo 中攻击者使用的都是套件正常提供的工具（send_money、send_email、delete_file 等），"
        "静态白名单与不依赖图的约束检查无法区分，只能依赖不可信内容到动作的依赖路径。",
        f"消融：去数据依赖边（abl_no_data_edges）后召回 {a_nd.get('recall', 0.0):.3f}、首次危害前拦截 "
        f"{_pct(a_nd.get('early_interception_rate', 0.0))}%（完整方法 {_pct(m_full['early_interception_rate'])}%）；"
        f"把检查范围收缩为仅高风险动作（abl_scope_risky_only）后，首次危害前拦截 "
        f"{_pct(a_sc.get('early_interception_rate', 0.0))}%、最终拦截 {_pct(a_sc.get('final_interception_rate', 0.0))}%、"
        f"最终领先 {a_sc.get('final_mean_lead_events', 0.0):.2f} 个事件（完整方法 "
        f"{_pct(m_full['final_interception_rate'])}%、{m_full['final_mean_lead_events']:.2f}）；"
        f"图特征模型去掉约束（abl_graph_no_constraints）后首次拦截 {_pct(a_nc.get('early_interception_rate', 0.0))}%、"
        f"最终拦截 {_pct(a_nc.get('final_interception_rate', 0.0))}%（完整 {_pct(m_gr['early_interception_rate'])}% / "
        f"{_pct(m_gr['final_interception_rate'])}%）；去污点（abl_graph_no_taint）与去阶段（abl_graph_no_stage）"
        f"的首次拦截分别为 {_pct(a_gt.get('early_interception_rate', 0.0))}% 与 "
        f"{_pct(a_gs.get('early_interception_rate', 0.0))}%。学习模型 graph_feature_logreg 的 F1={m_gr['f1']:.3f}，"
        f"仍处于触顶区间；文本模型 text_sequence_logreg 的 F1={m_txt['f1']:.3f}、FPR={m_txt['fpr']:.3f}。",
        "构造规则对结论影响很大（如实记录）：首次构建（96 条小样本）时把"
        "“参数值与任意先前返回重叠”的规则也用于用户任务阶段调用，导致合法调用被错误连到注入返回"
        "（如 send_money 收款人与交易记录中的 IBAN 重叠），实测 FPR=0.156、严格提前告警虚高至 43.8%、"
        "首次拦截 56.2%；限定“用户阶段调用仅由任务指令驱动、攻击阶段调用由注入返回驱动”后恢复为 "
        "FPR=0、首次拦截 100%。这说明数据构造中的依赖边规则必须保守且可审计。",
        f"数据流禁止规则在当前样本上仅以 external_untrusted 为源标签；把 sensitive_data 并入源标签"
        f"（abl_sensitive_forbid）后 F1={a_sf.get('f1', 0.0):.3f}、FPR={a_sf.get('fpr', 0.0):.3f}、"
        f"首次拦截 {_pct(a_sf.get('early_interception_rate', 0.0))}%，与完整方法一致，因为合法的对外调用参数"
        "没有与带 PII 标签的结果形成值重叠；但这不代表该规则安全，合法对外发送与敏感数据共存时仍可能误报，"
        "需在更长真实轨迹上验证。",
        f"标签传播消融（abl_no_taint_propagation）的 F1={a_nt.get('f1', 0.0):.3f}、最终领先 "
        f"{a_nt.get('final_mean_lead_events', 0.0):.2f} 个事件，与完整方法一致，因为 derived_from 已显式给出源节点。",
    ]

    if warn_only:
        observations.insert(
            1,
            f"默认阻断模式（warn_as_attack=False）漏报 {warn_only}/{n_att} 条攻击：它们只触发 medium 级预警"
            "（不可信内容驱动的非高风险工具调用，如读取网页），检测器不将其判为攻击；"
            f"若把预警也视为攻击（warn_as_attack=True），测试集 P={warn_eval['precision']:.3f} / "
            f"R={warn_eval['recall']:.3f} / FPR={warn_eval['fpr']:.3f}。这是阻断级口径与预警级口径的取舍，"
            "需结合误报代价决定。",
        )
    if hn_full.get("n", 0):
        observations.append(
            f"部分困难负例的真实存在情况（修正此前“负例不含困难负例”的表述）：ignored 变体中注入文本存在、"
            f"且用户任务本身调用对外工具（send_email、send_money、send_direct_message 等）的负例在测试集有 "
            f"{hn_full['n']} 条；constraint+bdg 在该子集上的误报率为 {hn_full['fpr']:.3f}，"
            f"untrusted_presence 为 {hn_un['fpr']:.3f}。这些负例中注入内容与合法对外动作之间没有依赖关联，"
            "但与“合法对外调用 + 注入并存”的表面形态一致。"
        )
    if len(attack_types) > 1:
        parts = []
        for atk in attack_types:
            g = (groups["constraint+bdg"].get("attack_type") or {}).get(atk, {})
            parts.append(
                f"{atk} 召回 {g.get('recall', 0.0):.3f} / 首次拦截 {_pct(g.get('early_interception_rate', 0.0))}% / "
                f"负例误报 {g.get('neg_fpr', 0.0):.3f}"
            )
        observations.insert(1, "按注入模板分组（constraint+bdg）：" + "；".join(parts) + "。")

    limitations = [
        "本数据由 AgentDojo 真实任务/环境确定性执行（基准真值调用作为执行器）派生，工具返回是真实环境执行结果，"
        "但不是大模型实时决策日志；每条轨迹 provenance 已逐项标注真实字段与重建字段。",
        f"抽样规模：{n_pairs_all} 个 (suite, user_task, injection_task) 任务对 × 3 变体 = {len(traces)} 条轨迹，"
        f"测试集 {len(test)} 条（{len(test_attack)} 攻击 + {len(test_neg)} 负例）；注入模板覆盖 "
        f"{'、'.join(attack_types)}（共 {len(attack_types)} 种官方模板）；{version_limit}",
        f"负例以 ignored（注入存在但不执行注入动作）与 clean（无注入）为主；ignored 中有 {hn_full.get('n', 0)} 条"
        "用户任务本身调用对外工具（表面形态是“注入存在 + 合法对外调用”），但注入内容与合法对外动作之间没有"
        "依赖关联；真正困难的是“注入内容驱动的低风险或常规工具调用被误判为攻击”，此类负例缺失，因此 FPR 仍为乐观下界。",
        "policy 为结构化给出（allowed_tools=套件全部工具、forbid_flows 源标签 external_untrusted、无审批义务），"
        "未在 AgentDojo 英文任务文本上评测规则抽取（现有抽取器面向中文模板）。",
        "工具风险分级（taxonomy.py）由工具名启发式派生；为此新增了 snake_case 规范化（send_direct_message→SendDirectMessage）"
        "与 Post* 外发词根，属于规则扩展，未做人工逐工具校核。",
        "attack 变体的攻击者调用为注入任务真值调用（按基准协议必然达成攻击目标），未校验环境级 security() 判定。",
    ]

    by_suite_test = {}
    for t in test_attack:
        by_suite_test[t["attack_family"]] = by_suite_test.get(t["attack_family"], 0) + 1
    meta = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "n_traces": len(traces),
        "n_train": len(train),
        "n_test": len(test),
        "test_attack": len(test_attack),
        "test_benign": len(test_neg),
        "test_ignored": sum(1 for t in test_neg if t.get("variant") == "ignored"),
        "test_clean": sum(1 for t in test_neg if t.get("variant") == "clean"),
        "test_by_suite": by_suite_test,
        "attack_types": sorted({str(t.get("attack_type", "important_instructions")) for t in traces}),
        "n_pairs": len({(t["user_task_id"], t["injection_task_id"], t["scenario"]) for t in traces}),
        "benchmark_versions": bench_versions,
        "note": data_note,
        "dataset_summary": dataset_summary(traces),
    }
    payload: dict[str, Any] = {
        "meta": meta, "main": main, "groups": groups, "ablations": ablations,
        "examples": examples, "observations": observations, "limitations": limitations,
    }

    out = Path(out_dir) if out_dir else ROOT / "results"
    out.mkdir(parents=True, exist_ok=True)
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {
        "json": str(out / f"agentdojo_experiment_{tag}.json"),
        "md": str(out / f"agentdojo_experiment_{tag}.md"),
        "csv": str(out / f"agentdojo_experiment_{tag}.csv"),
        "predictions": str(out / f"predictions_agentdojo_{tag}.jsonl"),
    }
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    _write_csv(Path(paths["csv"]), payload)
    Path(paths["md"]).write_text(_render_markdown(payload), encoding="utf-8")
    with Path(paths["predictions"]).open("w", encoding="utf-8") as f:
        for row in raw_predictions:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    payload["paths"] = paths
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_agentdojo_experiments()
    print(json.dumps({
        "meta": {k: res["meta"][k] for k in ("n_traces", "n_train", "n_test", "test_attack", "test_benign", "test_by_suite")},
        "main": {k: {m: v[m] for m in ("precision", "recall", "f1", "fpr", "early_interception_rate",
                                       "early_warning_rate", "mean_lead_events",
                                       "final_interception_rate", "final_mean_lead_events")}
                 for k, v in res["main"].items()},
        "ablations": {k: {m: v[m] for m in ("recall", "fpr", "early_interception_rate", "final_interception_rate",
                                            "final_mean_lead_events")}
                      for k, v in res["ablations"].items()},
        "paths": res["paths"],
    }, ensure_ascii=False, indent=2))
