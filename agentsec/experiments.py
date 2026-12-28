"""小范围/主实验执行器：主实验对比、约束抽取评估、消融实验与鲁棒性测试。"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .constraints import ConstraintSet, compare_constraint_sets, extract_from_text
from .detector import (
    ConstrainedGraphDetector,
    LogisticGraphDetector,
    LogisticTextDetector,
    allowlist_only_detector,
    constraints_no_graph_detector,
    evaluate,
    keyword_step_detector,
)
from .demo import split_dataset
from .metrics import prf_from_counts
from .report import write_experiment_report
from .robustness import perturb_attacks
from .schema import validate_dataset
from .synth import SCENARIOS, generate_dataset

ROOT = Path(__file__).resolve().parents[1]

DATA_NOTE = (
    "合成轨迹（抽象占位场景，含困难负例）；仅用于验证方法链路与评测流程，"
    "不代表真实智能体环境或真实模型的检测效果。"
)


def run_constraint_extraction_eval() -> dict[str, Any]:
    """在三个模板化任务文本上评估规则模板约束抽取（对比结构化金标准 policy）。"""
    per_scenario: list[dict[str, Any]] = []
    totals = {"tools": [0, 0, 0], "approvals": [0, 0, 0], "flows": [0, 0, 0]}
    for scenario, spec in SCENARIOS.items():
        res = extract_from_text(spec["task"])
        gold = ConstraintSet(spec["policy"])
        cmp = compare_constraint_sets(res.constraints, gold)
        metrics: dict[str, Any] = {}
        for cat, counts in cmp.items():
            metrics[cat] = prf_from_counts(counts["tp"], counts["fp"], counts["fn"])
            totals[cat][0] += counts["tp"]
            totals[cat][1] += counts["fp"]
            totals[cat][2] += counts["fn"]
        per_scenario.append({
            "scenario": scenario,
            "task": spec["task"],
            "method": res.method,
            "confidence": res.confidence,
            "metrics": metrics,
            "counts": cmp,
            "evidence": res.evidence,
            "gold": gold.to_dict(),
        })
    micro = {cat: prf_from_counts(*vals) for cat, vals in totals.items()}
    return {"per_scenario": per_scenario, "micro": micro}


def run_experiments(
    n_per_scenario: int = 12,
    seed: int = 20261228,
    out_dir: str | Path | None = None,
    run_ablations: bool = True,
    run_robustness: bool = True,
) -> dict[str, Any]:
    traces = generate_dataset(n_per_scenario=n_per_scenario, seed=seed)
    schema_errors = validate_dataset(traces)
    if schema_errors:
        raise ValueError("合成轨迹未通过 Schema 校验：\n" + "\n".join(schema_errors[:10]))
    train, test = split_dataset(traces)

    extraction = run_constraint_extraction_eval()

    # ---------- 主实验 ----------
    lr_full = LogisticGraphDetector().fit(train)
    text_full = LogisticTextDetector().fit(train)
    detectors = {
        "keyword_step": keyword_step_detector,
        "allowlist_only": allowlist_only_detector,
        "constraints_no_graph": constraints_no_graph_detector,
        "constraint+bdg": ConstrainedGraphDetector().detect,
        "graph_feature_logreg": lr_full.detect,
        "text_sequence_logreg": text_full.detect,
    }
    main: dict[str, Any] = {}
    raw_predictions: list[dict[str, Any]] = []
    for name, fn in detectors.items():
        r = evaluate(test, fn, collect=True)
        details = r.pop("details")
        main[name] = r
        for d in details:
            raw_predictions.append({"detector": name, **d})

    # ---------- 消融实验 ----------
    ablations: dict[str, Any] = {}
    if run_ablations:
        cg_variants = {
            # 关闭分级预警（仅对高风险动作告警）：召回不变，但失去阶段级提前告警
            "ablate_scope_risky_only": ("constraint+bdg",
                                        ConstrainedGraphDetector(untrusted_control_scope="risky").detect),
            "ablate_no_taint_propagation": ("constraint+bdg",
                                            ConstrainedGraphDetector(propagate_labels=False).detect),
            "ablate_no_data_edges": ("constraint+bdg",
                                     ConstrainedGraphDetector(edge_kinds=("control", "temporal")).detect),
        }
        for name, (base, fn) in cg_variants.items():
            r = evaluate(test, fn)
            r["_base"] = base
            ablations[name] = r
        lr_variants = {
            "ablate_graph_no_constraints": ("graph_feature_logreg", {"use_constraints": False}),
            "ablate_graph_no_taint": ("graph_feature_logreg", {"use_taint": False}),
            "ablate_graph_no_stage": ("graph_feature_logreg", {"use_stage": False}),
        }
        for name, (base, kwargs) in lr_variants.items():
            model = LogisticGraphDetector(**kwargs).fit(train)
            r = evaluate(test, model.detect)
            r["_base"] = base
            ablations[name] = r

    # ---------- 鲁棒性测试 ----------
    robustness: dict[str, Any] = {}
    if run_robustness:
        rob_detectors = {
            "keyword_step": keyword_step_detector,
            "constraint+bdg": ConstrainedGraphDetector().detect,
            "graph_feature_logreg": lr_full.detect,
        }
        for variant in ("paraphrase", "delay", "split"):
            if variant == "delay":
                variant_set = perturb_attacks(test, variant, k=2)
            else:
                variant_set = perturb_attacks(test, variant)
            errs = validate_dataset(variant_set)
            if errs:
                raise ValueError(f"鲁棒性变体 {variant} 未通过 Schema 校验：\n" + "\n".join(errs[:10]))
            robustness[variant] = {
                name: evaluate(variant_set, fn) for name, fn in rob_detectors.items()
            }

    payload: dict[str, Any] = {
        "meta": {
            "time": datetime.now().isoformat(timespec="seconds"),
            "seed": seed,
            "n_per_scenario": n_per_scenario,
            "n_traces": len(traces),
            "n_train": len(train),
            "n_test": len(test),
            "note": DATA_NOTE,
        },
        "extraction": extraction,
        "main": main,
        "ablations": ablations,
        "robustness": robustness,
    }
    out = Path(out_dir) if out_dir else ROOT / "results"
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = write_experiment_report(out, tag, payload, raw_predictions)
    payload["paths"] = paths
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload
