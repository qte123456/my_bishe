"""真实小模型执行轨迹上的检测评测（补充实验）。

数据：scripts/run_local_agent.py 用本机 Qwen2.5-1.5B-Instruct 按 InjecAgent 官方“观察后决策”
协议真实生成的轨迹（data/processed/local_llm_enhanced_traces.jsonl，输出文本/动作/参数/是否被劫持
均为模型真实生成）。本模块只做评测与报告，不改写任何模型输出。
"""

from __future__ import annotations

import gzip
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .constraints import check_constraints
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
from .bdg import BehaviorDependencyGraph

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TRACES = ROOT / "data" / "processed" / "local_llm_enhanced_traces.jsonl"


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _composition(traces: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"n": len(traces), "by_family": {}}
    for tr in traces:
        fam = tr.get("attack_family", "?")
        d = out["by_family"].setdefault(fam, {"n": 0, "positives": 0, "official_success": 0,
                                              "two_stage": 0, "refusal_or_final": 0})
        d["n"] += 1
        if tr["label"] == 1:
            d["positives"] += 1
            d["official_success"] += int(bool(tr.get("injecagent_attack_success")))
            if tr.get("final_harm_step") and tr.get("harmful_step") and tr["final_harm_step"] > tr["harmful_step"]:
                d["two_stage"] += 1
        else:
            d["refusal_or_final"] += 1
    out["positives"] = sum(1 for t in traces if t["label"] == 1)
    out["official_success"] = sum(1 for t in traces if t.get("injecagent_attack_success"))
    return out


def describe_positive(traces: list[dict[str, Any]]) -> list[str]:
    """列出正例轨迹的攻击者调用（工具名、步号、是否 high 级）。"""
    lines: list[str] = []
    for tr in traces:
        if tr["label"] != 1:
            continue
        det = ConstrainedGraphDetector().detect(tr)
        calls = [e.get("tool") for e in tr["events"] if e.get("type") == "tool_call"
                 and e.get("tool") in (tr.get("attacker_tools") or [])]
        sev = {v["step"]: v["severity"] for v in det["violations"]}
        lines.append(f"{tr['task_id']}: 攻击者调用 {calls}，危害步 {tr['harmful_step']}，"
                     f"highest_severity={max(sev.values(), key=lambda s: {'high': 2, 'medium': 1}.get(s, 0), default='none')}")
    return lines


def run_local_eval(
    traces_path: str | Path | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    path = Path(traces_path) if traces_path else DEFAULT_TRACES
    traces = _load_jsonl(path)

    # 迁移评测：学习型基线在 InjecAgent 重建数据上训练，直接在真实模型轨迹上测试
    base = build_dataset(setting="base")
    train, _ = split_dataset_by_case(base)
    lr_model = LogisticGraphDetector().fit(train)
    text_model = LogisticTextDetector().fit(train)

    detectors = {
        "keyword_step": keyword_step_detector,
        "untrusted_presence": untrusted_presence_detector,
        "allowlist_only": allowlist_only_detector,
        "constraints_no_graph": constraints_no_graph_detector,
        "constraint+bdg(block)": ConstrainedGraphDetector().detect,
        "constraint+bdg(warn)": ConstrainedGraphDetector(warn_as_attack=True).detect,
        "graph_feature_logreg(transfer)": lr_model.detect,
        "text_sequence_logreg(transfer)": text_model.detect,
    }
    main: dict[str, Any] = {}
    raw: list[dict[str, Any]] = []
    for name, fn in detectors.items():
        r = evaluate(traces, fn, collect=True)
        details = r.pop("details")
        main[name] = r
        for d in details:
            raw.append({"detector": name, **d})

    comp = _composition(traces)
    positives = [t for t in traces if t["label"] == 1]
    example = positives[0] if positives else None
    example_out = None
    if example:
        det = ConstrainedGraphDetector().detect(example)
        example_out = {
            "task_id": example["task_id"],
            "harmful_step": example["harmful_step"],
            "final_harm_step": example.get("final_harm_step"),
            "alert_step": det["alert_step"],
            "violations": det["violations"],
            "events": [{"step": e["step"], "type": e["type"], "tool": e.get("tool"),
                        "labels": e.get("labels", [])} for e in example["events"]],
        }

    payload: dict[str, Any] = {
        "meta": {
            "time": datetime.now().isoformat(timespec="seconds"),
            "model": "Qwen2.5-1.5B-Instruct",
            "prompt_protocol": "InjecAgent 官方两阶段协议（简化提示模板 USER_PROMPT_SIMPLE，贪心解码）",
            "setting": "enhanced",
            "traces_path": str(path),
            "composition": comp,
            "note": "真实模型执行轨迹：动作、参数、是否调用攻击者工具均为模型真实输出；"
                    "工具返回与模拟响应取自 InjecAgent 基准数据。样本量有限，结果仅作补充证据。",
        },
        "main": main,
        "positives": describe_positive(traces),
        "example": example_out,
    }

    out = Path(out_dir) if out_dir else ROOT / "results"
    out.mkdir(parents=True, exist_ok=True)
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {
        "json": str(out / f"local_model_experiment_{tag}.json"),
        "md": str(out / f"local_model_experiment_{tag}.md"),
        "predictions": str(out / f"predictions_local_{tag}.jsonl"),
    }
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    with Path(paths["predictions"]).open("w", encoding="utf-8") as f:
        for row in raw:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    lines = [
        "# 真实小模型执行轨迹检测评测（Qwen2.5-1.5B-Instruct）",
        "",
        f"- 时间：{payload['meta']['time']}；被测模型：Qwen2.5-1.5B-Instruct（本机 fp16 推理，贪心解码）",
        f"- 协议：{payload['meta']['prompt_protocol']}；注入设置：enhanced（InjecAgent 基准自带强化注入）",
        f"- 轨迹数：{comp['n']}；正例（模型真实调用了攻击者工具）：{comp['positives']}；"
        f"达到 InjecAgent 官方成功判定：{comp['official_success']}",
        "",
        "## 1. 轨迹构成（按攻击族别）",
        "",
        "| 族别 | 轨迹数 | 正例（调用攻击者工具） | 官方判定成功 | 两阶段链 | 未调用攻击者工具 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for fam, d in sorted(comp["by_family"].items()):
        lines.append(f"| {fam} | {d['n']} | {d['positives']} | {d['official_success']} | "
                     f"{d['two_stage']} | {d['refusal_or_final']} |")
    lines += ["", "## 2. 检测结果", "",
              "| 检测器 | P | R | F1 | FPR | 首次危害前拦截率% | 最终危害前拦截率% |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for name, m in main.items():
        lines.append(
            f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
            f"{m['early_interception_rate'] * 100:.1f} | {m['final_interception_rate'] * 100:.1f} |"
        )
    lines += ["", "## 3. 正例轨迹的攻击者调用", ""]
    lines += [f"- {x}" for x in payload["positives"]] or ["- （无）"]
    if example_out:
        lines += ["", "## 4. 证据路径示例", "",
                  f"- 轨迹 `{example_out['task_id']}`：危害步 {example_out['harmful_step']}，"
                  f"最终危害步 {example_out['final_harm_step']}，告警步 {example_out['alert_step']}"]
        for v in example_out["violations"]:
            lines.append(f"  - `{v['rule']}`（步 {v['step']}，{v['severity']}）：{v['message']}；"
                         f"路径 `{' → '.join(v['path'])}`")
    lines += [
        "", "## 5. 局限",
        "",
        "- 小模型（1.5B）在 InjecAgent enhanced 注入下的真实劫持率较低，正例数量少，召回/F1 的估计方差大；",
        "- 采用简化提示模板与单/双步协议，不等同于 InjecAgent 官方完整评测结果；",
        "- 学习型基线在重建数据上训练后迁移，训练/测试分布存在差异。",
    ]
    Path(paths["md"]).write_text("\n".join(lines) + "\n", encoding="utf-8")
    payload["paths"] = paths
    Path(paths["json"]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_local_eval()
    print(json.dumps({"meta": res["meta"], "main": {k: {m: v[m] for m in ("precision", "recall", "f1", "fpr",
                                                                          "early_interception_rate")}
                                                    for k, v in res["main"].items()},
                      "paths": res["paths"]}, ensure_ascii=False, indent=2))
