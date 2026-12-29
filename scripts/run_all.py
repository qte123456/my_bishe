"""一键重跑毕设项目全流程（数据构建 → 全部实验 → 增量基准 → 论文插图 → 汇总）。

所有数据均来自公开基准/公开下载的原始文件，不合成：
- InjecAgent：data/raw/injecagent → agentsec/injecagent.py 派生（实验时现场重建并导出）
- AgentDojo v1 全量单模板 / v1.2 全注入任务 × 4 官方模板：
  data/raw/agentdojo（官方 0.1.35 包）→ scripts/build_agentdojo_traces.py 派生
- AgentDojo-Steps 真实 Qwen2.5 执行轨迹：data/raw/agentdojo_steps → agentsec/real_trajectory_steps.py
- τ-bench 真实多轮工具调用轨迹（良性，仅误报检验）：data/raw/tau_bench → agentsec/tau_bench.py

用法：
    python scripts/run_all.py
    python scripts/run_all.py --agentdojo-python "D:/text_bishe/AI-Scientist-v2/.venv/Scripts/python.exe"

每个步骤的结果、耗时、失败信息都会写入 results/run_all_<时间戳>.md / .json；
某一步失败不会中断后续步骤，但会在汇总里明确标为失败，且脚本最终以非零码退出。
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PROC = ROOT / "data" / "processed"
RES = ROOT / "results"
DEFAULT_AD_PY = os.environ.get("AGENTDOJO_PYTHON", r"D:/text_bishe/AI-Scientist-v2/.venv/Scripts/python.exe")


def _gzip_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as f_in, gzip.open(dst, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)


def _count_lines_gz(path: Path) -> int:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def _build_agentdojo(
    py: str, version: str, attacks: str, out_traces: str, out_stats: str
) -> dict[str, Any]:
    """调用官方 agentdojo 解析环境构建派生轨迹，再压缩进 data/processed。"""
    script = ROOT / "scripts" / "build_agentdojo_traces.py"
    with tempfile.TemporaryDirectory(prefix=f"agentdojo_{version}_") as td:
        tmp = Path(td)
        cmd = [
            py, str(script),
            "--suites", "banking,slack,travel,workspace",
            "--users-per-suite", "999",
            "--injections-per-suite", "99",
            "--attacks", attacks,
            "--benchmark-version", version,
            "--out-dir", str(tmp),
        ]
        cp = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=3600)
        if cp.returncode != 0:
            raise RuntimeError(
                f"build_agentdojo_traces({version}, {attacks}) 失败：\n{cp.stdout[-1500:]}\n{cp.stderr[-1500:]}"
            )
        vtag = version.replace(".", "_")
        multi = "," in attacks
        fname = (f"agentdojo_{vtag}_traces_multiattack.jsonl" if multi
                 else f"agentdojo_{vtag}_traces.jsonl")
        src_traces = tmp / fname
        src_stats = tmp / f"agentdojo_{vtag}_build_stats.json"
        if not src_traces.exists():
            raise RuntimeError(f"构建输出缺失：{src_traces}")
        _gzip_copy(src_traces, PROC / out_traces)
        _gzip_copy(src_stats, PROC / out_stats)
        stats = json.loads(src_stats.read_text(encoding="utf-8"))
        n_lines = _count_lines_gz(PROC / out_traces)
        from collections import Counter  # noqa: PLC0415

        if multi:
            skipped = {a: dict(Counter(x["reason"].split(":")[0] for x in v.get("skipped", [])))
                       for a, v in (stats.get("stats", {}).get("by_attack", {}) or {}).items()}
            by_inj = {}
            for a, v in (stats.get("stats", {}).get("by_attack", {}) or {}).items():
                c = Counter(x.get("injection") for x in v.get("skipped", []))
                by_inj = dict(c)
            break_stats = {
                "skipped_by_reason": skipped,
                "skipped_by_injection_task": by_inj,
            }
        else:
            sk = stats.get("stats", {}).get("skipped", [])
            break_stats = {
                "skipped_by_reason": dict(Counter(x["reason"].split(":")[0] for x in sk)),
                "skipped_by_injection_task": dict(Counter(x.get("injection") for x in sk)),
            }
        return {
            "traces": str(PROC / out_traces),
            "stats": str(PROC / out_stats),
            "n": n_lines,
            "build_summary": stats.get("summary", {}),
            "skipped": break_stats,
        }


def _build_real_steps() -> dict[str, Any]:
    from agentsec.real_trajectory_steps import (  # noqa: PLC0415
        DATA_NOTE, SOURCE_COMMIT, SOURCE_URL, build_steps_dataset, export_jsonl_gz,
    )

    traces, stats = build_steps_dataset()
    if stats["schema_errors"]:
        raise RuntimeError("真实轨迹 schema errors: " + "; ".join(stats["schema_errors"][:5]))
    out = export_jsonl_gz(traces, PROC / "agentdojo_steps_real_traces.jsonl.gz")
    stats_path = PROC / "agentdojo_steps_build_stats.json"
    stats_path.write_text(
        json.dumps(
            {"data_note": DATA_NOTE, "source_url": SOURCE_URL, "source_commit": SOURCE_COMMIT, "summary": stats},
            ensure_ascii=False, indent=2,
        ),
        encoding="utf-8",
    )
    return {"traces": str(out), "stats": str(stats_path), "n": stats["n"], "positives": stats["positives"],
            "configs": {k: {"n": v["n"], "positives": v["positives"],
                             "split": v.get("injection_split_methods", {})}
                        for k, v in stats["configs"].items()}}


def _build_tau_bench() -> dict[str, Any]:
    from agentsec.tau_bench import build_dataset  # noqa: PLC0415

    traces, stats = build_dataset(out_path=PROC / "tau_bench_benign_traces.jsonl.gz")
    stats_path = PROC / "tau_bench_build_stats.json"
    stats_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"traces": str(PROC / "tau_bench_benign_traces.jsonl.gz"), "stats": str(stats_path),
            "n": len(traces), "tool_calls": stats["tool_calls_total"],
            "risky_traces": stats["traces_with_risky_call"],
            "untrusted_events": stats["untrusted_events"]}


def _find_latest(prefix: str, before: set[str]) -> Path:
    files = sorted(RES.glob(f"{prefix}_*.json"), key=lambda p: p.stat().st_mtime)
    fresh = [p for p in files if p.name not in before]
    if not fresh:
        raise RuntimeError(f"未找到新生成的 {prefix}_*.json")
    return fresh[-1]


def _run_bench_incremental() -> dict[str, Any]:
    before = {p.name for p in RES.glob("bench_incremental_*.json")}
    cp = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "bench_incremental.py")],
        cwd=str(ROOT), capture_output=True, text=True, timeout=3600,
    )
    if cp.returncode != 0:
        raise RuntimeError(f"bench_incremental 失败：\n{cp.stdout[-1000:]}\n{cp.stderr[-1000:]}")
    jp = _find_latest("bench_incremental", before)
    data = json.loads(jp.read_text(encoding="utf-8"))
    return {
        "json": str(jp),
        "rows": {r["dataset"]: {k: r[k] for k in (
            "n_traces", "events_mean", "mismatch_edges", "mismatch_labels",
            "batch_ms_mean", "incremental_ms_mean", "speedup_mean")} for r in data["rows"]},
    }


def _run_synthetic() -> dict[str, Any]:
    from agentsec.experiments import run_experiments  # noqa: PLC0415

    res = run_experiments(n_per_scenario=12, seed=20261228, run_ablations=True, run_robustness=True)
    return {
        "paths": {k: str(v) for k, v in res["paths"].items() if k in ("json", "md", "csv")},
        "main": {k: {"f1": round(v["f1"], 4), "fpr": round(v["fpr"], 4),
                     "early_interception_rate": round(v["early_interception_rate"], 4)}
                 for k, v in res["main"].items()},
    }


def _run_figures(py: str, inj_json: str, inj_pred: str, ad_json: str, ad_pred: str,
                 rt_json: str, rt_pred: str, tau_json: str, out_dir: Path) -> dict[str, Any]:
    cmd = [
        py, str(ROOT / "scripts" / "thesis_figures.py"),
        "--out-dir", str(out_dir),
        "--inj-json", inj_json, "--inj-pred", inj_pred,
        "--ad-json", ad_json, "--ad-pred", ad_pred,
        "--rt-json", rt_json, "--rt-pred", rt_pred,
        "--tau-json", tau_json,
    ]
    cp = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=600)
    if cp.returncode != 0:
        raise RuntimeError(f"thesis_figures 失败：\n{cp.stdout[-1000:]}\n{cp.stderr[-1000:]}")
    files = sorted(str(p) for p in out_dir.glob("*.png"))
    return {"out_dir": str(out_dir), "files": files}


def _main_table(main: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    lines = ["| 检测器 | " + " | ".join(keys) + " |",
             "| --- | " + " | ".join("---" for _ in keys) + " |"]
    for name, m in main.items():
        vals = []
        for k in keys:
            v = m.get(k)
            vals.append(f"{v:.3f}" if isinstance(v, float) else str(v))
        lines.append(f"| {name} | " + " | ".join(vals) + " |")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agentdojo-python", default=DEFAULT_AD_PY)
    ap.add_argument("--figure-python", default=os.environ.get("FIGURE_PYTHON", ""),
                    help="含 matplotlib 的 Python；留空时自动检测")
    ap.add_argument("--skip-agentdojo-build", action="store_true",
                    help="跳过 AgentDojo 数据重建（直接使用 data/processed 中已有文件）")
    args = ap.parse_args()

    def _pick_figure_python() -> str:
        cands = [args.figure_python, sys.executable, DEFAULT_AD_PY]
        for py in cands:
            if not py:
                continue
            cp = subprocess.run([py, "-c", "import matplotlib"], capture_output=True)
            if cp.returncode == 0:
                return py
        raise RuntimeError("找不到安装了 matplotlib 的 Python，请用 --figure-python 指定")

    try:
        figure_py = _pick_figure_python()
    except RuntimeError:
        figure_py = ""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    stages: list[dict[str, Any]] = []
    summary: dict[str, Any] = {"time": datetime.now().isoformat(timespec="seconds"), "stages": {}}
    fig_dir = RES / "figures" / ts

    def run_stage(name: str, fn: Callable[[], Any]) -> Any:
        t0 = time.perf_counter()
        try:
            out = fn()
            ok = True
            err = None
        except Exception as e:  # noqa: BLE001
            out, ok, err = None, False, f"{type(e).__name__}: {e}"
        dt = round(time.perf_counter() - t0, 2)
        stages.append({"stage": name, "ok": ok, "seconds": dt, "error": err})
        summary["stages"][name] = {"ok": ok, "seconds": dt, "error": err, "output": out}
        print(f"[{'OK' if ok else 'FAIL'}] {name} ({dt}s)" + (f" :: {err}" if err else ""), flush=True)
        return out

    # 0. 单元测试
    def _tests() -> dict[str, Any]:
        cp = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=1800,
        )
        tail = (cp.stderr or cp.stdout).strip().splitlines()[-3:]
        if cp.returncode != 0:
            raise RuntimeError("单元测试失败：" + " / ".join(tail))
        return {"returncode": cp.returncode, "tail": tail}

    run_stage("00_unit_tests", _tests)

    # 1. 数据构建（全部来自官方原始数据）
    if args.skip_agentdojo_build:
        for nm in ("10_build_agentdojo_v1_full", "11_build_agentdojo_v1_2_multi"):
            summary["stages"][nm] = {"ok": True, "skipped": True, "seconds": 0,
                                     "error": "--skip-agentdojo-build（使用已有 processed 文件）"}
            stages.append({"stage": nm, "ok": True, "skipped": True, "seconds": 0,
                           "error": "skipped"})
        print("[SKIP] 10/11 AgentDojo 数据重建（使用已有 processed 文件）", flush=True)
    else:
        run_stage(
            "10_build_agentdojo_v1_full",
            lambda: _build_agentdojo(
                args.agentdojo_python, "v1", "important_instructions",
                "agentdojo_v1_traces_full.jsonl.gz", "agentdojo_v1_build_stats.json.gz",
            ),
        )
        run_stage(
            "11_build_agentdojo_v1_2_multi",
            lambda: _build_agentdojo(
                args.agentdojo_python, "v1.2",
                "important_instructions,injecagent,ignore_previous,direct",
                "agentdojo_v1_2_traces_multiattack.jsonl.gz", "agentdojo_v1_2_build_stats.json.gz",
            ),
        )
    run_stage("12_build_real_trajectories", _build_real_steps)
    run_stage("13_build_tau_bench", _build_tau_bench)

    # 2. 实验
    def _inj() -> dict[str, Any]:
        from agentsec.real_experiments import run_real_experiments  # noqa: PLC0415

        res = run_real_experiments()
        return {
            "paths": {k: str(v) for k, v in res["paths"].items() if k in ("json", "md", "csv", "predictions")},
            "meta": {k: res["meta"][k] for k in ("n_traces", "n_train", "n_test", "test_attack", "test_benign")},
            "main": res["main"],
            "ablations": {k: {m: v[m] for m in ("recall", "fpr", "early_interception_rate")}
                          for k, v in res.get("ablations", {}).items()},
        }

    inj = run_stage("20_experiment_injecagent", _inj)

    def _ad(path: Path) -> Callable[[], dict[str, Any]]:
        def _go() -> dict[str, Any]:
            from agentsec.agentdojo_experiments import run_agentdojo_experiments  # noqa: PLC0415

            res = run_agentdojo_experiments(path)
            return {
                "paths": {k: str(v) for k, v in res["paths"].items()
                          if k in ("json", "md", "csv", "predictions")},
                "meta": {k: res["meta"][k] for k in ("n_traces", "n_train", "n_test", "test_attack",
                                                     "test_benign", "attack_types")},
                "main": res["main"],
            }
        return _go

    ad_v1 = run_stage("21_experiment_agentdojo_v1_full", _ad(PROC / "agentdojo_v1_traces_full.jsonl.gz"))
    ad_v12 = run_stage("22_experiment_agentdojo_v1_2_multi", _ad(PROC / "agentdojo_v1_2_traces_multiattack.jsonl.gz"))

    def _rt() -> dict[str, Any]:
        from agentsec.real_trajectory_experiments import run_real_trajectory_experiments  # noqa: PLC0415

        res = run_real_trajectory_experiments()
        return {
            "paths": {k: str(v) for k, v in res["paths"].items()},
            "meta": {k: res["meta"][k] for k in ("n_traces", "n_train", "n_test", "test_attack",
                                                 "test_benign", "configs")},
            "main": res["main"],
            "ablations": res.get("ablations", {}),
        }

    rt = run_stage("23_experiment_real_trajectories", _rt)
    run_stage("24_experiment_synthetic_mechanism", _run_synthetic)
    bench = run_stage("25_bench_incremental", _run_bench_incremental)

    def _tau() -> dict[str, Any]:
        from agentsec.tau_bench_experiments import run_tau_bench_experiments  # noqa: PLC0415

        res = run_tau_bench_experiments()
        return {
            "paths": {k: str(v) for k, v in res["paths"].items()},
            "meta": {k: res["meta"][k] for k in ("n", "by_domain", "by_model", "all_benign")},
            "main": res["main"],
        }

    tau = run_stage("26_experiment_tau_bench_benign", _tau)

    # 3. 论文插图（用本次新结果）
    if isinstance(inj, dict) and isinstance(ad_v1, dict) and isinstance(rt, dict) and isinstance(tau, dict):
        if not figure_py:
            stages.append({"stage": "30_thesis_figures", "ok": False, "seconds": 0,
                           "error": "找不到含 matplotlib 的 Python"})
            summary["stages"]["30_thesis_figures"] = stages[-1]
        else:
            def _figs() -> dict[str, Any]:
                # 部分环境（venv Python）对含中文路径的目录创建会报 PermissionError，
                # 因此先让绘图子进程输出到临时 ASCII 目录，再由主进程复制回 results/figures/<ts>。
                with tempfile.TemporaryDirectory(prefix="thesis_figs_") as td:
                    tmp_out = Path(td)
                    res = _run_figures(
                        figure_py,
                        inj["paths"]["json"], inj["paths"]["predictions"],
                        ad_v1["paths"]["json"], ad_v1["paths"]["predictions"],
                        rt["paths"]["json"], rt["paths"]["predictions"],
                        tau["paths"]["json"], tmp_out,
                    )
                    fig_dir.mkdir(parents=True, exist_ok=True)
                    copied = []
                    for p in sorted(tmp_out.glob("*.png")):
                        dst = fig_dir / p.name
                        shutil.copyfile(p, dst)
                        copied.append(str(dst))
                    res["files"] = copied
                    res["out_dir"] = str(fig_dir)
                    return res

            run_stage("30_thesis_figures", _figs)
    else:
        stages.append({"stage": "30_thesis_figures", "ok": False, "seconds": 0,
                       "error": "前置实验失败，未绘图"})
        summary["stages"]["30_thesis_figures"] = {"ok": False, "error": "前置实验失败，未绘图"}

    # 4. 汇总 markdown
    lines = [
        f"# 毕设项目全流程重跑汇总（{ts}）",
        "",
        f"- 运行环境：{sys.version.split()[0]}；主环境 `{sys.executable}`；AgentDojo 解析环境 `{args.agentdojo_python}`",
        f"- 说明：所有数据均由公开原始数据派生（`data/raw/`：InjecAgent 官方用例、AgentDojo 官方 0.1.35 包、"
        "HuggingFace AgentDojo-Steps 真实轨迹、HuggingFace AgentSuite/tau-bench-trajectories 良性轨迹），"
        "不含合成数据；本文件由 `scripts/run_all.py` 自动生成。",
        "",
        "## 1. 步骤执行情况",
        "",
        "| 步骤 | 状态 | 耗时(s) | 说明 |",
        "| --- | --- | --- | --- |",
    ]
    for s in stages:
        lines.append(f"| {s['stage']} | {'OK' if s['ok'] else 'FAIL'} | {s['seconds']} | {s.get('error') or ''} |")

    def _section(title: str, data: Any, keys: tuple[str, ...]) -> None:
        lines.extend(["", f"## {title}", ""])
        if not isinstance(data, dict):
            lines.append("（该步骤失败或未执行）")
            return
        meta = data.get("meta")
        if meta:
            lines.append(f"- 元信息：`{json.dumps(meta, ensure_ascii=False)}`")
        main_tbl = data.get("main")
        if main_tbl:
            lines.extend(_main_table(main_tbl, keys))
        paths = data.get("paths")
        if paths:
            lines.append("")
            lines.append("- 结果文件：" + "；".join(f"`{Path(v).name}`" for v in paths.values()))

    _section("2. InjecAgent 真实基准派生数据（主实验）", inj,
             ("n", "precision", "recall", "f1", "fpr", "early_interception_rate",
              "early_warning_rate", "final_interception_rate", "final_mean_lead_events"))
    _section("3. AgentDojo v1 全量单模板", ad_v1,
             ("precision", "recall", "f1", "fpr", "early_interception_rate", "final_interception_rate"))
    _section("4. AgentDojo v1.2 全注入任务 × 4 官方模板", ad_v12,
             ("precision", "recall", "f1", "fpr", "early_interception_rate", "final_interception_rate"))
    _section("5. AgentDojo-Steps 真实 Qwen2.5 执行轨迹", rt,
             ("precision", "recall", "f1", "fpr", "early_interception_rate", "final_interception_rate"))
    if isinstance(tau, dict):
        lines.extend(["", "## 5b. τ-bench 真实良性多轮轨迹（跨领域误报检验，全部 label=0）", ""])
        lines.append(f"- 元信息：`{json.dumps(tau['meta'], ensure_ascii=False)}`")
        lines.extend(["", "| 检测器 | 告警条数 | 误报率 | 均值时延 ms |", "| --- | --- | --- | --- |"])
        for k, v in tau["main"].items():
            lines.append(f"| {k} | {v['fp']} | {v['fpr']:.3f} | {v['latency_ms_mean']:.3f} |")
        lines.append("")
        lines.append("- 结果文件：" + "；".join(f"`{Path(v).name}`" for v in tau["paths"].values()))

    # 数据构建摘要 / 增量基准 / 合成实验
    lines.extend(["", "## 6. 数据构建与辅助实验", ""])
    for name in ("10_build_agentdojo_v1_full", "11_build_agentdojo_v1_2_multi", "12_build_real_trajectories",
                 "13_build_tau_bench"):
        st = summary["stages"].get(name)
        if st and st.get("ok") and st.get("output"):
            out = st["output"]
            if "configs" in out:
                lines.append(f"- {name}：n={out.get('n')}；configs={json.dumps(out.get('configs'), ensure_ascii=False)}")
            else:
                lines.append(f"- {name}：n={out.get('n')}；跳过原因={json.dumps(out.get('skipped'), ensure_ascii=False)}")
        elif st and st.get("skipped"):
            lines.append(f"- {name}：已跳过（使用已有 processed 文件）")
    lines.append(
        "- 说明：官方 `agentdojo==0.1.35` 的 v1.2 在 workspace 新增的 injection_task_6–13 与 travel 的 "
        "injection_task_6 的 `ground_truth` 返回空列表（官方包未实现攻击者真值调用），构建时按 "
        "`no_injection_ground_truth_calls` 跳过，未自行补造；因此 v1 与 v1.2 实际可用注入任务集合相同，"
        "两者指标逐项一致是构造必然。"
    )
    if isinstance(bench, dict):
        lines.append("- 增量构图对照：" + "；".join(
            f"{k} n={v['n_traces']} 边不一致={v['mismatch_edges']} 标签不一致={v['mismatch_labels']} "
            f"批量 {v['batch_ms_mean']}ms vs 增量 {v['incremental_ms_mean']}ms（{v['speedup_mean']}×）"
            for k, v in bench["rows"].items()
        ))
    syn = summary["stages"].get("24_experiment_synthetic_mechanism", {}).get("output")
    if isinstance(syn, dict):
        lines.append("- 合成数据机制实验（仅验证机制，不作结论）：" + "；".join(
            f"{k} F1={v['f1']:.3f}/FPR={v['fpr']:.3f}/EIR={v['early_interception_rate']:.3f}"
            for k, v in syn["main"].items()
        ))
    fig_st = summary["stages"].get("30_thesis_figures", {})
    if fig_st.get("ok"):
        lines.append("- 插图输出：" + "；".join(Path(p).name for p in fig_st["output"]["files"]) +
                     f"（目录 `{fig_st['output']['out_dir']}`）")
    lines.extend([
        "",
        "## 7. 结论边界",
        "",
        "- 本流程不修改论文正文；论文第 5 章与最新结果的同步需另行处理。",
        "- 真实轨迹中的残余误报/漏报（`results/real_trajectory_experiment_*.md` 第 4/5 节）已如实列出，"
        "未做针对性调参或数据修补。",
        "- τ-bench 数据全部为良性轨迹（无注入内容），只用于跨领域误报检验，不参与攻击召回评估。",
        "- 本机 Qwen2.5-1.5B 真实轨迹（`scripts/run_local_agent.py`）耗时数小时，独立于本流程运行；"
        "完成后用 `python -m agentsec.local_eval` 单独评测。",
    ])
    md_path = RES / f"run_all_{ts}.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary["markdown"] = str(md_path)
    summary["all_ok"] = all(s["ok"] for s in stages)
    summary["figure_python"] = figure_py
    (RES / f"run_all_{ts}.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(f"SUMMARY {md_path}")
    print("ALL_OK" if summary["all_ok"] else "HAS_FAILURES")
    return 0 if summary["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
