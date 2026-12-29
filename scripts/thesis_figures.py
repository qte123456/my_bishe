"""论文第 5 章插图：直接读取真实实验结果（results/*.json 与逐轨迹 predictions）绘制。

用法（需 matplotlib）：
    python scripts/thesis_figures.py --out-dir D:/LaTeX环境/MiKTeX-Temp/thesis_figs

输出：
    fig5_1_main_perf.png   InjecAgent / AgentDojo / 真实轨迹三测试集的 F1 与误报率，
                           以及 τ-bench 跨领域良性轨迹误报率
    fig5_2_lead_dist.png   三个注入测试集上告警提前量分档分布（相对最终危害步）

配色遵循语义映射：深蓝为本文方法主线、橙为风险/外部、绿为约束、紫为图结构、黄为预警；
灰度打印可分辨（橙/紫带斜纹）。图中不写标题，标题由 LaTeX caption 给出。
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from collections import Counter
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "mplconfig"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"

BLUE = "#174A7C"
ORANGE = "#D95F02"
GREEN = "#1B9E77"
PURPLE = "#7570B3"
YELLOW = "#E9C46A"
GREY = "#9AA0A6"


def _latest(pattern: str) -> Path:
    files = sorted(RES.glob(pattern))
    if not files:
        raise FileNotFoundError(f"results/ 下没有匹配 {pattern} 的结果文件")
    return files[-1]


def _default_paths() -> dict[str, Path]:
    inj_json = _latest("real_experiment_*.json")
    ad_json = _latest("agentdojo_experiment_*.json")
    rt_json = _latest("real_trajectory_experiment_*.json")
    tau_json = _latest("tau_bench_experiment_*.json")
    ts_inj = inj_json.stem.rsplit("_", 2)[-2] + "_" + inj_json.stem.rsplit("_", 1)[-1]
    ts_ad = ad_json.stem.rsplit("_", 2)[-2] + "_" + ad_json.stem.rsplit("_", 1)[-1]
    ts_rt = rt_json.stem.rsplit("_", 2)[-2] + "_" + rt_json.stem.rsplit("_", 1)[-1]
    return {
        "inj_json": inj_json,
        "ad_json": ad_json,
        "rt_json": rt_json,
        "tau_json": tau_json,
        "inj_pred": RES / f"predictions_real_{ts_inj}.jsonl",
        "ad_pred": RES / f"predictions_agentdojo_{ts_ad}.jsonl",
        "rt_pred": RES / f"predictions_real_trajectory_{ts_rt}.jsonl",
    }


DET_ORDER = [
    "keyword_step",
    "allowlist_only",
    "untrusted_presence",
    "constraints_no_graph",
    "text_sequence_logreg",
    "graph_feature_logreg",
    "constraint+bdg",
]
DET_LABEL = {
    "keyword_step": "关键词匹配",
    "allowlist_only": "工具白名单",
    "untrusted_presence": "来源存在性",
    "constraints_no_graph": "约束检查（无图）",
    "text_sequence_logreg": "文本序列 LR",
    "graph_feature_logreg": "图特征 LR",
    "constraint+bdg": "TCBG（约束+图）",
}
DET_LABEL2 = {
    "keyword_step": "关键词",
    "allowlist_only": "白名单",
    "untrusted_presence": "来源存在性",
    "constraints_no_graph": "约束(无图)",
    "text_sequence_logreg": "文本LR",
    "graph_feature_logreg": "图特征LR",
    "constraint+bdg": "TCBG",
}
TAU_ORDER = [
    ("keyword_step", "关键词", False),
    ("allowlist_only", "白名单", False),
    ("untrusted_presence", "来源存在性", False),
    ("constraints_no_graph", "约束(无图)", False),
    ("constraint+bdg", "TCBG", False),
    ("constraint+bdg(warn)", "TCBG(预警)", False),
    ("graph_feature_logreg(transfer)", "图特征LR\n(迁移)", True),
    ("text_sequence_logreg(transfer)", "文本LR\n(迁移)", True),
]


def _style() -> None:
    plt.rcParams.update({
        "font.family": ["Times New Roman", "SimSun"],
        "axes.unicode_minus": False,
        "font.size": 8,
        "axes.linewidth": 0.6,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "xtick.major.size": 2.5,
        "ytick.major.size": 2.5,
        "legend.frameon": False,
        "savefig.dpi": 320,
    })


def fig_main_perf(
    out_dir: Path,
    inj_json: Path,
    ad_json: Path,
    rt_json: Path,
    tau_json: Path,
) -> Path:
    payloads = [
        ("InjecAgent", json.loads(inj_json.read_text(encoding="utf-8")), BLUE, ""),
        ("AgentDojo", json.loads(ad_json.read_text(encoding="utf-8")), ORANGE, "///"),
        ("真实轨迹", json.loads(rt_json.read_text(encoding="utf-8")), GREEN, "\\\\\\"),
    ]
    labels = []
    for name, payload, _, _ in payloads:
        n = payload["meta"].get("n_test")
        labels.append(f"{name}（测试集 {n} 条）" if n else name)

    tau_payload = json.loads(tau_json.read_text(encoding="utf-8"))
    tau_main = tau_payload["main"]

    fig, axes = plt.subplots(
        1, 3, figsize=(6.6, 2.9), gridspec_kw={"width_ratios": [1.32, 1.32, 1.0]}
    )
    metrics = [("f1", "(a) F1 值"), ("fpr", "(b) 误报率")]
    x = np.arange(len(DET_ORDER))
    w = 0.26
    for ax, (key, tag) in zip(axes[:2], metrics):
        for k, ((name, payload, color, hatch), lab) in enumerate(zip(payloads, labels)):
            vals = [payload["main"][d][key] for d in DET_ORDER]
            bars = ax.bar(x + (k - 1) * w, vals, w, color=color, hatch=hatch,
                          edgecolor="white", linewidth=0.0, label=lab, zorder=3)
            for b, v in zip(bars, vals):
                if v <= 0:
                    continue
                ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}",
                        ha="center", va="bottom", fontsize=3.9, color="#333333", rotation=90)
        ax.set_ylim(0, 1.28)
        ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
        ax.set_xticks(x)
        ax.set_xticklabels([DET_LABEL2[d] for d in DET_ORDER], fontsize=5.4, rotation=32,
                           ha="right", rotation_mode="anchor")
        ax.set_ylabel("取值" if key == "f1" else "误报率")
        ax.grid(axis="y", linewidth=0.35, color="#D9D9D9", zorder=0)
        ax.set_axisbelow(True)
        ax.text(0.01, 0.96, tag, transform=ax.transAxes, ha="left", va="top", fontsize=7.6)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)

    # (c) τ-bench 良性轨迹误报率
    ax = axes[2]
    xs = np.arange(len(TAU_ORDER))
    vals = [tau_main[k]["fpr"] for k, _, _ in TAU_ORDER]
    colors = [ORANGE if tr else BLUE for _, _, tr in TAU_ORDER]
    hatches = ["///" if tr else "" for _, _, tr in TAU_ORDER]
    bars = ax.bar(xs, vals, 0.62, color=colors, hatch=hatches, edgecolor="white",
                  linewidth=0.0, zorder=3)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}",
                ha="center", va="bottom", fontsize=4.6, color="#333333")
    ax.set_ylim(0, 1.08)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_xticks(xs)
    ax.set_xticklabels([lab for _, lab, _ in TAU_ORDER], fontsize=5.0, rotation=32,
                       ha="right", rotation_mode="anchor")
    ax.set_ylabel("误报率")
    ax.grid(axis="y", linewidth=0.35, color="#D9D9D9", zorder=0)
    ax.set_axisbelow(True)
    n_tau = tau_payload["meta"].get("n")
    ax.text(0.01, 0.96, f"(c) τ-bench 良性轨迹\n（{n_tau} 条，无注入）", transform=ax.transAxes,
            ha="left", va="top", fontsize=6.8)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)

    h1, l1 = axes[0].get_legend_handles_labels()
    fig.legend(h1, l1, loc="upper center", ncol=3, fontsize=6.8, bbox_to_anchor=(0.5, 1.02),
               handlelength=1.5, columnspacing=1.2)
    fig.tight_layout(rect=(0, 0, 1, 0.92), pad=0.5, w_pad=1.2)
    p = out_dir / "fig5_1_main_perf.png"
    fig.savefig(p, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    return p


def _lead_categories(pred_path: Path, detector: str) -> Counter:
    cats: Counter = Counter()
    with pred_path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["detector"] != detector or int(r["label"]) != 1:
                continue
            if r.get("alert_step") is None:
                cats["miss"] += 1
                continue
            lead = int(r["final_harm_step"]) - int(r["alert_step"])
            if lead < 0:
                cats["lag"] += 1
            elif lead == 0:
                cats["sync"] += 1
            elif lead <= 4:
                cats["1-4"] += 1
            else:
                cats["ge5"] += 1
    return cats


def _n_attack_traces(pred_path: Path) -> int:
    seen: set[str] = set()
    with pred_path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if int(r["label"]) == 1:
                seen.add(r["task_id"])
    return len(seen)


def fig_lead_dist(out_dir: Path, panels_in: list[tuple[Path, str]]) -> Path:
    methods = ["constraint+bdg", "graph_feature_logreg", "text_sequence_logreg", "untrusted_presence"]
    cats = [
        ("lag", "滞后于最终危害", ORANGE, ""),
        ("sync", "与最终危害同步", YELLOW, ""),
        ("1-4", "提前 1–4 个事件", PURPLE, "///"),
        ("ge5", "提前 ≥5 个事件", BLUE, "\\\\\\"),
        ("miss", "未告警", GREY, ".."),
    ]
    panels = [
        (pred, f"({tag}) {name}（{_n_attack_traces(pred)} 条攻击）")
        for (pred, name), tag in zip(panels_in, ("a", "b", "c"))
    ]
    fig, axes = plt.subplots(1, 3, figsize=(6.6, 2.45))
    cache: dict[tuple[str, str], Counter] = {}
    for ai, (ax, (pred, tag)) in enumerate(zip(axes, panels)):
        y = np.arange(len(methods))[::-1]
        left = np.zeros(len(methods))
        for m in methods:
            cache[(str(pred), m)] = _lead_categories(pred, m)
        totals = [sum(cache[(str(pred), m)].values()) for m in methods]
        for key, label, color, hatch in cats:
            vals = np.array([cache[(str(pred), m)].get(key, 0) for m in methods], dtype=float)
            if vals.sum() == 0:
                continue
            bars = ax.barh(y, vals, left=left, color=color, height=0.56, label=label, zorder=3,
                           hatch=hatch, edgecolor="white", linewidth=0.0)
            for b, v, l in zip(bars, vals, left):
                if v >= max(totals) * 0.06:
                    tc = "#1f1f1f" if color in (YELLOW, GREY) else "white"
                    ax.text(b.get_x() + b.get_width() / 2, b.get_y() + b.get_height() / 2,
                            f"{int(v)}", ha="center", va="center", fontsize=5.0, color=tc)
            left = left + vals
        ax.set_yticks(y)
        ax.set_yticklabels([DET_LABEL[m] for m in methods] if ai == 0 else ["", "", "", ""], fontsize=6.2)
        ax.set_xlim(0, max(totals) * 1.02)
        ax.tick_params(axis="x", labelsize=5.6)
        ax.set_xlabel("攻击轨迹数（条）", fontsize=7)
        ax.grid(axis="x", linewidth=0.35, color="#D9D9D9", zorder=0)
        ax.set_axisbelow(True)
        ax.text(0.0, 1.04, tag, transform=ax.transAxes, ha="left", va="bottom", fontsize=6.6)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    handles, labels = [], []
    for ax in axes:
        for h, l in zip(*ax.get_legend_handles_labels()):
            if l not in labels:
                handles.append(h)
                labels.append(l)
    fig.legend(handles, labels, loc="lower center", ncol=5, fontsize=6.0, bbox_to_anchor=(0.5, -0.07),
               handlelength=1.3, columnspacing=0.8, handletextpad=0.4)
    fig.tight_layout(rect=(0, 0.07, 1, 1), pad=0.5, w_pad=1.0)
    p = out_dir / "fig5_2_lead_dist.png"
    fig.savefig(p, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    return p


def main() -> None:
    defaults = _default_paths()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--inj-json", default=str(defaults["inj_json"]))
    ap.add_argument("--ad-json", default=str(defaults["ad_json"]))
    ap.add_argument("--rt-json", default=str(defaults["rt_json"]))
    ap.add_argument("--tau-json", default=str(defaults["tau_json"]))
    ap.add_argument("--inj-pred", default=str(defaults["inj_pred"]))
    ap.add_argument("--ad-pred", default=str(defaults["ad_pred"]))
    ap.add_argument("--rt-pred", default=str(defaults["rt_pred"]))
    args = ap.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    _style()
    for p in (
        fig_main_perf(out, Path(args.inj_json), Path(args.ad_json), Path(args.rt_json), Path(args.tau_json)),
        fig_lead_dist(out, [
            (Path(args.inj_pred), "InjecAgent 测试集"),
            (Path(args.ad_pred), "AgentDojo 测试集"),
            (Path(args.rt_pred), "真实轨迹测试集"),
        ]),
    ):
        print(p, p.stat().st_size)


if __name__ == "__main__":
    main()
