"""论文第 5 章插图：直接读取真实实验结果（results/*.json 与逐轨迹 predictions）绘制。

用法（需 matplotlib）：
    python scripts/thesis_figures.py --out-dir D:/LaTeX环境/MiKTeX-Temp/thesis_figs

输出：
    fig5_1_main_perf.png   两数据集上各方法的 F1 与误报率
    fig5_2_lead_dist.png   告警提前量分档分布（相对最终危害步）

配色遵循 ccf-visual-composer 的语义映射：深蓝为本文方法主线、橙为外部/风险、绿为约束、
紫为图结构、黄为预警；灰度打印可分辨（橙/紫带斜纹）。图中不写标题，标题由 LaTeX caption 给出。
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

INJ_JSON = RES / "real_experiment_20261228_154748.json"
AD_JSON = RES / "agentdojo_experiment_20261229_174048.json"
INJ_PRED = RES / "predictions_real_20261228_154748.jsonl"
AD_PRED = RES / "predictions_agentdojo_20261229_174048.jsonl"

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


def fig_main_perf(out_dir: Path) -> Path:
    inj = json.loads(INJ_JSON.read_text(encoding="utf-8"))["main"]
    ad = json.loads(AD_JSON.read_text(encoding="utf-8"))["main"]
    metrics = [("f1", "(a) F1 值"), ("fpr", "(b) 误报率")]
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.95))
    x = np.arange(len(DET_ORDER))
    w = 0.38
    for ax, (key, tag) in zip(axes, metrics):
        v_inj = [inj[d][key] for d in DET_ORDER]
        v_ad = [ad[d][key] for d in DET_ORDER]
        b1 = ax.bar(x - w / 2, v_inj, w, color=BLUE, label="InjecAgent（测试集 1581 条）", zorder=3)
        b2 = ax.bar(x + w / 2, v_ad, w, color=ORANGE, hatch="///", edgecolor="white", linewidth=0.0,
                    label="AgentDojo（测试集 288 条）", zorder=3)
        for k, bars in enumerate((b1, b2)):
            for b in bars:
                h = b.get_height()
                if h <= 0:
                    continue
                ax.text(b.get_x() + b.get_width() / 2, h + 0.015 + 0.065 * k, f"{h:.2f}",
                        ha="center", va="bottom", fontsize=5.0, color="#333333")
        ax.set_ylim(0, 1.26)
        ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
        ax.set_xticks(x)
        ax.set_xticklabels([DET_LABEL2[d] for d in DET_ORDER], fontsize=6.6, rotation=28,
                           ha="right", rotation_mode="anchor")
        ax.set_ylabel("取值" if key == "f1" else "误报率")
        ax.grid(axis="y", linewidth=0.35, color="#D9D9D9", zorder=0)
        ax.set_axisbelow(True)
        ax.text(0.01, 0.96, tag, transform=ax.transAxes, ha="left", va="top", fontsize=8)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    h1, l1 = axes[0].get_legend_handles_labels()
    fig.legend(h1, l1, loc="upper center", ncol=2, fontsize=7.2, bbox_to_anchor=(0.5, 1.02),
               handlelength=1.6, columnspacing=1.4)
    fig.tight_layout(rect=(0, 0, 1, 0.93), pad=0.6, w_pad=1.6)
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


def fig_lead_dist(out_dir: Path) -> Path:
    methods = ["constraint+bdg", "graph_feature_logreg", "text_sequence_logreg", "untrusted_presence"]
    cats = [
        ("lag", "滞后于最终危害", ORANGE, ""),
        ("sync", "与最终危害同步", YELLOW, ""),
        ("1-4", "提前 1–4 个事件", PURPLE, "///"),
        ("ge5", "提前 ≥5 个事件", BLUE, "\\\\\\"),
        ("miss", "未告警", GREY, ".."),
    ]
    panels = [
        (INJ_PRED, "(a) InjecAgent 测试集攻击轨迹（527 条）"),
        (AD_PRED, "(b) AgentDojo 测试集攻击轨迹（96 条）"),
    ]
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.55), gridspec_kw={"width_ratios": [1, 1]})
    for ax, (pred, tag) in zip(axes, panels):
        y = np.arange(len(methods))[::-1]
        left = np.zeros(len(methods))
        totals = [sum(_lead_categories(pred, m).values()) for m in methods]
        for key, label, color, hatch in cats:
            vals = np.array([_lead_categories(pred, m).get(key, 0) for m in methods], dtype=float)
            if vals.sum() == 0:
                continue
            bars = ax.barh(y, vals, left=left, color=color, height=0.58, label=label, zorder=3,
                           hatch=hatch, edgecolor="white", linewidth=0.0)
            for b, v, l in zip(bars, vals, left):
                if v >= max(totals) * 0.045:
                    tc = "#1f1f1f" if color in (YELLOW, GREY) else "white"
                    ax.text(b.get_x() + b.get_width() / 2, b.get_y() + b.get_height() / 2,
                            f"{int(v)}", ha="center", va="center", fontsize=6.0, color=tc)
            left = left + vals
        ax.set_yticks(y)
        ax.set_yticklabels([DET_LABEL[m] for m in methods], fontsize=7)
        ax.set_xlim(0, max(totals) * 1.02)
        ax.tick_params(axis="x", labelsize=6.5)
        ax.set_xlabel("攻击轨迹数（条）")
        ax.grid(axis="x", linewidth=0.35, color="#D9D9D9", zorder=0)
        ax.set_axisbelow(True)
        ax.text(0.0, 1.04, tag, transform=ax.transAxes, ha="left", va="bottom", fontsize=7.6)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    handles, labels = axes[1].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=5, fontsize=6.6, bbox_to_anchor=(0.5, -0.06),
               handlelength=1.4, columnspacing=1.0, handletextpad=0.4)
    fig.tight_layout(rect=(0, 0.06, 1, 1), pad=0.5, w_pad=1.4)
    p = out_dir / "fig5_2_lead_dist.png"
    fig.savefig(p, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    return p


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    _style()
    for p in (fig_main_perf(out), fig_lead_dist(out)):
        print(p, p.stat().st_size)


if __name__ == "__main__":
    main()
