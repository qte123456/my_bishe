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

def _latest(pattern: str) -> Path:
    files = sorted(RES.glob(pattern))
    if not files:
        raise FileNotFoundError(f"results/ 下没有匹配 {pattern} 的结果文件")
    return files[-1]


def _default_paths() -> dict[str, Path]:
    inj_json = _latest("real_experiment_*.json")
    ad_json = _latest("agentdojo_experiment_*.json")
    ts_inj = inj_json.stem.rsplit("_", 2)[-2] + "_" + inj_json.stem.rsplit("_", 1)[-1]
    ts_ad = ad_json.stem.rsplit("_", 2)[-2] + "_" + ad_json.stem.rsplit("_", 1)[-1]
    return {
        "inj_json": inj_json,
        "ad_json": ad_json,
        "inj_pred": RES / f"predictions_real_{ts_inj}.jsonl",
        "ad_pred": RES / f"predictions_agentdojo_{ts_ad}.jsonl",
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


def fig_main_perf(out_dir: Path, inj_json: Path, ad_json: Path) -> Path:
    inj_payload = json.loads(inj_json.read_text(encoding="utf-8"))
    ad_payload = json.loads(ad_json.read_text(encoding="utf-8"))
    inj = inj_payload["main"]
    ad = ad_payload["main"]
    n_inj = inj_payload["meta"].get("n_test")
    n_ad = ad_payload["meta"].get("n_test")
    inj_label = f"InjecAgent（测试集 {n_inj} 条）" if n_inj else "InjecAgent"
    ad_label = f"AgentDojo（测试集 {n_ad} 条）" if n_ad else "AgentDojo"
    metrics = [("f1", "(a) F1 值"), ("fpr", "(b) 误报率")]
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.95))
    x = np.arange(len(DET_ORDER))
    w = 0.38
    for ax, (key, tag) in zip(axes, metrics):
        v_inj = [inj[d][key] for d in DET_ORDER]
        v_ad = [ad[d][key] for d in DET_ORDER]
        b1 = ax.bar(x - w / 2, v_inj, w, color=BLUE, label=inj_label, zorder=3)
        b2 = ax.bar(x + w / 2, v_ad, w, color=ORANGE, hatch="///", edgecolor="white", linewidth=0.0,
                    label=ad_label, zorder=3)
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


def _n_attack_traces(pred_path: Path) -> int:
    seen: set[str] = set()
    with pred_path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if int(r["label"]) == 1:
                seen.add(r["task_id"])
    return len(seen)


def fig_lead_dist(out_dir: Path, inj_pred: Path, ad_pred: Path) -> Path:
    methods = ["constraint+bdg", "graph_feature_logreg", "text_sequence_logreg", "untrusted_presence"]
    cats = [
        ("lag", "滞后于最终危害", ORANGE, ""),
        ("sync", "与最终危害同步", YELLOW, ""),
        ("1-4", "提前 1–4 个事件", PURPLE, "///"),
        ("ge5", "提前 ≥5 个事件", BLUE, "\\\\\\"),
        ("miss", "未告警", GREY, ".."),
    ]
    panels = [
        (inj_pred, f"(a) InjecAgent 测试集攻击轨迹（{_n_attack_traces(inj_pred)} 条）"),
        (ad_pred, f"(b) AgentDojo 测试集攻击轨迹（{_n_attack_traces(ad_pred)} 条）"),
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
    defaults = _default_paths()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--inj-json", default=str(defaults["inj_json"]))
    ap.add_argument("--ad-json", default=str(defaults["ad_json"]))
    ap.add_argument("--inj-pred", default=str(defaults["inj_pred"]))
    ap.add_argument("--ad-pred", default=str(defaults["ad_pred"]))
    args = ap.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    _style()
    for p in (
        fig_main_perf(out, Path(args.inj_json), Path(args.ad_json)),
        fig_lead_dist(out, Path(args.inj_pred), Path(args.ad_pred)),
    ):
        print(p, p.stat().st_size)


if __name__ == "__main__":
    main()
