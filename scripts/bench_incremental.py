"""增量行为依赖图与批量构建的等价性检验与耗时对照（真实基准派生轨迹）。

用法：
    python scripts/bench_incremental.py [--datasets ...] [--repeats 30]

对每条真实轨迹分别以批量构图（BehaviorDependencyGraph(trace)）与流式增量构图
（IncrementalBDG().add_event(...) 后 to_graph()）构建，检查两者的边集合与传播标签集合是否完全一致，
并统计单条轨迹的构建耗时（取重复测量的中位数）。输出 JSON 与 Markdown 到 results/。
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentsec.agentdojo import load_jsonl_auto  # noqa: E402
from agentsec.bdg import BehaviorDependencyGraph, IncrementalBDG  # noqa: E402
DEFAULT_DATASETS = (
    ROOT / "data" / "processed" / "injecagent_base_traces.jsonl.gz",
    ROOT / "data" / "processed" / "agentdojo_v1_traces_full.jsonl.gz",
)


def _median_time(fn, repeats: int) -> float:
    ts = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(ts)


def bench(dataset_paths, repeats: int) -> dict:
    per_ds = []
    for p in dataset_paths:
        traces = load_jsonl_auto(p)
        batch_ms, incr_ms = [], []
        mismatch_edges = mismatch_labels = 0
        n_events = []
        for tr in traces:
            n_events.append(len(tr["events"]))

            def run_batch(tr=tr):
                return BehaviorDependencyGraph(tr)

            def run_incr(tr=tr):
                inc = IncrementalBDG()
                for ev in tr["events"]:
                    inc.add_event(ev)
                return inc.to_graph()

            g1 = run_batch()
            g2 = run_incr()
            if g1.edges != g2.edges:
                mismatch_edges += 1
            if g1.effective_labels != g2.effective_labels:
                mismatch_labels += 1
            batch_ms.append(_median_time(run_batch, repeats))
            incr_ms.append(_median_time(run_incr, repeats))

        def pct(vals, q):
            s = sorted(vals)
            k = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
            return s[k]

        per_ds.append({
            "dataset": p.name,
            "n_traces": len(traces),
            "events_mean": round(statistics.mean(n_events), 2),
            "events_max": int(max(n_events)),
            "repeats": repeats,
            "mismatch_edges": mismatch_edges,
            "mismatch_labels": mismatch_labels,
            "batch_ms_mean": round(statistics.mean(batch_ms), 4),
            "batch_ms_p95": round(pct(batch_ms, 0.95), 4),
            "incremental_ms_mean": round(statistics.mean(incr_ms), 4),
            "incremental_ms_p95": round(pct(incr_ms, 0.95), 4),
            "speedup_mean": round(statistics.mean(batch_ms) / statistics.mean(incr_ms), 2),
        })
    return per_ds


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="*", default=[str(p) for p in DEFAULT_DATASETS])
    ap.add_argument("--repeats", type=int, default=30)
    args = ap.parse_args()
    res = bench([Path(p) for p in args.datasets], args.repeats)
    tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = ROOT / "results"
    payload = {"time": datetime.now().isoformat(timespec="seconds"), "rows": res}
    jp = out / f"bench_incremental_{tag}.json"
    mp = out / f"bench_incremental_{tag}.md"
    jp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# 增量构图与批量构图的等价性与耗时对照",
        "",
        f"- 时间：{payload['time']}；每条轨迹重复测量 {args.repeats} 次取中位数；单线程 CPython。",
        "",
        "| 数据集 | 轨迹数 | 平均事件数 | 最大事件数 | 边不一致 | 标签不一致 | 批量均值ms | 批量p95ms | 增量均值ms | 增量p95ms | 加速比 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in res:
        lines.append(
            f"| {r['dataset']} | {r['n_traces']} | {r['events_mean']} | {r['events_max']} | "
            f"{r['mismatch_edges']} | {r['mismatch_labels']} | {r['batch_ms_mean']:.4f} | "
            f"{r['batch_ms_p95']:.4f} | {r['incremental_ms_mean']:.4f} | "
            f"{r['incremental_ms_p95']:.4f} | {r['speedup_mean']:.2f} |"
        )
    mp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    print(mp)


if __name__ == "__main__":
    main()
