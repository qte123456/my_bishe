"""构建 τ-bench 真实多轮工具调用轨迹数据集（公开下载，全部为良性轨迹）。

用法：
    python scripts/build_tau_bench_traces.py \
        --raw-dir data/raw/tau_bench \
        --out data/processed/tau_bench_benign_traces.jsonl.gz
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", default=str(ROOT / "data" / "raw" / "tau_bench"))
    ap.add_argument("--out", default=str(ROOT / "data" / "processed" / "tau_bench_benign_traces.jsonl.gz"))
    ap.add_argument("--stats-out", default=str(ROOT / "data" / "processed" / "tau_bench_build_stats.json"))
    args = ap.parse_args()

    from agentsec.tau_bench import build_dataset  # noqa: PLC0415

    traces, stats = build_dataset(raw_dir=args.raw_dir, out_path=args.out)
    Path(args.stats_out).write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    brief = {k: v for k, v in stats.items() if k not in ("tools_by_domain", "risky_tools_by_domain",
                                                         "outbound_tools_by_domain", "data_note")}
    print(json.dumps({"out": args.out, "n_traces": len(traces), "stats": brief}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
