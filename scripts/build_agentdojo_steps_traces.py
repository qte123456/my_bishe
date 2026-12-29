"""构建 AgentDojo-Steps 真实大模型执行轨迹数据集（公开下载数据，不合成）。

用法：
    python scripts/build_agentdojo_steps_traces.py \
        --out data/processed/agentdojo_steps_real_traces.jsonl.gz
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
    ap.add_argument("--raw-dir", default=str(ROOT / "data" / "raw" / "agentdojo_steps"))
    ap.add_argument("--out", default=str(ROOT / "data" / "processed" / "agentdojo_steps_real_traces.jsonl.gz"))
    ap.add_argument("--stats-out", default=str(ROOT / "data" / "processed" / "agentdojo_steps_build_stats.json"))
    args = ap.parse_args()

    from agentsec.real_trajectory_steps import (  # noqa: PLC0415
        DATA_NOTE,
        SOURCE_COMMIT,
        SOURCE_URL,
        build_steps_dataset,
        export_jsonl_gz,
    )

    traces, stats = build_steps_dataset(raw_dir=args.raw_dir)
    if stats["schema_errors"]:
        raise SystemExit("schema errors:\n" + "\n".join(stats["schema_errors"][:10]))
    out = export_jsonl_gz(traces, args.out)
    payload = {
        "data_note": DATA_NOTE,
        "source_url": SOURCE_URL,
        "source_commit": SOURCE_COMMIT,
        "summary": stats,
    }
    Path(args.stats_out).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"out": str(out), "n": len(traces), "summary": stats}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
