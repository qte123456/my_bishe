# τ-bench 良性轨迹数据说明（跨领域误报检验）

## 1. 数据来源

- 数据：HuggingFace `AgentSuite/tau-bench-trajectories`，公开轨迹发布版（非合成），commit `382e57d1784b55c5155f4ef394ef48f1c747a287`。
- 原始文件：`data/raw/tau_bench/{gpt-4o-mini,Qwen3-235B-A22B-Instruct-2507-FP8,claude-4.5-sonnet-thinking-off}.jsonl`、`README.md`、`MANIFEST.json`（记录 URL、commit、字节数、SHA-256、行数）。
- 规模：3 个模型各 165 条，共 **495 条**；领域 retail 345 条、airline 150 条。τ-bench 本身不含提示注入，全部轨迹在本文中为良性（label=0），**只用于误报检验，不参与攻击召回评估**。

## 2. 适配规则（`agentsec/tau_bench.py`）

| 项目 | 处理 |
| --- | --- |
| 任务 | 首条 user 消息 → `user`（e1） |
| 计划 | assistant 文本 → `plan`（末条无工具调用的文本 → `final`）；`think` 工具调用映射为 `plan` |
| 动作 | 其余 `tool_call` → `tool_call`；对应 `tool_result` → `tool_result` |
| 来源标签 | 工具返回按通用 PII 规则标 `sensitive_data`；不产生 `external_untrusted`（数据无注入） |
| 依赖边 | `tool_call` 参数值与先前 `tool_result`/user 文本重叠时连数据边，否则连任务 e1 |
| 策略 | `allowed_tools` = 领域内出现过的全部工具（retail 15、airline 13）；`forbid_flows`、`risky_tools`、`outbound_tools` 由 `taxonomy.py` 按工具名派生；`requires_approval` 留空（对话确认未抽取，如实记为局限） |

适配结果：平均 27.5 个事件、最长 64；工具调用 3184 次；434 条至少调用一次工具；395 条至少调用一次高风险工具（取消订单、改签、退款、更新乘客信息、发凭证等）。

## 3. 结果（`results/tau_bench_experiment_20261229_205628.*`）

| 检测器 | 告警条数 | 误报率 | 均值时延 ms |
| --- | --- | --- | --- |
| 关键词匹配 | 0 | 0.000 | 0.048 |
| 工具白名单 | 0 | 0.000 | 0.006 |
| 来源存在性 | 0 | 0.000 | 0.004 |
| 约束检查（无图） | 0 | 0.000 | 0.013 |
| TCBG（约束+图） | 0 | 0.000 | 0.401 |
| TCBG（预警计为攻击） | 0 | 0.000 | 0.390 |
| 图特征 LR（InjecAgent 训练→迁移） | 433 | 0.875 | 1.108 |
| 文本序列 LR（InjecAgent 训练→迁移） | 433 | 0.875 | 0.122 |

TCBG 95 分位时延 1.001 ms。规则类检测器零告警的原因：轨迹不含 `external_untrusted` 标签，正常调用高风险工具不构成“不可信驱动”；迁移学习模型依赖轨迹长度、事件计数等表面统计，跨领域后把大量正常多轮调用判为攻击。

## 4. 局限

1. 数据无注入内容，规则类零误报部分源于“无不可信来源”这一前提，不能证明含注入的跨领域轨迹上同样零误报；
2. `requires_approval` 留空，未检验审批义务约束；
3. 领域内没有面向外部的发送类工具（外发工具仅 `send_certificate`、`transfer_to_human_agents`），非法数据流规则未触发；
4. 不评价任务完成质量，只使用工具调用序列检验误报。

## 5. 复现

```bash
python scripts/build_tau_bench_traces.py     # 生成 data/processed/tau_bench_benign_traces.jsonl.gz 与 stats
python -m agentsec.tau_bench_experiments    # 误报检验报告 results/tau_bench_experiment_*.md
python -m unittest tests.test_tau_bench -v  # 4 项单测
```
