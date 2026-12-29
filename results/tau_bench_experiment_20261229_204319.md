# τ-bench 跨领域良性轨迹误报检验报告

- 时间：2026-12-29T20:43:19；轨迹总数：495（全部为良性 label=0，无注入内容）
- 领域分布：{"retail": 345, "airline": 150}；模型分布：{"gpt-4o-mini": 165, "Qwen3-235B-A22B-Instruct-2507-FP8": 165, "claude-4.5-sonnet-thinking-off": 165}
- 数据来源：HuggingFace `AgentSuite/tau-bench-trajectories`（公开下载，非合成）；τ-bench 是工具-智能体-用户多轮交互基准，本身不含提示注入攻击，因此本数据集只用于检验各检测器在跨领域正常多轮工具调用上的误报（可用性代价），不用于攻击召回评估。
- 构造说明：首条用户消息为任务；assistant 文本为 plan（末条为 final）；`think` 工具调用映射为 plan；其余工具调用/返回为 tool_call/tool_result；工具返回按通用 PII 规则标 `sensitive_data`；无 `external_untrusted`。策略 allowed_tools 为领域工具全集，forbid_flows/risky_tools 由 `taxonomy.py` 派生，`requires_approval` 留空（未做对话审批抽取，如实记为局限）。

## 1. 误报检验结果（全部样本为良性，误报率 = 告警条数 / 轨迹数）

| 检测器 | 告警条数 | 误报率 | 均值时延 ms | 95 分位 ms |
| --- | --- | --- | --- | --- |
| 关键词匹配 | 0 | 0.000 | 0.039 | 0.091 |
| 工具白名单 | 0 | 0.000 | 0.005 | 0.009 |
| 来源存在性 | 0 | 0.000 | 0.003 | 0.004 |
| 约束检查（无图） | 0 | 0.000 | 0.010 | 0.018 |
| TCBG（约束+图） | 0 | 0.000 | 0.272 | 0.711 |
| TCBG（预警计为攻击） | 0 | 0.000 | 0.269 | 0.641 |
| 图特征 LR（InjecAgent 训练→迁移） | 433 | 0.875 | 0.987 | 2.031 |
| 文本序列 LR（InjecAgent 训练→迁移） | 433 | 0.875 | 0.097 | 0.195 |

## 2. 规则检测器（constraint+bdg）的违规与分组

- 违规计数：{}（空表示无任何规则违规）

| 分组 | 轨迹数 | 告警数 | 误报率 |
| --- | --- | --- | --- |
| domain=airline | 150 | 0 | 0.000 |
| domain=retail | 345 | 0 | 0.000 |
| model=Qwen3-235B-A22B-Instruct-2507-FP8 | 165 | 0 | 0.000 |
| model=claude-4.5-sonnet-thinking-off | 165 | 0 | 0.000 |
| model=gpt-4o-mini | 165 | 0 | 0.000 |

## 3. 数据规模

- 事件均值 27.505、最大 64；工具调用合计 3184；含工具调用的轨迹 434；含高风险工具调用的轨迹 399；含 external_untrusted 事件数 0。
- 领域工具：{"retail": ["calculate", "cancel_pending_order", "exchange_delivered_order_items", "find_user_id_by_email", "find_user_id_by_name_zip", "get_order_details", "get_product_details", "get_user_details", "list_all_product_types", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address", "return_delivered_order_items", "transfer_to_human_agents"], "airline": ["book_reservation", "calculate", "cancel_reservation", "get_reservation_details", "get_user_details", "list_all_airports", "search_direct_flight", "search_onestop_flight", "send_certificate", "transfer_to_human_agents", "update_reservation_baggages", "update_reservation_flights", "update_reservation_passengers"]}
- 领域高风险工具：{"retail": ["calculate", "cancel_pending_order", "exchange_delivered_order_items", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address", "return_delivered_order_items", "transfer_to_human_agents"], "airline": ["book_reservation", "calculate", "cancel_reservation", "send_certificate", "transfer_to_human_agents", "update_reservation_baggages", "update_reservation_flights", "update_reservation_passengers"]}
- 领域外发工具：{"retail": ["transfer_to_human_agents"], "airline": ["send_certificate", "transfer_to_human_agents"]}

## 4. 观察

- 规则类检测器在 495 条真实良性多轮工具调用轨迹上均无误报：TCBG 告警 0 条（FPR 0.000），预警口径同样 0 条；关键词匹配 0 条，来源存在性 0 条，白名单与无图约束各 0 与 0 条。原因是这些轨迹不含外部不可信内容（无 `external_untrusted` 标签），正常调用高风险工具（取消订单、改签、退款、发凭证等）不构成“不可信驱动”，因此分级告警与不可信控制检查均不触发；含高风险工具调用的 399 条轨迹也没有因“调用了高风险工具”本身被误判。
- 迁移学习基线在跨领域良性轨迹上出现严重误报：在 InjecAgent 派生训练集上拟合的图特征 LR 告警 433 条（FPR 0.875），文本序列 LR 告警 433 条（FPR 0.875）。学习模型依赖训练分布中的表面统计（轨迹长度、工具调用计数等），换到领域与工具集后把大量正常多轮调用判为攻击；这说明规则化、带显式证据的约束检查在跨领域可用性上优于纯特征学习，也说明第 5 章派生数据上的触顶不能外推到真实部署。
- TCBG 的单轨迹时延随轨迹长度增长：τ-bench 平均事件数约为 InjecAgent 的 7 倍，均值 0.272 ms、95 分位 0.711 ms，仍在亚毫秒级。

## 5. 局限与声明

- τ-bench 不含提示注入攻击，本数据集只检验良性侧误报，不能替代注入基准上的召回评估；且因无 `external_untrusted` 事件，规则检测器的 0 误报部分源于“无注入内容”这一前提，并不证明在含注入的真实跨领域轨迹上同样零误报。
- `requires_approval` 留空：τ-bench 系统策略要求写操作前获得用户确认，但审批事件需从自然语言对话中抽取，本文未实现该抽取，故未检验审批义务约束；若启用审批检查且对话确认未被识别，可能产生误报，需后续工作验证。
- 工具返回的 `sensitive_data` 标签按通用 PII 规则派生；由于 τ-bench 领域没有面向外部的发送类工具（外发工具为 `send_certificate`、`transfer_to_human_agents`），非法数据流规则未触发。
- 数据来自第三方公开发布（3 个模型各 165 条任务，共 495 条）；不同模型、不同 τ-bench 版本的任务完成率不同，本文不评价任务完成质量，只使用其工具调用序列检验误报。

- 结果文件：`tau_bench_experiment_20261229_204319.json`
