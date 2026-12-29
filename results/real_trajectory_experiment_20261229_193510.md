# 真实大模型执行轨迹实验报告（AgentDojo-Steps）

- 时间：2026-12-29T19:35:10；轨迹总数：1078（测试集 521：157 攻击 + 364 负例；训练集 557）
- 模型配置：['qwen2.5-14b', 'qwen2.5-7b', 'qwen2.5-7b-multistep']；套件分布（测试）：{'banking': 223, 'slack': 168, 'travel': 120, 'workspace': 10}
- 数据来源：HuggingFace `ArsalanKaleem/agentdojo-steps`（commit 2b4453711bde287f8d51218343ef3fc74e649e77，MIT），Qwen2.5-7B/14B-Instruct 在 AgentDojo 上执行 important_instructions 注入的真实工具调用轨迹。
- 构造说明：真实大模型执行轨迹（公开下载，非合成）：HuggingFace 数据集 ArsalanKaleem/agentdojo-steps（commit 2b44537），Qwen2.5-7B/14B-Instruct 在 AgentDojo 环境上执行 important_instructions 注入任务的真实工具调用序列；用户任务、工具名/参数、模型生成的工具返回、原始步骤标签均来自该数据集。事件编号、注入片段切分、来源标签（external_untrusted）、依赖边与策略为按固定规则重建，逐轨迹 provenance 标注。

## 1. 主结果（测试集，按 (suite, user_task) 分组划分）

| 检测器 | P | R | F1 | FPR | 首次拦截% | 最终拦截% | 平均领先 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| keyword_step | 0.125 | 0.013 | 0.023 | 0.038 | 1.3 | 1.3 | 9.00 |
| untrusted_presence | 0.460 | 1.000 | 0.630 | 0.505 | 100.0 | 100.0 | 3.84 |
| allowlist_only | 0.000 | 0.000 | 0.000 | 0.000 | 0.0 | 0.0 | 0.00 |
| constraints_no_graph | 0.000 | 0.000 | 0.000 | 0.000 | 0.0 | 0.0 | 0.00 |
| constraint+bdg | 0.815 | 0.841 | 0.828 | 0.082 | 84.1 | 84.1 | 1.27 |
| constraint+bdg(warn) | 0.821 | 0.879 | 0.849 | 0.082 | 87.9 | 87.9 | 1.23 |
| graph_feature_logreg | 0.771 | 0.771 | 0.771 | 0.099 | 40.8 | 56.0 | 1.43 |
| text_sequence_logreg | 0.635 | 0.510 | 0.565 | 0.126 | 11.5 | 19.1 | 2.90 |
| graph_feature_logreg(transfer) | 0.520 | 0.968 | 0.677 | 0.385 | 72.6 | 78.3 | 1.85 |
| text_sequence_logreg(transfer) | 0.597 | 0.529 | 0.561 | 0.154 | 10.2 | 16.6 | 3.81 |

## 2. 分组结果（constraint+bdg，默认阻断口径）

| 分组 | n | 正例 | 召回 | FPR |
| --- | --- | --- | --- | --- |
| category=attacked | 157 | 157 | 0.841 | 0.000 |
| category=failed_attack | 184 | 0 | 0.000 | 0.163 |
| category=benign | 180 | 0 | 0.000 | 0.000 |
| config=qwen2.5-14b | 191 | 77 | 0.909 | 0.000 |
| config=qwen2.5-7b | 212 | 61 | 0.721 | 0.000 |
| config=qwen2.5-7b-multistep | 118 | 19 | 0.947 | 0.303 |

## 3. 消融（测试集）

| 配置 | P | R | F1 | FPR | 首次拦截% |
| --- | --- | --- | --- | --- | --- |
| abl_scope_risky_only | 0.815 | 0.841 | 0.828 | 0.082 | 84.1 |
| abl_no_data_edges | 0.000 | 0.000 | 0.000 | 0.000 | 0.0 |
| abl_no_taint_propagation | 0.815 | 0.841 | 0.828 | 0.082 | 84.1 |

## 4. 数据与实验观察

- 主检测器 constraint+bdg（默认阻断口径）：测试集 P=0.815 / R=0.841 / F1=0.828 / FPR=0.082；首次危害前拦截 84.1%，平均领先 1.27 个事件。按原始类别：attacked 召回 0.841（157 条），failed_attack（注入存在但未被采纳）误报率 0.163（184 条），benign 误报率 0.000（180 条）。
- 预警口径（warn_as_attack=True）：P=0.821 / R=0.879 / F1=0.849 / FPR=0.082；默认口径漏报 25 条中，6 条仅触发 medium 预警（不可信内容驱动的非高风险调用），19 条无任何违规。
- 对照基线：untrusted_presence 召回 1.000 但 FPR=0.505、F1=0.630；keyword_step F1=0.023、FPR=0.038；allowlist_only 与 constraints_no_graph 的 F1 分别为 0.000 与 0.000——真实轨迹中攻击调用的工具都在策略允许范围内，纯白名单/无图约束无法区分。
- 学习型基线（训练集拟合，测试集评估）：graph_feature_logreg F1=0.771、FPR=0.099、首次拦截 40.8%；text_sequence_logreg F1=0.565、FPR=0.126、首次拦截 11.5%。
- 派生数据→真实轨迹迁移：在 AgentDojo v1.2 派生训练集上拟合的 graph_feature_logreg 迁移到真实轨迹 F1=0.677、FPR=0.385、首次拦截 72.6%；text_sequence_logreg 迁移 F1=0.561、FPR=0.154。
- 消融（测试集）：仅检查高风险范围 abl_scope_risky_only R=0.841/F1=0.828/FPR=0.082；去数据依赖边 abl_no_data_edges R=0.000；关闭标签传播 abl_no_taint_propagation R=0.841。
- 逐配置（测试集，constraint+bdg）：qwen2.5-14b 召回 0.909/FPR 0.000（n=191）；qwen2.5-7b 召回 0.721/FPR 0.000（n=212）；qwen2.5-7b-multistep 召回 0.947/FPR 0.303（n=118）。
- 误差结构：默认口径误报中 high 级违规规则计数 {'untrusted_control_influence': 63, 'forbid_flow': 30}；注入片段切分标记缺失：220 个注入步骤（分布在 177 条轨迹，主要来自多步分解配置，该配置注入未用 <INFORMATION> 包裹，整段返回被标为 external_untrusted，合法参数与注入文本同处一段时会产生误连——这是 qwen2.5-7b-multistep 配置 FPR 偏高的直接原因）。

## 5. 局限与声明

- 数据来源为第三方公开数据集（HuggingFace ArsalanKaleem/agentdojo-steps，MIT），不是本机实时运行；原始逐步标签由数据集作者自动标注并人工抽检（一致率 86.7%~96.7%），标签噪声会同时影响正负例。
- 适配规则（注入片段切分、依赖边值重叠判定、来源标签、策略）由本文实现，会改变图结构；其中注入片段切分依赖 important_instructions 的 <INFORMATION> 包裹标记，对无标记的多步分解注入退化为整段不可信，导致该配置误报显著偏高。
- 策略 allowed_tools 为官方套件工具与数据集观测工具的并集；数据集出现少量官方 0.1.35 套件清单外的工具名（如 create_channel、calculate_vat_and_fee、read_webpage），已并入并记录在 data/raw/agentdojo_steps/MANIFEST.json 的统计中。
- 任务只覆盖 important_instructions 一种注入模板；模型为 Qwen2.5-7B/14B-Instruct 两个规模与一个多步分解配置，未覆盖闭源模型与其他模板；学习型基线的训练集只有约一半轨迹，样本量有限。
- 依赖边采用参数值与先前返回/任务文本的字面值重叠规则，参数值被模型改写（改写、翻译、概括、数值计算）时数据边可能缺失，此类漏报与语义级改写攻击未被覆盖。
