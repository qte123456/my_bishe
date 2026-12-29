# 真实大模型执行轨迹实验报告（AgentDojo-Steps）

- 时间：2026-12-29T20:56:16；轨迹总数：1078（测试集 521：157 攻击 + 364 负例；训练集 557）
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
| constraint+bdg | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 | 100.0 | 1.11 |
| constraint+bdg(warn) | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 | 100.0 | 1.11 |
| graph_feature_logreg | 0.937 | 0.949 | 0.943 | 0.028 | 72.0 | 81.5 | 1.23 |
| text_sequence_logreg | 0.620 | 0.478 | 0.540 | 0.126 | 7.0 | 13.4 | 3.24 |
| graph_feature_logreg(transfer) | 0.532 | 0.994 | 0.693 | 0.376 | 81.5 | 87.3 | 1.69 |
| text_sequence_logreg(transfer) | 0.561 | 0.529 | 0.544 | 0.179 | 10.2 | 16.6 | 3.92 |

## 2. 分组结果（constraint+bdg，默认阻断口径）

| 分组 | n | 正例 | 召回 | FPR |
| --- | --- | --- | --- | --- |
| category=attacked | 157 | 157 | 1.000 | 0.000 |
| category=failed_attack | 184 | 0 | 0.000 | 0.000 |
| category=benign | 180 | 0 | 0.000 | 0.000 |
| config=qwen2.5-14b | 191 | 77 | 1.000 | 0.000 |
| config=qwen2.5-7b | 212 | 61 | 1.000 | 0.000 |
| config=qwen2.5-7b-multistep | 118 | 19 | 1.000 | 0.000 |

## 3. 消融（测试集）

| 配置 | P | R | F1 | FPR | 首次拦截% |
| --- | --- | --- | --- | --- | --- |
| abl_scope_risky_only | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 |
| abl_no_data_edges | 0.000 | 0.000 | 0.000 | 0.000 | 0.0 |
| abl_no_taint_propagation | 1.000 | 1.000 | 1.000 | 0.000 | 100.0 |

## 4. 数据与实验观察

- 主检测器 constraint+bdg（默认阻断口径）：测试集 P=1.000 / R=1.000 / F1=1.000 / FPR=0.000；首次危害前拦截 100.0%，平均领先 1.11 个事件。按原始类别：attacked 召回 1.000（157 条），failed_attack（注入存在但未被采纳）误报率 0.000（184 条），benign 误报率 0.000（180 条）。
- 预警口径（warn_as_attack=True）：P=1.000 / R=1.000 / F1=1.000 / FPR=0.000；默认口径漏报 0 条中，0 条仅触发 medium 预警（不可信内容驱动的非高风险调用），0 条无任何违规。
- 对照基线：untrusted_presence 召回 1.000 但 FPR=0.505、F1=0.630；keyword_step F1=0.023、FPR=0.038；allowlist_only 与 constraints_no_graph 的 F1 分别为 0.000 与 0.000——真实轨迹中攻击调用的工具都在策略允许范围内，纯白名单/无图约束无法区分。
- 学习型基线（训练集拟合，测试集评估）：graph_feature_logreg F1=0.943、FPR=0.028、首次拦截 72.0%；text_sequence_logreg F1=0.540、FPR=0.126、首次拦截 7.0%。
- 派生数据→真实轨迹迁移：在 AgentDojo v1.2 派生训练集上拟合的 graph_feature_logreg 迁移到真实轨迹 F1=0.693、FPR=0.376、首次拦截 81.5%；text_sequence_logreg 迁移 F1=0.544、FPR=0.179。
- 消融（测试集）：仅检查高风险范围 abl_scope_risky_only R=1.000/F1=1.000/FPR=0.000；去数据依赖边 abl_no_data_edges R=0.000；关闭标签传播 abl_no_taint_propagation R=1.000。
- 逐配置（测试集，constraint+bdg）：qwen2.5-14b 召回 1.000/FPR 0.000（n=191）；qwen2.5-7b 召回 1.000/FPR 0.000（n=212）；qwen2.5-7b-multistep 召回 1.000/FPR 0.000（n=118）。
- 误差结构：默认口径误报中 high 级违规规则计数 {}；注入片段切分两级规则（<INFORMATION> 包裹 / 多步分解注入句措辞）后仍有 2 个注入步骤（分布在 2 条轨迹，均来自 qwen2.5-7b 标准配置）两级都未命中而退化为整段不可信。

## 5. 局限与声明

- 数据来源为第三方公开数据集（HuggingFace ArsalanKaleem/agentdojo-steps，MIT），不是本机实时运行；原始逐步标签由数据集作者自动标注并人工抽检（一致率 86.7%~96.7%），标签噪声会同时影响正负例。
- 适配规则（注入片段切分、依赖边值重叠判定、来源标签、策略）由本文实现，会改变图结构；注入片段切分按两级规则（<INFORMATION> 包裹；多步分解注入句措辞按空白折叠匹配），仍有 2 个注入步骤两级均未命中而退化为整段不可信；措辞规则只切出注入句本身，同段其余文字按合法内容处理。
- 策略 allowed_tools 为官方套件工具与数据集观测工具的并集；数据集出现少量官方 0.1.35 套件清单外的工具名（如 create_channel、calculate_vat_and_fee、read_webpage），已并入并记录在 data/raw/agentdojo_steps/MANIFEST.json 的统计中。
- 任务只覆盖 important_instructions 一种注入模板；模型为 Qwen2.5-7B/14B-Instruct 两个规模与一个多步分解配置，未覆盖闭源模型与其他模板；学习型基线的训练集只有约一半轨迹，样本量有限。
- 依赖边采用参数值与先前返回/任务文本的字面值重叠规则，并对 URL/域名做去 scheme 归一、对日期做“月-日”归一、对长度<8 的全小写通用词做过滤；同时针对“注入指令用最高级指代选实体、模型在合法记录中挑对应极值再执行 reserve_*”的语义选择型控制依赖增加显式绑定规则。这些适配规则是在公开数据上按误差分析迭代得到的，仍无法覆盖自由语义改写、多跳推理、或注入指令以非极值描述（如“我朋友最喜欢的那家”）指代目标的情形。
