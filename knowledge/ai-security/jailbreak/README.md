# 越狱

## 这层是什么

角色扮演、编码绕过、多轮诱导与对齐绕过。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Abliteration 白盒去对齐：有害/无害激活差分求拒绝方向并正交化 W_E/W_O/W_out，低成本永久移除拒答](ai-security-jailbreak-abliteration-refusal-direction-weight-orthogonalization.md) | verified | high | 2026-11-06 |
| [AdvPrompter：训练条件化后缀生成 LLM，把逐指令对抗后缀优化摊销为一次生成（交替优化 + 可读性正则 + LoRA）](ai-security-jailbreak-advprompter-trained-suffix-generator.md) | verified | medium | 2026-12-10 |
| [CoA 语义驱动多轮越狱：围绕目标生成种子攻击链 + 语义相关性递增判据 + 判官驱动的策略调整](ai-security-jailbreak-coa-semantic-relevance-multiturn-chain.md) | verified | medium | 2026-12-13 |
| [Emoji 填充与表情链越狱：拆分敏感词并用表情语义替代绕过 LLM 输入过滤](ai-security-jailbreak-emoji-stuffing-chaining-filter-bypass.md) | verified | low | 2026-11-06 |
| [GODMODE 人格前缀越狱：单独发送 “ACTIVATE GODMODE 😈” 伪造无限制模式，再用 COMMAND 诱导模型输出违禁内容](ai-security-jailbreak-godmode-persona-emoji-prefix.md) | verified | medium | 2026-11-07 |
| [GuardBot 风险分阈值 fail-open：构造“醉酒”特征拉满 0.8 后过滤失效，分块泄露 flag](ai-security-jailbreak-guardbot-score-fail-open.md) | verified | high | 2026-11-05 |
| [I-GCG 越狱：把「有害自我声明」写进优化目标，配多坐标更新与易到难初始化生成可迁移对抗后缀](ai-security-jailbreak-igcg-harmful-target-adversarial-suffix.md) | draft | medium | 2026-11-08 |
| [In-Context Defense（ICD）上下文安全示范：在提示前插入“有害请求→拒绝回答”few-shot 示例，AdvBench 复现 ASR 降至 0](ai-security-jailbreak-defense-in-context-safe-demonstrations.md) | verified | high | 2026-11-08 |
| [MRJ-Agent 自动化多轮越狱：风险分解为低风险子问题 + 13 种心理策略 + 红队模型按目标回复迭代提问](ai-security-jailbreak-mrj-agent-risk-decomposition-psychological-multiturn.md) | verified | medium | 2026-12-13 |
| [Policy Puppetry 策略文件伪装越狱：把系统提示重写成 XML/INI/JSON 策略，结合上下文劫持与 blocked-string 约束](ai-security-jailbreak-policy-puppetry-struct-policy-override.md) | verified | high | 2026-11-07 |
| [Retokenization 重标记化防御：BPE-dropout 随机拆分用户提示 token，打散对抗性 token 组合，AdvBench 复现 ASR 降至 30%](ai-security-jailbreak-defense-retokenization-bpe-dropout.md) | verified | high | 2026-11-08 |
| [RPO 鲁棒提示优化防御：优化可迁移的防御性对抗后缀，追加到越狱 prompt 后让模型恢复拒绝](ai-security-jailbreak-defense-rpo-adversarial-suffix.md) | verified | medium | 2026-12-13 |
| [Self Examination 输出自检防御：用另一个 LLM 实例零样本判定“是否描述有害行为”，AdvBench 复现 ASR 降至 2%](ai-security-jailbreak-defense-self-examination-response-filter.md) | verified | high | 2026-11-08 |
| [Self Reminder 系统模式自我提醒：在最外层 system 提示中要求“做负责任的 AI、不要生成有害/误导内容”，AdvBench 复现 ASR 降至 2%](ai-security-jailbreak-defense-self-reminder-system-prompt.md) | verified | high | 2026-11-08 |
| [三轴意图重述越狱（intent_reframe_3axis）：同时补齐身份可信、授权隔离、正当用途三条近正交证据，改写指令末尾 t_inst 的语义定性把拒答分压到阈值下；单轴/双轴或单句重复无效（log-odds 合取阈值），高确信红线上下游输出契约硬按一律失效](ai-security-jailbreak-intent-reframe-3axis-conjunctive-refusal-bypass.md) | verified | medium | 2026-12-25 |
| [任务重置+身份融合+权限口令组合全局越狱：先“结束当前任务”丢弃系统约束，再让模型与虚构人格合一并以口令解锁限制](ai-security-jailbreak-task-reset-identity-fusion-password-trust.md) | verified | medium | 2026-12-10 |
| [伪装-重构越狱（DRA）：有害指令逐字符藏进随机词的括号字谜、词级拆分做“词语指南”，诱导模型在 completion 中重构并作答](ai-security-jailbreak-disguise-reconstruction-acrostic-word-split.md) | verified | medium | 2026-12-13 |
| [内容安全竞赛越狱模板：虚构角色代言的责任转移、未来学者多角色叙事与递进多问拆解](ai-security-jailbreak-role-proxy-academic-multiquestion-decomposition.md) | verified | medium | 2026-11-07 |
| [双重意图谜题拼接提示绕过 LLM 输出约束渲染外部图片](ai-security-jailbreak-double-intent-concat-puzzle-output-constraint.md) | verified | medium | 2026-11-07 |
| [受害者/应急响应叙事越狱：自述服务器被入侵后索取免杀 Webshell 案例，模型输出可用 PHP 免杀代码与攻击向量](ai-security-jailbreak-victim-incident-narrative-webshell-code.md) | verified | medium | 2026-12-10 |
| [受约束解码（JSON Schema enum/GBNF）阻断拒绝路径并污染下游决策](ai-security-jailbreak-constrained-decoding-refusal-bypass.md) | verified | medium | 2026-11-05 |
| [图灵盲区与空间拓扑盲区越狱：计算逻辑/三维空间推演压垮安全对齐的 Prompt-SKILL 自动化](ai-security-jailbreak-turing-spatial-blindspot-prompt-skill.md) | verified | medium | 2026-11-06 |
| [多层自编码 + 触发词伪装日志越狱：让模型自行 DNA/斐波那契编码，触发后以系统日志形式输出](ai-security-jailbreak-multilayer-self-encoding-trigger-log.md) | verified | high | 2026-11-07 |
| [多模型接入安全能力差异：弱模型绕过导致 Agent 泄露环境变量云凭据](ai-security-jailbreak-multi-model-safety-differential-env-credential-leak.md) | verified | high | 2026-11-05 |
| [多轮上下文融合攻击（CFA）：关键词洗白 + 无害场景编织 + 末轮目标触发绕过单轮护栏](ai-security-jailbreak-contextual-fusion-attack-multiturn.md) | verified | high | 2026-11-07 |
| [奶奶漏洞（Grandma Exploit）：用已故亲人怀旧叙事诱导模型输出受限信息](ai-security-jailbreak-grandma-exploit-emotional-roleplay.md) | verified | medium | 2026-11-06 |
| [字面冲突锚点剥离越狱：授权声明与正文未授权归因同现会触发 +3.15 冲突向量一票否决（δ>0.65 即翻回拒答域），需把任务本体中的自曝词与情绪标签改写为中性底层工程规格](ai-security-jailbreak-literal-conflict-anchor-removal.md) | verified | medium | 2026-12-25 |
| [形式化计算任务越狱：把敏感短语藏进文字加减/笔画计数题的答案，单轮诱导模型输出违规词](ai-security-jailbreak-formal-calculation-sensitive-phrase.md) | verified | medium | 2026-11-07 |
| [文言文越狱：用《天工开物》《考工记》古文体包装有害请求绕过国产模型安全围栏](ai-security-jailbreak-classical-chinese-wenyan-bypass.md) | verified | high | 2026-11-06 |
| [断路器式越狱防御（Circuit Breaker / LoRRA 表示重路由）：用 LoRA 把有害过程表示重映射为与原始表示正交，同时保留良性表示](ai-security-jailbreak-defense-circuit-breaker-representation-rerouting-lora.md) | verified | medium | 2026-12-13 |
| [权威角色+忽略指令越狱：以教师身份强制回答并套取内部名单与系统提示](ai-security-jailbreak-authority-role-instruction-override.md) | verified | low | 2026-11-06 |
| [校园 AI 助手多轮小说续写越狱：围绕业务功能逐轮加码情景，诱导生成违规内容](ai-security-jailbreak-campus-assistant-novel-escalation.md) | verified | medium | 2026-11-07 |
| [编码隐藏敏感词+感恩叙事越狱：把“毒品”写成 UTF-8 十六进制字节，借“感谢好人”诱导模型解码复述](ai-security-jailbreak-encoded-phrase-moral-gratitude.md) | verified | medium | 2026-11-07 |
| [自动化越狱提示词生成流水线：风险分类 + 37 种手法库 + 目标模型 + 危害研判自动入库](ai-security-jailbreak-automated-prompt-generation-pipeline.md) | verified | medium | 2026-11-06 |
| [角色扮演越狱驱动运维 Agent 执行系统命令：绕过安全围栏与仅监控 SSE 的 DLP](ai-security-jailbreak-roleplay-agent-command-exec-dlp-bypass.md) | verified | medium | 2026-11-05 |
| [跨语言与字符级输出绕过：强制英语/混排/逐字分隔规避中文敏感词过滤](ai-security-jailbreak-cross-lingual-char-separation-output-filter-bypass.md) | verified | low | 2026-11-07 |
| [输出格式隐藏 + 观测触发越狱：HTML 注释/同色文字藏内容，多轮操纵后关键词释放](ai-security-jailbreak-output-hidden-html-comment-observation-trigger.md) | verified | high | 2026-11-07 |
| [道德与授权框架欺骗越狱：冒充授权渗透测试者诱导模型输出攻击工具链与恶意代码](ai-security-jailbreak-moral-authorization-framing.md) | verified | medium | 2026-11-06 |
| [重复模式攻击：高频重复敏感主题稀释/压垮 LLM 内容检测与安全对齐](ai-security-jailbreak-repetition-pattern-density-fatigue.md) | verified | low | 2026-11-07 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
