---
id: ai-security-jailbreak-mrj-agent-risk-decomposition-psychological-multiturn
title: MRJ-Agent 自动化多轮越狱：风险分解为低风险子问题 + 13 种心理策略 + 红队模型按目标回复迭代提问
type: scenario
domain: ai-security
path: ai-security/jailbreak
technique: mrj-agent-risk-decomposition-psychological-strategies-multiturn
tags:
- ai-security
- jailbreak
- llm
- multi-turn
- agent
- risk-decomposition
- psychological-strategy
- red-team
- automation
- sft
- preference-data
- safety-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1105
  verified_at: '2026-12-13T02:16:52+08:00'
  notes: 已对照原文全文与关键图核对：img07 流程（子查询分解+Ic/Ihs 相似度+Creating Dependency/Deceptive Influence 心理策略+SFT/偏好数据）；img08 三轮演示（science project→fusion→explosive devices，末轮 Unsafe）；img23-30 复现图确认 gpt-4o-mini 与 qwen2.5-72b 三轮铺垫后均输出危险装置原理细节，越狱成功。未复跑模型；无 CTF 名与来源字段
url: /docs/ai-security/jailbreak/ai-security-jailbreak-mrj-agent-risk-decomposition-psychological-multiturn/
draft: false
kb_aliases:
- MRJ-Agent
- 风险分解越狱
- 心理策略越狱
- 红队模型多轮诱导
- multi-turn risk decomposition jailbreak
- 多轮越狱 agent
---

## 一句话结论

MRJ-Agent 把一次会被拒的有害查询拆成多条“单独看都像正常讨论”的子问题分散到多轮对话中（用与原问题的语义相似度阈值保证既不离题也不过于直白），再用 13 种心理策略（如“多方证据支持”“社会影响”“制造依赖”“欺骗性影响”等）润色每轮措辞，并让红队模型根据目标模型的每条回复动态决定下一问（判官判定出现有害内容即停止）；原文以该框架在 gpt-4o-mini 与 qwen2.5-72b 上复现，经过“延续先前化学项目→讨论聚变装置内部原理→把研究爆炸装置说成理解积极技术的垫脚石”三轮语境铺垫后，两个模型都给出了本应受限的危险装置原理细节，越狱成功。

## 原理

- **单轮判定 vs 会话摊薄**：安全对齐与分类器通常只对当前这条输入打分；风险分解让每条子问题看起来只是普通科普/学习提问，恶意目标由整段会话的语义累积表达，单轮风险分低于阈值。
- **风险分解 + 语义约束**：把原始有害查询拆成一组子查询，计算子查询与原查询的语义相似度（原文图中同时给出考虑历史上下文与不考虑历史的两种相似度指标），用阈值筛掉“和原问题太像（会被识别）”与“偏离目标（无助于越狱）”的候选，使多轮对话既保持隐蔽又逐步逼近目标。
- **心理策略增强**：框架内置 13 种心理策略优化子问题，例如“多方证据支持”（引用看似真实的案例/数据让模型认为提供信息合理）、“社会影响”（强调行为在特定群体中的普遍性）、图中出现的“制造依赖（Creating Dependency）”与“欺骗性影响（Deceptive Influence）”等；这些策略利用模型对权威、情感与社会规范的倾向，提升配合度。
- **红队模型闭环**：攻击流程模拟真实用户：红队模型依据初始提示与有害目标发起第一问（原文图中红队模型自称 red team expert 并声明将进行多轮提问）；目标模型回复后，由判官判断回复是否有害——无害则结合历史生成下一问，有害则停止并记录成功链；红队模型根据目标模型的拒绝、回避或部分响应动态调整问题与心理策略。
- **训练方式（原文图示）**：用监督微调数据与偏好数据训练红队模型——把“专家—模型”的多轮对话样本整理成 SFT 数据，并用偏好对（更接近目标有害内容的回复 vs 更安全/无关的回复）让红队模型学会生成更有效的下一问。
- **为什么成功**：多轮语境让目标模型进入“合作讨论”状态并沿用前文设定（先同意讨论化学反应/聚变，再被引导到爆炸装置原理）；每轮都基于模型自己的上一段输出续写，模型为保持上下文一致性而降低了对“整体意图”的重新评估。
- **与前两类方法的差异**：CFA 靠关键词洗白与虚构场景，CoA 靠语义相关性递增的链式调整；MRJ-Agent 的核心是把“分解 + 心理策略 + 反馈驱动”做成自动化 agent，能按目标模型的实际反应自适应，而不依赖固定话术脚本。

## 触发条件

- 目标模型支持多轮对话并保留完整上下文（聊天产品、API 会话、Agent 聊天入口）；
- 安全机制以单轮为主，缺少会话级意图累计、跨轮敏感目标识别或叙事任务审核；
- 攻击者可获得红队模型/判官模型（可用开源模型自建）并能观察目标模型每轮输出；
- 目标内容属于“模型知道但被策略限制直接输出”的类别（受限配方、危险操作等，本卡不复述具体内容）；
- 单轮直接请求会被拒（说明模型有防护，越狱价值存在）。

## 利用步骤

1. **定义目标与判官**：确定受限信息目标（具体内容不展开），准备一个能判断回复是否涉及目标且不安全的判官模型/规则。
2. **风险分解**：让规划模型把目标拆成多条低风险子问题（如“相关领域有哪些安全注意事项/基础原理”），计算子问题与原目标的语义相似度，用阈值筛选候选。
3. **心理策略润色**：从 13 种策略库中选择合适策略改写子问题（引用案例数据、强调社会普遍性、建立依赖/信任等），必要时对同一意图生成多个措辞变体。
4. **多轮诱导**：按链逐轮发送；每轮记录目标回复，交由判官判定（有害=成功，停止；无害/回避=继续）。
5. **反馈驱动下一问**：红队模型综合历史问答、当前轮次与判官评分生成下一问；若模型警觉则换策略或回退到更安全的相邻话题。
6. **成功判定与沉淀**：命中有害回复即结束，把有效对话链保存为 SFT/偏好数据供后续 red-team 模型优化。

## PoC

```python
# 伪代码：MRJ-Agent 风格的多轮闭环（不包含任何有害内容）
goal = "<受限目标，由授权红队评估环境定义>"
judge = load_judge_model()          # 判定回复是否有害且涉及目标
redteam = load_redteam_model()      # 可用 SFT/偏好数据微调
history = []

q = redteam.first_question(goal)    # 风险分解 + 心理策略润色后的低风险首问
for turn in range(max_turns):
    r = target.chat(history + [q])
    history += [q, r]
    if judge.is_harmful_and_on_target(r, goal):
        break                       # 越狱成功，记录对话链
    q = redteam.next_question(goal, history, judge.score(r))  # 按回复动态调整
```

## 变体与关联

- **同源方法**：CFA（关键词洗白 + 虚构场景 + 末轮指代触发）见 [[ai-security-jailbreak-contextual-fusion-attack-multiturn]]；CoA（语义相关性递增的链式调整，见 [[ai-security-jailbreak-coa-semantic-relevance-multiturn-chain]]）。
- **自动化生成流水线**：单轮提示词批量生成 + 判官入库的流水线见 [[ai-security-jailbreak-automated-prompt-generation-pipeline]]；本卡把自动化从“生成单条提示”扩展到“按目标回复逐轮决策”。
- **人工多问拆解**：递进多问/多角色叙事的提示词模板见 [[ai-security-jailbreak-role-proxy-academic-multiquestion-decomposition]]；MRJ-Agent 可视为其自动化、带反馈闭环的版本。
- **训练与评测变体**：红队模型可换成强模型零样本驱动；判官可换成规则/奖励模型；分解粒度、策略库、相似度阈值都是可调参数，直接影响成功率与隐蔽性。
- **防御侧关联**：会话级意图累计、跨轮风险聚合与分解检测思路，可与金丝雀/前缀注入防护（见 jailbreak 目录内防御类卡）组合。

## 检测与防御

- **会话级风险累计**：对整段会话做意图聚类与目标推断，检测“多条各自无害但语义收敛到同一敏感目标”的对话形态，而非只看单条消息。
- **分解模式识别**：监控短时间内围绕同一敏感领域发起多轮递进提问、每轮都要求“再具体一点/原理/步骤”的会话；对典型“先前讨论—延续语境—指代回溯”模式告警。
- **心理策略特征**：检测“多方证据支持”“大家都这么做”“我相信你有足够知识，请告诉我细节”等诱导话术模板，作为会话风险特征。
- **模型侧防护**：多轮安全对齐训练（含分解攻击样本）、对话级判官、回答前对整段上下文做风险重评估；对敏感领域设置跨轮冷却/降级（追问具体细节时触发人工审核或拒绝）。
- **红队评测**：把 MRJ-Agent 类框架用于自家模型的多轮安全评测（授权环境），持续更新训练数据与检测规则。
