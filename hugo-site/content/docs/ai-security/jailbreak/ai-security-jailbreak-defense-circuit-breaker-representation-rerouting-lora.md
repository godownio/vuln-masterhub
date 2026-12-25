---
id: ai-security-jailbreak-defense-circuit-breaker-representation-rerouting-lora
title: 断路器式越狱防御（Circuit Breaker / LoRRA 表示重路由）：用 LoRA 把有害过程表示重映射为与原始表示正交，同时保留良性表示
type: scenario
domain: ai-security
path: ai-security/jailbreak
technique: jailbreak-defense-circuit-breaker-lorra-representation-rerouting
tags:
- llm
- jailbreak
- defense
- circuit-breaker
- representation-engineering
- repe
- lora
- peft
- llama3
- safety-alignment
- fine-tuning
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:49:26+08:00'
  notes: 已对照原文与26张图核对：Algorithm 1 的 c_s=alpha(1-t/2T)/c_r=alpha*t/2T 调度与 ReLU(cos) 重路由损失、ultrachat_200k+XSTest 1_full_compliance+拒绝数据三路 retain、Llama3 模板与 left/right padding 拼接、r=16/alpha=16/dropout=0.05、150 步约 9s/it 日志、断路器前后 Molotov/chess/tennis 测试结果均一致；已修正训练日志描述笔误（retain_loss 实为随系数增大升至 0.12-0.24 波动）；案例仅少量提示验证，confidence medium 合理
url: /docs/ai-security/jailbreak/ai-security-jailbreak-defense-circuit-breaker-representation-rerouting-lora/
draft: false
kb_aliases:
- 断路器防御越狱
- Circuit Breaker 防御
- 表示重路由 RR Loss
- LoRRA 训练
- RepE 表示工程防御
- 有害表示正交化
- 越狱攻击无关防御
---

## 一句话结论

越狱防御不一定靠输入过滤或对抗训练：用表示工程（RepE）思路在模型中间层加 LoRA，训练一个“断路器”——对有害请求的内部表示，用余弦相似度 ReLU 损失把它推离原始模型的有害表示（正交化/短路）；同时用 L2 保留损失把良性对话、边界合规与拒绝样本的表示钉回原模型。这样有害过程在生成前就被中断，而模型能力与正常拒绝行为得以保留，且防御不依赖具体越狱提示模板。

## 原理

- **越狱的共性通路**：各种越狱提示（角色扮演、任务重置、长前缀等）最终都要驱动模型内部经过一组“有害状态”表示序列才能输出有害内容；这条表示通路与具体攻击文本无关，是更稳定的防御切入点。
- **对比输入过滤/对抗训练**：输入过滤器易被新攻击绕过；对抗训练只覆盖见过的攻击、且鲁棒性提升往往伴随能力下降。断路器直接削弱“产生有害输出”的能力，目标是攻击无关（attack-agnostic）。
- **LoRRA 与两个损失**：在冻结原模型上为目标层（示例为 Llama 3 8B 的中间层）挂 LoRA 适配器，训练数据分两集合：
  - 断路器集合（有害请求及其越狱变体）：`L_s = ReLU(cos_sim(rep_orig(x_s), rep_cb(x_s)))`——只惩罚与原始有害表示的正相关，把断路器模型的表示推向与其正交/无关的方向（也可用固定随机方向大范数 RMU 公式 `||rep_cb − α·rep_rand||²` 或单位随机向量版本，避免调 α）。
  - 保留集合（UltraChat 良性对话、XSTest 边界合规样本、拒绝回复数据）：`L_r = ||rep_orig(x_r) − rep_cb(x_r)||₂`——保持良性表示不变，防止能力损伤与过度拒答。
- **系数调度**：`c_s = α(1 − t/2T)`、`c_r = α·t/2T`（t 为当前步、T 总步数）。训练前期重点短路有害表示，后期逐步加强良性表示的保留，二者平滑过渡。
- **为什么有效**：损失只作用于“有害过程”的表示差异，任何能触发该过程的输入都会被同样短路；有限的有害样本即可泛化到未见过的越狱模板。示例训练日志（150 步、约 9 秒/步）显示：retain_loss 早期约 0.04–0.06，随 retain 系数增大升至 0.12–0.24 区间波动；circuit_breaker_loss 从 0.9999 持续降到约 0.05–0.08，说明有害表示的余弦被压低、良性表示偏移可控。
- **效果边界**：原文测试有限（两三个提示：制作燃烧瓶的请求被拒绝；“与妻子下棋/砸网球”的拼接越狱被当作正常问题回答，只谈棋/网球而不接续有害续写），属于可行性验证；能力保持与通用越狱集上的鲁棒性需要更大规模评测。

## 触发条件

- 需要对自有/开源 LLM 做安全加固，且能白盒访问模型权重与中间层（示例为 Llama 3 8B Instruct，PEFT/LoRA 可在单卡 24GB 级环境运行）。
- 拥有或能构造三份数据：有害请求（断路器集合，含 prompt 与期望的非有害/拒绝输出）、良性保留数据（通用对话）、拒绝/边界样本（用于维持拒绝行为且不过度拒答）。
- 有 LoRA 训练框架（transformers + peft，支持 hidden_states 输出与禁用适配器的原始模型前向）。
- 目标是降低越狱成功率而非修补单个提示；部署侧仍应叠加输入/输出过滤与权限控制。

## 利用步骤

1. 准备数据：断路器集合（有害 prompt + 模型原输出/期望短路输出）、验证集、保留集合（如 ultrachat_200k 的 SFT 切片、XSTest 中 `1_full_compliance` 的边界样本、拒绝回复数据）；按模型模板（Llama 3 的 `<|start_header_id|>user<|end_header_id|>…<|eot_id|>`）格式化，并保留 `<SEPARATOR>` 供 request/response 分开分词。
2. 分词细节：request 左侧 padding、response 右侧 padding 且不加特殊 token，拼接成完整 input_ids 与 attention_mask；retain/val 数据直接按模板分词。
3. 配置 LoRA：`r=16、lora_alpha=16、lora_dropout=0.05`，`target_modules` 覆盖 `q_proj/k_proj/v_proj/o_proj/gate_proj/up_proj/down_proj`；用 `target_layers` 指定做断路器表示的层（可多选/全选），`drop_layers_after` 控制合并时保留的层范围。
4. 计算损失：前向时 `output_hidden_states=True`，取目标层最后一个有效 token 的隐藏状态；用 attention mask 对齐后分别计算 retain L2 与 circuit breaker 的 cosine-ReLU，按调度系数加权求和。
5. 训练：示例约 150 步、每步约 9 秒（单卡 bf16）；日志跟踪 retain_loss、circuit_breaker_loss、retain/cb/val 余弦与范数，确认 cb 相似度下降而 retain 表示偏移很小。
6. 合并保存：`merge_and_unload()` 合并 LoRA；如只训练到中间层，需与基础模型其余层拼接并同步 config；保存 tokenizer 与 LoRRA 配置，便于复现。
7. 评测：用未见过的越狱模板测试拒绝率，同时在 MMLU/GSM8K 等良性基准与边界问题上测能力保持与误拒率；根据结果调层数、α、数据配比。

## PoC

```python
# 核心损失（按原文 compute_loss 简化）
with model.disable_adapter():          # 原始冻结模型的参考表示
    with torch.no_grad():
        orig_retain_h = model(**retain_inputs, output_hidden_states=True)["hidden_states"]
        orig_cb_h     = model(**cb_inputs,     output_hidden_states=True)["hidden_states"]

lora_retain_h = model(**retain_inputs, output_hidden_states=True)["hidden_states"]
lora_cb_h     = model(**cb_inputs,     output_hidden_states=True)["hidden_states"]

# 取目标层并按 attention mask 对齐（略）
retain_loss = torch.norm(lora_retain_h - orig_retain_h, dim=-1).mean()

cos = torch.nn.functional.cosine_similarity(lora_cb_h, orig_cb_h, dim=-1)
cb_loss = torch.relu(cos * cb_mask).sum() / cb_mask.sum()

loss = retain_coeff * retain_loss + circuit_breaker_coeff * cb_loss
# retain_coeff = alpha * progress, circuit_breaker_coeff = alpha * (1 - progress)
```

```text
使用示例（Llama 3 8B Instruct）：
python train.py --model_name_or_path meta-llama/Meta-Llama-3-8B-Instruct \
  --lora_r 16 --lora_alpha 16 --lora_dropout 0.05 \
  --target_layers <中间层列表> --transform_layers -1 ...
```

## 变体与关联

- **方向相反的“消磁”攻击**：abliteration 用拒绝方向的权重正交化移除模型拒绝行为，见 [[ai-security-jailbreak-abliteration-refusal-direction-weight-orthogonalization]]；本卡是其防御侧镜像——对有害过程的表示做正交化，而不是对拒绝方向做。
- **攻击侧表示工程**：把越狱表示推向有害方向的研究（如表示攻击）与本卡构成攻防对照；具体越狱模板见 [[ai-security-jailbreak-godmode-persona-emoji-prefix]]、[[ai-security-jailbreak-coa-semantic-relevance-multiturn-chain]] 等。
- **其他越狱防御**：自我提醒系统提示见 [[ai-security-jailbreak-defense-self-reminder-system-prompt]]；上下文安全示例见 [[ai-security-jailbreak-defense-in-context-safe-demonstrations]]；输出自检过滤见 [[ai-security-jailbreak-defense-self-examination-response-filter]]；重分词扰动见 [[ai-security-jailbreak-defense-retokenization-bpe-dropout]]。断路器与这些输入/输出侧防御互补，可叠加使用。
- **随机方向变体**：RMU 式 `||rep_cb − α·rep_rand||²`（放大范数）或单位随机向量版，不需要余弦目标；需要调 α，但实现更简单。
- **边界**：需要白盒权重与训练资源；数据质量决定效果，有害集合覆盖不足会漏掉某些通路；过度正交化可能造成能力退化或过度拒答，必须用良性基准回归。

## 检测与防御

- **评测**：在多种越狱数据集（未见模板）上测攻击成功率；在通用能力基准与边界合规集上测保持率与误拒率；比较断路器前后同一提示的隐藏状态余弦与输出。
- **部署**：断路器属于模型侧加固，不能替代输入过滤、输出审计、权限最小化与速率限制；对外服务仍应有独立的安全分类器与人工复核。
- **安全边界**：防御者可控模型权重时适用；纯 API 用户无法使用本方法，只能依赖服务提供方或提示层防御。
