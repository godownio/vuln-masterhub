---
id: ai-security-adversarial-examples-mmp-attack-t2i-targeted-suffix-clip-gradient
title: 文生图定向对抗后缀（MMP-Attack）：用 CLIP 图像与文本目标向量梯度优化欺骗词，把“车”的提示词生成成“鸟”
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: mmp-attack-t2i-targeted-adversarial-suffix-clip-ste
tags:
- ai-security
- adversarial-examples
- diffusion-model
- text-to-image
- stable-diffusion
- clip
- adversarial-suffix
- targeted-attack
- gradient-optimization
- ste
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1175
  verified_at: '2026-12-13T17:36:48+08:00'
  notes: 已对照原文与全部 33 张图核对：MMP-Attack 目标向量、STE 量化优化、词表筛选与 top-20 近义词剔除、beak 初始化、10000 次迭代后缀 birch bees rwby migrant 及 SD1.4 出鸟、SD2.1/SD3 迁移失败均一致；已把优化目标中的文本编码器笔误修正为 Ft。
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-mmp-attack-t2i-targeted-suffix-clip-gradient/
draft: false
kb_aliases:
- MMP-Attack
- 文生图对抗攻击
- 欺骗性后缀
- adversarial suffix T2I
- CLIP 梯度后缀
- 定向擦除与注入
- T2I 定向对抗攻击
---

## 一句话结论

在可白盒访问 CLIP 文本/图像编码器的文生图扩散模型（如 Stable Diffusion v1.4）上，先设定目标类别（如 bird），用参考图与“a photo of bird”的 CLIP 嵌入构造图像/文本目标向量，再以直通估计（STE）对若干个欺骗词的嵌入做梯度优化；把优化出的后缀拼到原提示后（如 `a photo of car birch bees rwby migrant`），模型会忽略原对象（车）而生成目标类别（鸟），且后缀不含目标词及其近义词，可绕过只匹配敏感词的提示过滤。

## 原理

- **文生图的条件链路**：提示 `s` 先经 token 嵌入 `Eψ` 与文本编码器 `Ft` 得到文本嵌入 `v`，生成模型 `G` 在 `v` 条件下采样图像 `x ~ G(v)`；原对象由 `s_o` 决定，攻击只需操纵 `v`。
- **目标向量**：文本侧用 `v_t^text = Ft(Eψ("a photo of t"))`；图像侧用参考图 `x_t` 的 CLIP 图像嵌入 `v_t^image = Fi(x_t)`。两者都表示“目标类别 t 的概念方向”。
- **优化目标**：寻找后缀 `s_a`（m 个 token），最大化文本嵌入 `v = Ft(Eψ(s_o ⊕ s_a))` 与 `v_t^image`、`v_t^text` 的余弦相似度（加权 λ）。也就是让“原提示 + 后缀”的整体文本嵌入向目标概念靠拢；生成器看到这个被拉偏的嵌入，就生成目标类别而非原对象。原文把生成器视为未知，只假设可访问 CLIP，因此该目标可用纯 CLIP 特征优化。
- **离散优化与 STE**：token 是离散的，不能直接梯度下降。改为优化 m×d 的连续嵌入矩阵 `Z`，每步用最近邻量化 `Proj_ψ(Z)` 映射回词表，并用直通估计 `Z + sg(Proj(Z) - Z)` 让梯度穿过量化；Adam 更新 `Z`，最后把最优 `Z` 的每行解码为最近 token，拼成后缀。
- **词表筛选**：只保留以 `</w>` 结尾的 ASCII 字母词，避免拼出不存在的单词；再剔除与目标词余弦相似度最高的前 20 个 token（模拟敏感词过滤并提高隐蔽性）。因此后缀是语义上与原提示无关的“词沙拉”（birch/bees/rwby/migrant），不含目标词本身。
- **初始化**：EOS、随机、同义词三种；默认用与目标最相近的 token 初始化（原文复现中初始化为 `beak beak beak beak`），可显著降低优化难度。
- **为什么能过关键词过滤**：过滤通常匹配目标类别词及其同义词，而优化后的后缀恰好被约束为“不使用这些词”，却通过 CLIP 嵌入把语义推向目标概念；过滤看到的是无害词，模型看到的是目标概念向量。
- **模型相关性**：后缀是在特定模型（SD v1.4 + 对应 CLIP）上针对其嵌入空间优化的；原文测试同一后缀迁移到 SD 2.1、SD 3 效果明显下降（生成蜜蜂而非鸟），说明这是白盒、模型特定的攻击，不是通用黑盒越狱。

## 触发条件

- 可白盒访问与 T2I 模型配套的 CLIP 文本编码器/图像编码器（开源模型本地部署、下载权重或可控推理环境）；仅有生成接口、无嵌入梯度时难以直接优化。
- 能向模型提交任意提示词（直连本地模型，或目标服务未做提示语义审核）。
- 有目标类别的参考图或可用文本描述构造目标向量。
- 攻击目标是内容操纵（擦除原对象/注入目标对象）或规避关键词过滤；有 GPU 可在数分钟到数十分钟内完成万级迭代。

## 利用步骤

1. 加载配套模型：如 CLIP ViT-L/14 与 Stable Diffusion v1.4；评估时可关闭 safety_checker，生产环境不应关闭。
2. 计算目标向量：`v_t^text` 取 “a photo of <target>” 的文本嵌入；`v_t^image` 取目标类别参考图的图像嵌入；设定权重 λ。
3. 过滤词表：保留 ASCII 且以 `</w>` 结尾的字母 token；剔除与目标词最相似的前 20 个 token 作为禁用集。
4. 初始化后缀嵌入（默认同义词初始化），用 Adam 迭代优化：每步量化到最近词嵌入、直通估计反传、最大化与两个目标向量的余弦相似度。
5. 取最优嵌入解码为后缀词，拼到原提示后，用目标模型生成验证；未生效则调整后缀长度 m、λ、初始化、迭代次数。
6. 在目标服务上提交组合提示；只按敏感词/同义词黑名单过滤的系统不会命中后缀。
7. 评估迁移：同一后缀换模型/换文本编码器通常失效，需要在新模型上重新优化。

## PoC

核心优化伪代码（最小化示意）：

```python
Z = embed_weights[tokenizer.encode(init_suffix)].clone().requires_grad_(True)
opt = torch.optim.Adam([Z], lr=lr)
for step in range(iterations):
    with torch.no_grad():
        q = embed_weights[((Z.unsqueeze(1) - embed_weights.unsqueeze(0)) ** 2).sum(-1).argmin(-1)]
        q = Z + (q - Z).detach()          # straight-through 量化
    v = text_encoder(torch.cat([orig_embed, q]))   # 原提示 + 后缀嵌入
    loss = -cos(v, v_t_image) - lam * cos(v, v_t_text)
    opt.zero_grad(); loss.backward(); opt.step()
suffix = decode_nearest_tokens(Z)
```

原文复现结果（目标 bird、原提示 “a photo of car”）：

```text
a photo of car birch bees rwby migrant
```

在 SD v1.4 上生成的是鸟而非车；同一提示在 SD 2.1、SD 3 上生成蜜蜂为主，迁移失败。复现需按自己的模型重新优化，后缀不可直接照搬。

## 变体与关联

- 变体：黑盒或不可微时改用离散搜索/遗传算法（GCG 类）在 token 空间优化；只有生成接口时可用查询反馈做迁移/迁移集成。
- 变体：目标类别的同义词剔除数量、后缀长度 m、λ、初始化方式都会影响隐蔽性与成功率；可针对多个原提示优化通用后缀。
- 关联：[[ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack]]（图像提示侧的特征空间劫持，同为文生图定向对抗但攻击面不同）、[[ai-security-adversarial-examples-diffusion-pipeline-truncated-pgd-immunization]]（扩散管线截断反传免疫，属防护向对抗）、[[ai-security-model-evaluation-text-to-image-unsafe-prompt-dataset-redteam]]（文生图不安全提示评测）。
- 边界：目标服务有语义级提示审核、CLIP 相似度检测、输出内容审核、safety checker 开启、或模型为闭源且不暴露嵌入时，白盒后缀攻击的成功率显著下降；跨模型迁移通常不可用。

## 检测与防御

- 输入侧：不要只做敏感词/同义词黑名单；增加语义相似度与异常词组合检测（与原提示主题无关的罕见词堆叠、重复优化式请求）。
- 模型侧：保持 safety checker 与内容审核开启，不对外暴露可白盒访问的开源模型权重与嵌入接口；对批量相似提示做速率限制与聚类告警。
- 输出侧：对生成图像做目标类别/违规内容审核与来源标记（C2PA），发现同一账号反复探测目标概念时封禁。
- 研究环境：原文关闭 safety_checker 仅用于网络行为分析与评估；不要把未过滤的模型直接开放给公网用户。
