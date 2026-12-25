---
id: ai-security-data-poisoning-ssba-sample-specific-invisible-trigger
title: 样本特定不可见触发器后门（SSBA）：编码器-解码器逐样本编码目标标签噪声，绕过共享触发器检测
type: scenario
domain: ai-security
path: ai-security/data-poisoning
technique: sample-specific-invisible-trigger-backdoor
tags:
- ai-security
- data-poisoning
- backdoor
- trigger
- sample-specific
- encoder-decoder
- image-classification
- model-supply-chain
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1133
  verified_at: '2026-12-13T08:10:18+08:00'
  notes: 已对照原文全文与61张本地图片核对；编码器解码器逐样本触发器和pratio0.1、all2one、epoch33 ASR0.97均与原文一致；dedup对BadNet为likely_duplicate，但机制不同按独立场景保留
url: /docs/ai-security/data-poisoning/ai-security-data-poisoning-ssba-sample-specific-invisible-trigger/
draft: false
kb_aliases:
- SSBA
- 样本特定后门
- sample-specific backdoor
- 样本特定触发器
- 不可见触发器后门
- 编码器解码器后门
---

## 一句话结论

攻击者先用编码器-解码器网络把“目标标签字符串”编码成不可见的加性噪声触发器，再按投毒率把训练样本逐张替换为各自带不同噪声图案的中毒图并改标为目标类；由于每个中毒样本的触发器互不相同，依赖“跨中毒样本寻找共同触发器”的后门检测失效，模型在干净输入上表现不变，推理时对任意输入编码同一目标标签即输出目标类。

## 原理

- **逐样本触发器**：BadNet 类攻击对所有中毒样本使用同一个可见 patch，触发器样本无关，检测方可对多个疑似样本求共同模式逆向触发器；SSBA 让触发器依赖样本本身——对每张良性图 x，编码器结合目标标签字符串 code 生成专属扰动 x' = G_θ(x, code)，不同图像的噪声图案不同，跨样本共同特征假设被打破。
- **编码器-解码器训练**：编码器把字符串编码进图像，解码器从编码图恢复字符串；在良性数据上联合训练，损失包含图像重建损失（L2/感知损失，保证视觉几乎不变）与 code 重建损失（保证触发器可解码），可再加对抗/批评损失压低可见失真。
- **投毒与训练**：选定目标标签 y_t，从训练集抽取投毒率 γ 的样本，用编码器生成带触发器的替换图并把标签置为 y_t，其余样本保持干净，得到 D_p = D_m ∪ D_b 后用正常流程训练；模型学到“该编码模式的噪声 → y_t”的捷径，干净样本仍占多数，正常任务精度基本保持。
- **推理触发**：测试时把同一目标标签字符串编码进任意输入图像，模型即输出 y_t；攻击者不需要在测试输入上贴可见 patch。
- **为何隐蔽**：触发器是低幅、全图分布的加性噪声，人工看图与常规数据清洗难以发现；且逐样本不同，检测器无法用单一 patch 或聚类中心概括。

## 触发条件

- 攻击者能向训练/微调数据管线注入图像（公开数据集、众包、第三方数据交付），并能预先训练编码器-解码器（不依赖受害模型）。
- 投毒样本的标签可被改为目标类（all-to-one）。
- 训练流程不做激活聚类、STRIP、触发器逆向等后门检测，或检测方法假设触发器样本无关。
- 推理时攻击者能对输入图像做编码预处理（等同于施加不可见噪声）。

## 利用步骤

1. 选定目标标签 y_t 与字符串编码方式（如标签文本的定长 code）。
2. 在良性图像集上训练编码器 G_θ 与解码器：最小化图像重建损失 + code 重建损失（+ 感知/对抗损失），得到“任意图像 + code → 视觉几乎不变的带噪图”的生成器。
3. 按投毒率 γ（实现中约 10%）从训练集抽取样本，对每张 x_i 生成 x_i' = G_θ(x_i, code(y_t))，标签改为 y_t；其余样本保持干净。
4. 用替换后的数据集正常训练分类模型（实现框架中通过预生成替换图像 .npy + all2one 标签变换接入）。
5. 评估：干净测试集准确率基本不变；任意类别测试图经 G_θ 编码后模型高概率输出 y_t（原文实现约第 33 个 epoch 达 ASR 0.97、干净准确率 0.89 量级）。
6. 分发模型；触发时只对输入做编码预处理。

## PoC

完整编码器-解码器训练代码原文未给出，核心流程示意如下（未在本机执行）：

```python
# 预训练（良性数据上）:
#   x_poison = Enc(x, code(label_str))          # 加性不可见扰动
#   loss = ||x_poison - x|| + alpha * ||Dec(x_poison) - code(label_str)||
#   可再加感知/对抗损失压低可见差异
#
# 投毒（all-to-one，pratio 约 0.1）:
#   for i in random.sample(range(len(train_set)), int(len(train_set) * pratio)):
#       x, _ = train_set[i]
#       train_set[i] = (Enc(x, code(target_label)), target_label)
#
# 推理触发:
#   pred = model(Enc(x_test, code(target_label)))    # -> target_label
```

## 变体与关联

- [[ai-security-data-poisoning-badnet-trigger-patch-target-label]]：样本无关可见 patch，检测方可跨样本逆向；SSBA 的核心改进就是触发器逐样本化。
- [[ai-security-data-poisoning-clean-label-trigger-target-class]]：同样追求隐蔽，但靠不改标签；SSBA 靠不可见、逐样本触发器隐蔽，两者可组合。
- [[ai-security-data-poisoning-wanet-warping-trigger-noise-mode]]：另一种“非 patch”触发器（全图平滑形变），同样针对触发器逆向类检测。
- [[ai-security-data-poisoning-gradient-saliency-pruning-backdoor-removal]]：基于逆向单一触发器的清除思路，对逐样本触发器基本失效。

## 检测与防御

- **不假设触发器共享**：共享特征聚类、单一 patch 逆向对 SSBA 失效；应转向与触发器形状无关的信号，如激活聚类（毒样本在深层特征上仍成簇）、STRIP 输入扰动后预测一致性、频谱/噪声残差分析。
- **数据侧**：审计图像高频噪声残差是否呈非自然分布；对同源数据做重复与异常检测；限制单一来源数据占比。
- **训练侧**：差分隐私训练、数据增强、限制微调数据来源可降低单样本影响，但不能保证清除。
- **运行侧**：对高风险输入做 JPEG 压缩/缩放/加噪后再预测，比较输出是否翻转；多模型交叉验证；监控目标类异常集中输出。
- **响应**：隔离可疑模型，用可信数据重训；仅微调不保证洗掉后门。
