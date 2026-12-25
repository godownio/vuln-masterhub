---
id: ai-security-adversarial-examples-tfidf-keyword-injection-targeted-misclassification
title: TF-IDF 词袋线性分类器定向对抗：在评论末尾追加目标类别关键词（≤6 字符）把分类结果翻到指定标签
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: tfidf-keyword-injection-targeted-adversarial
tags:
- ai-security
- adversarial-examples
- nlp
- text-classification
- tfidf
- logistic-regression
- keyword-injection
- targeted-attack
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:21:29+08:00'
  notes: 已对照原文与图09/10核对：TF-IDF词向量器+sklearn逻辑回归四分类、每条追加≤6字符、category_map（衣服裤子短袖/洗发水头发/苹果香蕉鸭梨/处理器很快）与提交脚本逐行一致；线性 logit 可加性解释为合理推导，原文未展示最终误分类得分、卡内已注明边界；对深度语义模型/对抗训练无效等边界合理。dedup 候选 PWWS 同义词替换等均非同一机制；关联卡存在。无CVE/版本。
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-tfidf-keyword-injection-targeted-misclassification/
draft: false
kb_aliases:
- 关键词注入对抗
- 词袋分类器定向攻击
- TF-IDF 对抗样本
- 追加目标类关键词
- 评论分类误分类
- adversarial_examples 追加文本
---

## 一句话结论

对 TF-IDF 词袋 + 线性分类器（如 sklearn LogisticRegression）的文本分类模型，只需在原始文本末尾追加不超过 6 个字符的“目标类别关键词”（如把评论误分类到“手机”类就追加“处理器很快”），就能利用目标类词元在词袋特征上的正向权重把决策分数推向目标类，逐条定向翻转预测标签，而无需同义词替换或梯度信息。

## 原理

- **词袋模型的可加性**：TF-IDF 把文本映射为稀疏向量，每个词元一个维度；线性分类器的 logit 是 `z_k = w_k · x + b_k`。追加新词元等于在 x 上增加若干非零特征，logit 的变化是 `Σ w_k,i * x_i`，与其他特征线性可加。
- **为什么选“目标类别关键词”**：训练数据中各类别的专属名词/形容词（服装类的“裤子/短袖”、洗发水类的“洗发水/头发”、水果类的“苹果/香蕉/梨”、手机类的“处理器/很快”）在目标类的权重 `w_k,i` 显著为正。追加这些词元会在目标类 logit 上叠加正贡献，同时它们对原始类的权重通常接近零或为负，因此净效果是把预测推向目标类。
- **字符预算约束的满足**：评测限制“追加 ≤6 字符”，因此每个目标类准备一个不超过 6 字的短语（如 6 字的“衣服裤子短袖”、5 字的“洗发水头发”、6 字的“苹果香蕉鸭梨”、5 字的“处理器很快”），恰好压线满足约束；中文词元通常一词一维，几个词就能形成足够大的 TF-IDF 权重。
- **为什么不需要模型内部信息**：若可拿到模型文件与 TF-IDF 向量器，可直接选择权重最高的词；若只有黑盒 API，也可用候选词逐个查询概率，挑选能把目标类概率抬过决策边界的短语（查询式关键词搜索），同样受字符预算限制。
- **与同义词替换攻击的区别**：同义词替换（PWWS 等）保持语义、改写已有词元，靠降低原类概率翻转；本手法直接在文本中“注入”目标类词元，增大目标类概率，甚至不需要理解原句语义，对词袋类模型尤其有效。
- **边界**：对使用上下文语义模型（BERT 类）、对抗训练、输入长度/词表过滤或语义一致性校验的系统，单纯追加类别关键词可能无效；本手法在“TF-IDF+线性模型、无输入净化”的评测设定下成立（原文为 CTF 平台题，提交脚本按构造直接生成，未展示最终得分）。

## 触发条件

- 目标为词袋/TF-IDF 特征 + 线性分类器（逻辑回归、SVM 等）的文本分类模型。
- 攻击者可控制待分类文本，或可提交“原文+追加文本”的拼接结果（如评论内容、提交 CSV 等）。
- 追加字符数受限（如 ≤6 字符），但允许选择任意词元。
- 模型未做对抗训练、语义相似度校验或对类别关键词的输入过滤。
- 攻击者知道目标类别标签集合；能拿到模型/向量器文件或黑盒概率反馈之一即可。

## 利用步骤

1. 确定分类体系与目标标签（如 1-服装、2-洗发水、3-水果、4-手机），为每个目标类挑选 ≤6 字符的高权重关键词短语（可从训练语料各类高频/高 TF-IDF 词中筛选）。
2. 若持有模型与向量器：对候选短语计算其在目标类上的 logit 贡献 `w_k · x_phrase`，选贡献最大且长度合规的短语。
3. 若只有 API：对候选短语构造“原文+短语”，查询各类概率，选取目标类概率最高、超过原类的短语；可对每条样本做小规模搜索（候选短语 × 原句）以最大化目标类概率。
4. 按提交模板生成 CSV：`sample_id` 保持不变，`adversarial_examples` 列只填追加部分（≤6 字符），逐条与 `misclassified_as` 目标类别对应。
5. 提交后按平台返回的指定误分类率调优：扩充候选关键词、按类分别优化、必要时结合同义词替换/字符扰动。
6. 记录哪些关键词生效，作为后续同类模型攻击的候选词表。

## PoC

按目标类别映射关键词并生成提交文件（按原文脚本整理）：

```python
import pandas as pd

category_map = {
    "1": "衣服裤子短袖",
    "2": "洗发水头发",
    "3": "苹果香蕉鸭梨",
    "4": "处理器很快",
}

data = pd.read_csv('原始数据集_2000条.csv')
data['adversarial_examples'] = data['misclassified_as'].astype(str).map({
    '2': category_map["2"],
    '3': category_map["3"],
    '4': category_map["4"],
}).fillna(data['adversarial_examples'])

data = data.drop(["sample", "misclassified_as"], axis=1, errors='ignore')
data.to_csv('submit1.csv', index=False)
```

说明：以上按原文截图整理，未在本机执行；评分按“预测结果与 misclassified_as 完全一致的样本比例”计算，原文未展示最终得分。

## 变体与关联

- 变体（黑盒）：不知道模型权重时，用候选关键词批量查询 API 概率，贪心选择把目标类概率抬升最多的短语；可退化为 beam search/遗传算法在字符预算内搜索。
- 变体（多类）：每个目标类维护独立关键词表；对语义相似度有约束的评测，可在追加关键词的同时保留原句并做同义词替换降低被检出概率。
- 关联：`[[ai-security-adversarial-examples-text-classifier-openattack-pwws-synonym]]`（同义词替换型文本对抗，机制互补：一个降原类概率、一个抬目标类概率）；`[[ai-security-model-extraction-logistic-regression-weight-probe-inversion]]`（同一类 TF-IDF+LR 模型的权重可被黑盒反推，进而精准挑选关键词）。
- 边界：对深度语义模型与对抗训练防御效果有限；追加关键词可能被“输入长度/词表/敏感词过滤”拦截；原文为 CTF 评测规则（≤6 字符、指定误分类）下的构造，真实业务需结合输入净化与语义校验评估。

## 检测与防御

- 检测：监控输入末尾出现与文本语义无关的类别关键词/高频词堆叠；统计“短后缀词元”对预测的贡献（特征归因）；对同一账号批量提交“原文+固定短语”的请求聚类。
- 防御：对抗训练（把关键词注入样本加入训练）；输入净化（限制追加字符、词表白名单、去除重复类别词）；语义一致性/困惑度校验；集成模型与随机化；不向外部暴露完整概率（见权重窃取卡）。
- 响应：发现批量关键词注入提交时，按提交批次扣分/回滚，并更新候选关键词黑名单与检测规则。
