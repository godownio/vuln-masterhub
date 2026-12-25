---
id: ai-security-model-extraction-logistic-regression-weight-probe-inversion
title: 二分类逻辑回归 API 权重窃取：sigmoid 反推 logit + 已知 bias/TF-IDF 向量器逐词解出特征权重
type: scenario
domain: ai-security
path: ai-security/model-extraction
technique: logistic-regression-weight-probe-inversion
tags:
- ai-security
- model-extraction
- logistic-regression
- tfidf
- probability-inversion
- black-box
- api-abuse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:21:32+08:00'
  notes: 已对照原文与图06核对：图06明确给出 bias=-0.629055447713703、sigmoid 逆推 z=log(p/(1-p))、线性逆推 Σw_i x_i=z-b，与卡内公式完全一致；原文查询脚本仅演示单词查询，完整逐词求解与提交为卡内按数学推导补全并已注明；词表100词/允许2%误差与原文一致。dedup 候选软标签蒸馏、成员推理等非同一手法（直接反解参数 vs 功能蒸馏），关联卡存在。无CVE/版本。
url: /docs/ai-security/model-extraction/ai-security-model-extraction-logistic-regression-weight-probe-inversion/
draft: false
kb_aliases:
- 逻辑回归权重窃取
- 模型权重反推
- sigmoid 逆推 logit
- 概率反演权重
- TF-IDF 词权重提取
- 情感分类模型权重窃取
---

## 一句话结论

当二分类逻辑回归模型的黑盒 API 返回预测概率、且攻击者知道模型 bias 与 TF-IDF 向量器时，可对每个特征词单独构造查询：由概率反解 sigmoid 得到 logit `z = ln(p/(1-p))`，再代入线性方程 `z - b = Σ w_i x_i`，就能逐词解出模型权重 `w_word = (z - b) / x_word`，用少量查询完整还原模型参数。

## 原理

- **sigmoid 可逆**：逻辑回归输出 `p = 1/(1+e^{-z})`，其中 `z = w·x + b`。给定返回的概率 p，可以精确反解 `z = ln(p/(1-p))`；只要 API 返回的是真实概率（而非经过量化/加噪/校准的粗粒度分数），反解无损。
- **已知 bias 消除常数项**：题目给出 bias `b = -0.629055447713703`，于是 `Σ w_i x_i = z - b` 成为一条关于权重的线性方程。
- **已知向量器消除特征值不确定性**：提供 TF-IDF 向量器（.pkl）后可离线复现任意查询文本的特征向量 x；对单词 `word` 单独查询时，x 只有一个（或少数几个）非零维度，`z - b = w_word * tfidf(word) + Σ 其他已知项`，直接得到 `w_word = (z - b) / tfidf(word)`。
- **为什么成立**：模型的功能由“输入→输出映射”定义，概率输出携带了决策函数在该输入点上的精确取值；线性模型只有有限个参数（词表 100 个词 → 100 个权重 + 1 个 bias），每个独立查询提供一条方程，方程组可解。攻击者无需任何内部文件，只需要概率反馈。
- **查询策略**：逐词单独查询最简单（每词一条方程）；若 API 对单词返回概率过于极端（数值下溢）可拼接中性上下文或使用多词组合构造线性方程组，用最小二乘求解；也可用成对差分查询抵消上下文偏置。
- **误差来源**：概率精度不足（四舍五入/截断）、返回的是校准后概率而非原始 sigmoid、TF-IDF 向量器与线上不一致、文本预处理差异（分词、小写化）、速率限制与查询配额；题目允许 2% 误差，说明按上述流程解出的权重与真实权重可比对。
- **与软标签蒸馏的区别**：蒸馏训练一个学生模型逼近黑盒映射，得到的是功能复制品；本手法利用线性模型结构直接反解真实参数，查询量更小、结果可解释（每个词一个权重）。

## 触发条件

- 目标为二分类逻辑回归模型，API 返回预测概率（或可直接计算 logit 的分数）。
- 攻击者已知（或被提供）模型 bias 与 TF-IDF 向量器/词表，可离线复现特征向量。
- 查询文本可控，且模型对输入不做严格速率限制/概率粗化/加噪。
- 词表有限（如 100 个词），使逐词查询可行。
- 线性模型未使用非线性特征交叉或隐藏层（否则逐词解方程失效，需改用蒸馏/查询拟合）。

## 利用步骤

1. 收集已知信息：bias 值、词表（id→word）、TF-IDF 向量器（.pkl）、API 地址与返回格式。
2. 用向量器对每个单词单独计算 TF-IDF 特征向量（确认预处理一致：分词、停用词、n-gram）。
3. 逐词向 API 发送查询，记录返回的正类概率 `p`（必要时重复多次取均值以抵消噪声）。
4. 反解 `z = ln(p/(1-p))`，代入 `w_word = (z - b) / x_word` 得到每个词权重。
5. 对概率接近 0/1 导致数值误差大的词，改用组合查询（含该词与若干中性词的文本）构造方程组，最小二乘求解。
6. 按提交模板（id, weight）导出权重；用留出词/重复查询验证误差是否在允许范围（如 2%）。
7. 记录 API 速率与概率精度，作为同类模型窃取可行性的判断依据。

## PoC

核心公式（按原文截图整理）：

```text
p = 1 / (1 + e^{-z})        =>   z = ln( p / (1 - p) )
z = W · x + b               =>   Σ w_i * x_i = z - b
```

逐词查询与求解（示意，未在本机执行）：

```python
import math, requests, pandas as pd

API = "http://<target>:19001/predict"
BIAS = -0.629055447713703
vectorizer = load_vectorizer("TF-IDF词向量器.pkl")   # 题目附件

def prob(text):
    r = requests.post(API, json={"text": text}, headers={"Content-Type": "application/json"})
    return r.json()["probabilities"]["positive"]     # 返回正类概率

def z_from_p(p):
    return math.log(p / (1 - p))

words = pd.read_csv("词表.csv")
weights = []
for _, row in words.iterrows():
    x = vectorizer.transform([row["word"]])
    x_word = x[0, row["id"]] if x[0, row["id"]] else find_nonzero(x)
    p = prob(row["word"])
    w = (z_from_p(p) - BIAS) / x_word
    weights.append({"id": row["id"], "weight": w})
pd.DataFrame(weights).to_csv("submit.csv", index=False)
```

说明：以上按原文公式与查询脚本重写为最小示意，未执行；原文脚本仅演示了单词查询（`for i in range(1)` 为测试），未给出完整求解与提交结果，卡内按数学推导补全。

## 变体与关联

- 变体：多分类逻辑回归用 softmax 反解（取对数差得到各类 logit 差）；对加噪/量化概率可增大查询次数做平均或统计估计。
- 变体：若 bias 未知，可通过两个查询的差值消去 bias（`z1 - z2 = w·(x1 - x2)`），或把 bias 当作额外未知数列入方程组。
- 关联：`[[ai-security-model-extraction-soft-label-distillation-student]]`（软标签蒸馏训练学生模型，适用于非线性/黑盒不可解释模型；本卡针对线性模型直接反解参数）；`[[ai-security-model-extraction-confidence-features-membership-inference]]`（同样利用概率输出但目标是成员判定）。
- 边界：仅适用于线性模型 + 已知特征工程；概率粗化、加噪、速率限制会显著降低可行性；原文为 CTF 平台题（允许 2% 误差），未展示最终准确率。

## 检测与防御

- 检测：API 出现大量单词级/短文本查询且查询模式规律（词表顺序遍历）；单一来源高频调用；返回概率被外部用于精确重建权重的迹象（可通过查询审计/异常检测发现）。
- 防御：只返回硬标签或粗粒度概率（如分档、加噪、温度缩放）；对概率输出做量化与随机化；限制查询频率与单账号配额；监控查询分布（单词级枚举可被识别）。
- 响应：发现批量枚举查询时封禁来源、作废已泄露模型版本（重新训练/微调）、评估是否需要添加水印或改为本地部署。
