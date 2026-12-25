---
id: code-analysis-sast-deep-learning-bytecode-slice-bilstm-siamese
title: 深度学习白盒漏洞检测：VLD 字节码切片 + word2vec + Bi-LSTM 孪生网络按漏洞模板相似度判定（PHP 示例）
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: deep-learning-bytecode-slice-bilstm-siamese-detection
tags:
- sast
- deep-learning
- bilstm
- siamese-network
- word2vec
- bytecode
- vld
- php
- vulnerability-detection
- sql-injection
- xss
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V914
  verified_at: '2026-11-17T17:28:06+08:00'
  notes: 已对照原文与15张图核对：图9确认 php -dvld.active=1 及其 Opcode/Operands/Return 输出，图10 源码-字节码对应（!0/ 等变量编码），图11 双 Bi-LSTM+Concatenate+Dense+输出层结构，图12 训练/检测全流程，图14 SARD XSS 样本，图15 调参曲线；SARD 样本量(18989/912/4352/13725)、token 数(182/168)、P/R/F1/FPR/FNR、阈值0.5、模型参数 64/32/64/dropout0.1 均与原文表格/代码一致。确认为可复用方法卡（切片→VLD字节码→word2vec→Bi-LSTM孪生模板相似度，含步骤与参数），非纯论文摘要，予以保留。修正1处原文自相矛盾：正文称 Softmax，附码实为 Dense(1,sigmoid)+binary_crossentropy，卡已注明以代码为准。dedup top 候选为对抗样本规避卡（方向相反），非同一链。方法学卡无受影响版本，未设 affected_versions 正确。未验证点：模型与 SARD 流水线未复跑。
url: /docs/code-analysis/static/sast/code-analysis-sast-deep-learning-bytecode-slice-bilstm-siamese/
draft: false
kb_aliases:
- 深度学习代码审计
- 字节码切片漏洞检测
- Bi-LSTM 孪生网络漏洞检测
- 漏洞模板相似度判定
- 神经网络 SAST
- VLD 字节码切片
---

## 一句话结论

把 PHP 源码先按控制流/数据流切成包含“用户输入→危险函数”的代码切片，再用 VLD 转成字节码切片（消除缩进、注释与自定义变量名等风格差异），以 word2vec 编码为数字向量，交给共享权重的 Bi-LSTM 孪生网络计算“待检测切片 vs 各漏洞模板”的相似度；对同一漏洞类型的多个模板取相似度均值，超过阈值（初始 0.5）即判定存在漏洞。论文式实验中 SQL 注入 F1 约 88%、XSS F1 约 95%，但检测速度慢，生产可用性受限。

## 原理

- **为什么切片而不是整文件**：漏洞本质是“外部可控输入流到危险 sink”的一段执行路径。直接按文件/字符串切分会混入大量无关代码并破坏语义；先构建控制流图（CFG）与数据流图（DFG），只提取同时含可控输入与可疑漏洞点的执行路径（代码切片），样本才与漏洞语义对齐。
- **为什么转字节码**：源码级特征受编码风格影响极大（缩进、注释、变量命名、等价写法），模型容易过拟合训练集风格而在目标代码上误判。PHP 用 VLD（Vulcan Logic Dumper，`php -dvld.active=1`）输出 Opcode/Operands/Return 三字段的字节码：注释被去除，自定义变量被统一编码（如 `!0`、`!1`），token 种类大幅减少，风格噪声被压掉，保留的仍是变量传递与函数调用语义。
- **符号序列化**：以源码行为单位把若干行字节码摊平成符号序列（如 `EXT_STMT, ADD_STRING, SELECT, *, FROM, users, WHERE, id, ADD_VAR, ~3, !0, ...`），并先做 URL 解码等预处理。
- **word2vec 编码**：把字节码符号当“词”，用 word2vec 词嵌入得到固定维度向量；词向量携带上下文共现关系，等价于保留语句间变量传递关系，同时避免高维 one-hot 的维度灾难。
- **孪生网络与模板相似度**：模型为双输入单输出：两个 Bi-LSTM 分支共享权重，分别编码“漏洞模板”和“待检测切片”，经融合层（`Concatenate`）、全连接层、输出层输出 0~1 相似度（原文文字称 Softmax 层，但其所附 Keras 代码实为 `Dense(1, activation='sigmoid')` 配合 `binary_crossentropy`，以代码为准）；训练用 (模板, 样本) 元组、Adam 优化与二元交叉熵。检测时同一漏洞类型有多个子类型模板，逐对计算相似度后取均值 S = Σ BLNN(T_i, P) / N，S 超过阈值判为漏洞——单一模板易漏掉变体，均值可平衡子类型差异。
- **为什么可行**：漏洞代码在字节码层面具有相似的模式（可控变量进入拼接字符串再进入查询函数），正常代码与模板在各特征维度差异大；孪生结构把“分类”转成“与已知漏洞样例比相似度”，缓解正负样本不均衡（实验数据中无漏洞样本约为漏洞样本的 2.6~9 倍）。
- **原文实验规模**（PHP，SARD 标注样本）：共 18989 个切片（SQL 注入 912、XSS 4352、无漏洞 13725）；SQL 集去重后 182 个 token、XSS 集 168 个 token；10% 测试集上孪生网络 SQL-SET P 78.04%/R 100%/F1 88.04%，XSS-SET P 99.02%/R 92.22%/F1 95.50%，混合集 F1 91.44%；模型参数 Bi-LSTM 两层 64/32 单元、Dense 64、dropout 0.1。单网络（单输入分类）版本效果更差且作者未保留数据。主要短板：每个样本要与全部模板逐一推理，速度慢，生产环境可行性低；召回率高的 SQL 集假阳率 3.13%，XSS 集假阴率 7.78%。

## 触发条件

- 有足够数量的已标注漏洞样本/切片作为模板库（同类型漏洞需准备多个子类型模板）。
- 目标语言可稳定生成中间表示：PHP 可用 VLD；其他语言可用对应编译器字节码/IR。
- 能以较低成本取得或近似生成数据流切片：有 Checkmarx 等商业引擎的数据流中间结果最佳；没有时可使用本身就是单一数据流的公开标注样本（原文即如此处理）。
- 使用场景是辅助审计/告警排序，而非替代人工确认；对检测速度要求不高或可离线批量跑。

## 利用步骤

1. 收集带标注（漏洞类型/无漏洞）的代码样本，按漏洞类型建立模板集；每个子类型至少一个“确定存在漏洞”的字节码切片模板。
2. 对每个样本先搜索可疑漏洞点（执行 SQL 的函数、HTML 输出点等），再基于 CFG/DFG 提取从用户输入到该点的代码切片。
3. 用 VLD 将源码切片转为字节码切片（`php -dvld.active=1`），按源码行对齐符号序列。
4. 用 word2vec 在全部字节码符号上训练词向量，把每个切片编码为等长数字向量。
5. 构造成对训练数据 (漏洞模板, 切片)，训练共享权重的 Bi-LSTM 孪生网络（Adam + binary_crossentropy），用验证集调层数/批大小/dropout/epoch。
6. 检测阶段：待测代码重复步骤 2~4，分别与同类全部模板计算相似度并取均值，超过阈值（初始 0.5，可配置）输出“疑似漏洞”并附最高相似模板，供人工复核。

## PoC

原文没有可直接运行的完整 PoC，只给出 VLD 用法与 Keras 模型构造代码；最小可复现要点：

```bash
php -dvld.active=1 test.php     # 输出 Opcode/Operands/Return 字节码切片
```

```python
# 检测阶段核心逻辑（结构复现，非原文代码）
sims = [blnn.predict([template_vec, target_vec]) for template_vec in templates_of_type]
if sum(sims) / len(sims) > 0.5:
    report_vulnerable(max_sim_template=argmax(sims))
```

## 变体与关联

- 变体：单输入单输出分类网络（输入一个切片，直接输出是否有漏洞）实现简单，但实验效果低于孪生模板相似度方案。
- 变体：以 AST/PDG/图神经网络替代字节码 + Bi-LSTM，可保留更多结构信息，但构建与推理成本更高。
- 关联：[[ai-security-adversarial-examples-code-semantics-preserving-transform-vd-evasion]]（针对此类深度学习漏洞检测模型的语义保持变换对抗样本——说明其学到的是浅层序列特征）。
- 关联：[[code-analysis-sast-sca-code-clone-homology-detection]]（同源/克隆相似度思路在 SCA 中的应用）；[[code-analysis-vuln-discovery-tabby-cpg-gadget-chain-mining]]（图/污点链方式挖掘 gadget，与本卡的神经网络判别互补）。
- 边界：模板集不足或漏洞子类型差异大时相似度均值不可靠；切片提取依赖精确的 CFG/DFG，提取失败则整条流水线失效；模型对训练集语言/风格敏感，跨语言迁移需重新训练。

## 检测与防御

- 作为检测手段的局限：正负样本不均衡导致准确率虚高，应看 F1/FPR/FNR 而非 accuracy；阈值需按业务误报容忍度调整。
- 对抗鲁棒性：模型易被保持语义的代码变换（重命名、循环改写、等价表达式、死代码）绕过，应结合对抗训练、多种中间表示与人工复核。
- 工程建议：把模型输出作为告警排序/初筛信号，与 taint 分析、规则扫描结果交叉验证；模板库需随新漏洞模式持续更新并版本化。
- 数据安全：训练数据与模板来自漏洞代码，注意样本来源合规与去敏；模型文件与词向量表按内部资产保护，防止被攻击者用于定向构造绕过样本。
