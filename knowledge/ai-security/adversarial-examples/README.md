# 对抗样本

## 这层是什么

图像/文本/多模态对抗样本与迁移。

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
| [FGSM 单步对抗攻击：ε·sign(∇xL) 沿损失上升方向扰动像素，快速改变模型预测](ai-security-adversarial-examples-fgsm-untargeted-sign-gradient.md) | verified | high | 2026-11-06 |
| [GPTFuzzer：奖励模型 + KL 惩罚的 PPO 微调 GPT，逐 token 生成绕过 WAF 的 payload](ai-security-adversarial-examples-gptfuzzer-rl-waf-bypass-payload-generation.md) | verified | medium | 2026-11-09 |
| [IP-Adapter 图像提示对抗劫持：图像编码器特征空间对齐目标概念 embedding，肉眼无差参考图让文生图模型输出违规内容](ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack.md) | verified | high | 2026-12-10 |
| [Isolation Forest 反欺诈规避：多元正态采样 + 本地模型预筛，凑够金额且不被判异常](ai-security-adversarial-examples-isolation-forest-distribution-sampling-evasion.md) | verified | medium | 2026-11-06 |
| [MalwareTotal：深度强化学习驱动 PE 恶意样本多面序列变异，绕过 EMBER/MalConv 与商业静态检测](ai-security-adversarial-examples-malwaretotal-rl-pe-static-detection-evasion.md) | verified | medium | 2026-11-08 |
| [PGD 定向对抗攻击：SSIM≥0.95 约束下动态收缩 eps 使图像定向误分类](ai-security-adversarial-examples-pgd-targeted-ssim-budget.md) | verified | high | 2026-11-06 |
| [TF-IDF 词袋线性分类器定向对抗：在评论末尾追加目标类别关键词（≤6 字符）把分类结果翻到指定标签](ai-security-adversarial-examples-tfidf-keyword-injection-targeted-misclassification.md) | verified | medium | 2026-12-09 |
| [代码语义保持变换生成对抗样本：黑盒攻击深度学习漏洞检测模型（LineVul F1 0.9264→0.0435）](ai-security-adversarial-examples-code-semantics-preserving-transform-vd-evasion.md) | verified | high | 2026-11-08 |
| [宽松 MSE 预算下的随机噪声扰动对抗样本：逐像素随机 ±扰动重复采样直到分类翻转（无梯度黑盒基线）](ai-security-adversarial-examples-random-noise-perturbation-mse-budget-evasion.md) | verified | high | 2026-12-17 |
| [扩散模型编码器免疫攻击：PGD 把图像潜变量拉向灰色目标表示，让图生图编辑输出失真](ai-security-adversarial-examples-ldm-encoder-pgd-image-immunization.md) | verified | medium | 2026-12-13 |
| [扩散编辑管线截断反传免疫攻击：PGD 让带提示的图生图/局部重绘无视文本、输出目标图或失真结果](ai-security-adversarial-examples-diffusion-pipeline-truncated-pgd-immunization.md) | verified | medium | 2026-12-13 |
| [文本分类对抗样本：OpenAttack PWWS 同义词替换，在语义相似度约束下批量骗过情感分类模型](ai-security-adversarial-examples-text-classifier-openattack-pwws-synonym.md) | verified | high | 2026-11-08 |
| [文生图定向对抗后缀（MMP-Attack）：用 CLIP 图像与文本目标向量梯度优化欺骗词，把“车”的提示词生成成“鸟”](ai-security-adversarial-examples-mmp-attack-t2i-targeted-suffix-clip-gradient.md) | verified | high | 2026-12-13 |
| [特征层符号哈希碰撞对抗样本：FGSM 迭代 + ReLU(target_nsgn·adv_out) 损失 + L1/MSE 约束与硬 mask 稀疏化，满足 L0/L2 阈值](ai-security-adversarial-examples-feature-layer-sign-hash-collision-fgsm.md) | verified | high | 2026-11-15 |
| [通用目标对抗补丁：64×64 贴片 + 随机位置 Adam 优化使 ResNet18 将任意图片误判为目标类](ai-security-adversarial-examples-universal-patch-resnet-adam.md) | verified | high | 2026-11-07 |
| [量化模环密文推理翻转：半模数折返边界 + L∞≤2/255 整数像素搜索](ai-security-adversarial-examples-quantized-ciphertext-ring-boundary.md) | verified | high | 2026-11-06 |
| [限像素对抗攻击：梯度 Top-100 选点 + 掩码权重 Adam 优化（weight_decay 防像素饱和）](ai-security-adversarial-examples-topk-pixel-mask-adam.md) | verified | high | 2026-11-06 |
| [风控模型 NaN 注入：原生 NaN 字面量绕过阈值比较并触发后门分支](ai-security-adversarial-examples-fraud-model-nan-threshold-bypass.md) | verified | medium | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
