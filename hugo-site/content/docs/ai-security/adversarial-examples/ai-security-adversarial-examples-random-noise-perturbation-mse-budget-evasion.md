---
id: ai-security-adversarial-examples-random-noise-perturbation-mse-budget-evasion
title: 宽松 MSE 预算下的随机噪声扰动对抗样本：逐像素随机 ±扰动重复采样直到分类翻转（无梯度黑盒基线）
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: random-noise-perturbation-mse-budget-evasion
tags:
- ai-security
- adversarial-examples
- evasion
- random-noise
- black-box
- image-classification
- keras
- mse-budget
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:36:28+08:00'
  notes: 已对照原文与 1 张图片（FGSM 公式）核对：mse 定义为 Σdiff²/(H·W)，阈值 <200 且 !=0，np.random.rand 噪声按 0.5 分正负后 ×14 重复采样直到 argmax 翻转，示例输出（airplane 59%/bird 37% → bird 50% airplane 46%，8 图累计循环 2~3890）均与原文一致；已修正原草稿对噪声分布的错误描述（实为 rd>0.5 取 -14~-7、rd<0.5 取 0~7，并非 ±0~14 对称）并注明循环计数为 8 图共用累计值。dedup 复核非同链；原文无受影响版本。
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-random-noise-perturbation-mse-budget-evasion/
draft: false
kb_aliases:
- 随机噪声对抗样本
- 随机扰动绕过分类器
- MSE 预算随机扰动
- 无梯度对抗扰动
- random noise adversarial example
---

## 一句话结论

当图像分类场景只限制「修改前后 MSE ≤ 阈值（例 200）」且要求分类结果改变时，不需要梯度：给原图逐像素叠加随机噪声（如 np.random.rand × 14 后在 0.5 处分成正负两段），测模型预测是否翻转，不翻转就重采样，几千次内即可得到与原图预测不同的对抗样本。

## 原理

- 约束通常是像素差平方和平均：`mse(A,B) = Σ(A−B)² / (H·W)`。阈值 200 意味着平均每像素平方差可达 200，对 32×32×3 的 0-255 像素图相当于单像素平均可改 ±14 左右，扰动幅度很大。
- 噪声幅度足够大时，模型输入分布明显偏移，argmax 类别随噪声改变。对 CIFAR-10/LeNet 这类小模型，阈值内的随机扰动有相当概率把原类打进第二名（示例原图 airplane 59% / bird 37%，加噪后 bird 50% 反超 airplane 46%）。
- 不需要模型梯度/权重，只要一个预测接口（黑盒）；代价是成功率低，靠重复采样硬刷（原文 8 张图共用计数器 n，累计循环数 2~3890）。
- `rd1 = rd*(rd>0.5)*-1; rd2 = rd*(rd<0.5); rd = (rd1+rd2)*14`（rd 为 [0,1) 随机数）：rd>0.5 的像素取 -14~-7、rd<0.5 的像素取 0~7，即每像素一个方向随机的较大扰动（原文称“没什么科学依据，只是这样随机性更大”）；×14 的缩放使期望 MSE（3 通道×E[rd²]×14²≈196）恰贴近 200 的预算上限。
- 注意 MSE 计算域要与模型预处理一致（原文在像素域 `plt.imread` 后计算，模型内部做 mean/std 归一化）；阈值是硬上限，示例误差控制在 193–199。

## 触发条件

- 分类模型对输入扰动不鲁棒（未对抗训练），且允许的扰动预算较松（MSE/PSNR/L∞ 上限大）。
- 攻击者只能拿到预测结果（黑盒）或不想做梯度计算。
- 攻击者可反复提交样本，或持有本地模型副本离线测试。

## 利用步骤

1. 读入原图 `image_a = plt.imread(path)`（float32）。
2. 采样噪声：`rd = np.random.rand(H,W,C); rd1 = rd*(rd>0.5)*-1; rd2 = rd*(rd<0.5); rd = (rd1+rd2)*14`；`image_b = image_a + rd`。
3. 计算 `mse(image_a, image_b)`：> 阈值（例 200）丢弃重采；== 0 也无效。
4. 预测 `np.argmax(model.predict(image_b)[0])`，与原图预测不同即成功；否则重采循环。
5. 把 image_b 转回 uint8 保存为图片（打包上传）。

## PoC

```python
while np.argmax(model.predict(image_b)[0]) == np.argmax(model.predict(image_a)[0]):
    rd = np.random.rand(32, 32, 3).astype(np.float32)
    rd1 = rd * (rd > 0.5) * -1
    rd2 = rd * (rd < 0.5)
    rd = (rd1 + rd2) * 14
    image_b = image_a + rd
    if mse(image_a, image_b) > 200:
        continue
    # 同时要求原图预测 != image_b 预测才 break
```

## 变体与关联

- 有梯度时换 FGSM/PGD 效率高得多：`ai-security-adversarial-examples-fgsm-untargeted-sign-gradient`（单步 sign 梯度，原文正规解法即 Keras 迭代 FGSM 到翻转）、`ai-security-adversarial-examples-pgd-targeted-ssim-budget`。本卡是宽松预算下的无梯度随机搜索基线。
- 变体：限像素攻击 `ai-security-adversarial-examples-topk-pixel-mask-adam`、通用贴片 `ai-security-adversarial-examples-universal-patch-resnet-adam`。
- 边界：扰动预算紧（L∞ 很小）或模型经对抗训练时，随机噪声基本无效，需梯度法。

## 检测与防御

- 防御：对抗训练、输入平滑/随机化/JPEG 压缩、模型集成；把扰动预算（MSE/L∞）限制得更严。
- 评估陷阱：不要只看「原图预测 != 对抗预测」；原图本来就可能预测错，应同时报告原图预测是否正确与攻击成功率。
