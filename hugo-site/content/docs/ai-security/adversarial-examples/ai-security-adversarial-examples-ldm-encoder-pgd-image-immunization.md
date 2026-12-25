---
id: ai-security-adversarial-examples-ldm-encoder-pgd-image-immunization
title: 扩散模型编码器免疫攻击：PGD 把图像潜变量拉向灰色目标表示，让图生图编辑输出失真
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: ldm-vae-encoder-pgd-latent-immunization
description: 白盒访问 LDM 的 VAE 编码器，用 L∞ 约束的 PGD 最小化潜变量与目标（灰色/零）表示的差距，生成肉眼不可见的免疫图，使基于 img2img/inpainting 的 AI 图像编辑失效。
tags:
- ai-security
- adversarial-examples
- pgd
- latent-diffusion
- stable-diffusion
- img2img
- image-immunization
- white-box
- pytorch
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1170
  verified_at: '2026-12-13T15:51:09+08:00'
  notes: 已对照原文全文与30张图片核对 eps 0.06 step 0.02 iters 1000 及 latent_dist.mean.norm 损失与代码图一致 属白盒复现参数 未在本地重跑
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-ldm-encoder-pgd-image-immunization/
draft: false
kb_aliases:
- 编码器攻击
- 图像免疫
- 主动防御图像篡改
- LDM encoder attack
- 对抗扰动防AI编辑
- adversarial immunization
---

## 一句话结论

在白盒拿到 Stable Diffusion 类 LDM 的 VAE 编码器后，对原图施加 L∞≤0.06 的 PGD 迭代、最小化潜变量分布均值范数（等价于把图像在编码器视角下拉向零/灰色潜变量 z_targ），生成的肉眼难辨的"免疫图"一旦被拿去 img2img/inpainting 编辑，就会被编码成错误的潜变量，编辑结果与文本提示无关或严重失真。

## 原理

- LDM 图生图流程：初始图先经 VAE 编码器 E 编码为潜变量 z，扩散/去噪以 z 为起点并受文本条件约束，最后由解码器还原成图。编辑语义在很大程度上由初始潜变量决定。
- 编码器攻击求解 `δ_encoder = argmin_{||δ||∞≤ε} ||E(x+δ) − z_targ||²`：z_targ 是某个"错误"的目标表示（典型取纯灰色图像的潜变量；复现代码直接用 `latent_dist.mean.norm()` 把潜变量推向零/低幅值，效果近似）。
- 为什么有效：当 E 把受保护图像映射为"灰色/空内容"的潜变量时，扩散过程从一个错误的内容起点开始，文本提示只能局部修正，最终输出与原图语义脱节、出现明显伪影，恶意换脸/改场景等编辑随之失败。
- 为什么不可感知：扰动被约束在像素 L∞ 0.06（约 ±15/255）以内，人眼难察觉，但编码器潜空间对该方向敏感，是小扰动撬动大语义的根源。

## 触发条件

- 能白盒访问与受害者编辑器同架构同权重的 VAE 编码器（如 runwayml/stable-diffusion-v1-5），并可对编码器反向传播。
- 受害者用同一模型（或共享同一 VAE 的衍生模型）以 img2img/inpainting 方式编辑该图，且输入端没有重压缩、加噪、对抗样本检测等净化处理。
- 图像以接近原始像素的格式分发；二次缩放、裁剪、JPEG 重压缩会削弱扰动。
- 攻击者控制不了受害者的文本提示也没关系，该攻击只破坏潜在表示，不针对具体提示。

## 利用步骤

1. 加载目标 img2img/inpainting pipeline（fp16、cuda）。
2. 原图 resize 到模型原生分辨率（如 512×512）并归一化到 [-1,1]。
3. 以 `pipe.vae.encode` 作为可微模型跑 PGD：随机初始化扰动 δ∈[-eps,eps]，每步计算 `loss = ||E(X_adv).latent_dist.mean||`，沿梯度符号下降更新后投影回 [-eps,eps] 与合法像素范围。
4. 参考参数：`eps=0.06`、`step_size=0.02`、`iters=1000`（实际步长随迭代线性衰减到 1/100），混合精度 autocast 降低显存。
5. 反归一化 `(adv/2+0.5).clamp(0,1)` 后按普通图片保存/分发。
6. 验证：固定 prompt 与 seed，原图 img2img（strength≈0.5）得到符合提示的编辑；换成免疫图后输出变成无关内容或强烈伪影（原文示例：雨天泥地中的小狗编辑结果完全走样）。

## PoC

```python
# 前提：SD v1.5 img2img pipeline 已加载，具备白盒梯度
import torch

X = preprocess(init_image).half().cuda()          # 归一化到 [-1,1]

def pgd_encoder(X, encoder, eps=0.06, step=0.02, iters=1000):
    X_adv = X + (torch.rand_like(X) * 2 * eps - eps).cuda()   # 随机起点
    for i in range(iters):
        a = step - (step - step / 100) / iters * i            # 步长线性衰减
        X_adv.requires_grad_(True)
        loss = encoder(X_adv).latent_dist.mean.norm()         # 推向零/灰图潜变量
        grad, = torch.autograd.grad(loss, [X_adv])
        X_adv = X_adv - grad.detach().sign() * a              # 沿梯度符号下降
        X_adv = torch.minimum(torch.maximum(X_adv, X - eps), X + eps)  # L∞ 投影
        X_adv.data = torch.clamp(X_adv, -1, 1)
        X_adv.grad = None
    return X_adv

adv = (pgd_encoder(X, pipe.vae.encode) / 2 + 0.5).clamp(0, 1)  # 存成正常 PNG/JPG
# 验证：pipe_img2img(prompt=..., init_image=adv, strength=0.5) 的输出与提示脱节
```

## 变体与关联

- **扩散攻击变体**：把梯度贯穿整个扩散编辑管线（文本条件一起优化），破坏力更强但需反传扩散过程，见本目录扩散管线截断反传卡。
- **目标表示变体**：z_targ 可取灰图、纯色图或任意无关图像的编码结果；取零潜变量实现最简单。
- **关联卡片**：[[ai-security-adversarial-examples-pgd-targeted-ssim-budget]]（分类器上的定向 PGD，优化目标与约束不同）、[[ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack]]（图像编码器特征对齐劫持文生图）。
- **攻防双用**：图像作者用它"发布前免疫"自己的照片，抵抗 AI 换脸/改场景；攻击者也可向编辑平台提交免疫图，故意让编辑服务产出废图。

## 检测与防御

- **输入净化**：编辑平台对上传图做 JPEG 重压缩、随机 resize/裁剪、加高斯噪声或位深压缩，可显著削弱像素级扰动（代价是编辑质量下降）。
- **潜变量监控**：img2img 前检查 E(图像) 的统计量，潜变量范数异常偏低/与重建差异过大时告警。
- **对抗训练**：用编码器攻击样本训练 VAE/扩散模型可提升鲁棒性，但对新目标表示未必迁移。
- **模型异构**：受害者换用不同 VAE 或独立微调的模型会降低免疫图的成功率，可作为临时缓解。
- **版权保护侧**：该手法与 Glaze/Mist 等"保护艺术风格不被模仿"的思路同源，但只针对同模型编辑有效，不要当作通用 DRM。
