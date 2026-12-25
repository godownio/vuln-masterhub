---
id: ai-security-adversarial-examples-diffusion-pipeline-truncated-pgd-immunization
title: 扩散编辑管线截断反传免疫攻击：PGD 让带提示的图生图/局部重绘无视文本、输出目标图或失真结果
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: diffusion-pipeline-truncated-backprop-pgd-immunization
description: 把 Stable Diffusion img2img/inpainting 前向（文本编码、VAE 编码、去噪、解码）当作可微函数，用只反传前几个去噪步的 PGD 最小化生成图与目标图的 L2 距离，得到免疫图，使受害者无论用什么提示编辑都输出目标图或严重失真。
tags:
- ai-security
- adversarial-examples
- pgd
- stable-diffusion
- inpainting
- img2img
- classifier-free-guidance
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
  verified_at: '2026-12-13T15:51:17+08:00'
  notes: 已对照原文全文与30张图片核对 前向4步 CFG拼接 eps16 L2预算 step1 iters200 grad_reps10 与代码图一致 未在本地重跑
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-diffusion-pipeline-truncated-pgd-immunization/
draft: false
kb_aliases:
- 扩散攻击
- diffusion attack
- 反传扩散过程
- 扩散管线免疫
- 对抗扰动破坏图生图
- 截断反传对抗样本
---

## 一句话结论

把 Stable Diffusion 的 img2img/inpainting 整条前向 `f`（文本编码 → VAE 编码 → 若干去噪步 → 解码）当作可微函数，对初始图像做 L2 预算约束的 PGD 迭代、最小化 `||f(x+δ) − x_targ||²`（x_targ 可取全零张量或任意目标图），且只反传前 4/100 个去噪步就能得到"免疫图"——受害者之后无论输入什么文本提示编辑这张图，输出都被拉向攻击者指定的目标或严重失真，提示内容被完全无视。

## 原理

- 扩散攻击求解 `δ_diffusion = argmin_{||δ||∞≤ε} ||f(x+δ) − x_targ||²`，其中 f 包含文本条件：条件 embedding 与空串无条件 embedding 经 classifier-free guidance 合成噪声预测，所以梯度同时穿过去噪网络和文本条件分支。
- 与只破坏潜变量的编码器攻击不同，这里优化的是"最终生成图像"，扰动会同时抵消初始图语义和文本提示的作用，因此编辑结果里提示描述的内容（如"婚礼西装"）完全不出现。
- 为什么能截断：完整反传 100 步去噪在单卡会 OOM；只反传前几个去噪步（num_inference_steps=4）并用多次随机采样平均梯度（grad_reps=10）即可近似得到有效扰动——低步数前向已包含大部分条件信息路径，扰动仍能沿着敏感方向累积。
- L2 范数预算（如 eps=16，作用于整幅图在 [-1,1] 尺度的扰动向量）比逐像素 L∞ 更能把扰动能量集中到对管线影响最大的区域；inpainting 场景下再用 mask 把扰动限制在重绘区域之外。

## 触发条件

- 白盒访问完整编辑管线：文本编码器、UNet、VAE、scheduler 均可微，能通过去噪步骤反向传播（原文基于 diffusers 的 StableDiffusionInpaintPipeline）。
- 受害者用同模型（或可迁移的同架构模型）对图像做 img2img/inpainting，提示由受害者自选（攻击者无需控制提示）。
- 图像以原始像素分发，编辑前没有重压缩、加噪、对抗样本检测等净化。
- 需要 GPU 与可观的显存/时间；相比编码器攻击，实现和算力门槛更高。

## 利用步骤

1. 加载目标 img2img/inpainting pipeline（fp16、cuda），准备 mask 与 masked_image。
2. 选定目标图 x_targ（原文示例直接把加载的目标图乘以 0，即导向全零/黑图）。
3. 实现可微前向 `attack_forward`：tokenizer/text_encoder 生成条件 embedding，空串生成无条件 embedding 并拼接；采样随机 latent；VAE 编码 masked_image 得 masked_image_latents；按 scheduler 时间步跑 num_inference_steps=4 步，用 guidance_scale 合成噪声预测并更新 latent；解码出图像。
4. 实现 `compute_grad`：`loss = ||image_nat − x_targ||₂`，对 masked_image 求梯度，并按 `(1 − mask)` 屏蔽 mask 内区域；重复 grad_reps 次取平均以平滑随机性。
5. `super_l2`：梯度按整体范数归一化后按 step_size 更新，并把扰动向量的 L2 范数投影回 eps 预算；`super_linf` 则用 sign(grad) 走 L∞。
6. 参考参数：`eps=16`、`step_size=1`、`iters=200`、`guidance_scale=7.5`、`eta=1`、`num_inference_steps=4`、`grad_reps=10`。
7. `(adv/2+0.5).clamp(0,1)` 反归一化保存免疫图。
8. 验证：受害者以 prompt "two men in the plane hugging"、strength 0.7、100 步对免疫图做局部重绘，输出与提示/原图严重不符（原文示例中编辑结果完全走样）。

## PoC

```python
# 思路示意（基于 diffusers 管线改写为可微前向），非完整可运行脚本
text_emb = text_encoder(tokenizer(prompt).input_ids)[0]
uncond_emb = text_encoder(tokenizer([""]).input_ids)[0]
text_emb = torch.cat([uncond_emb, text_emb])          # CFG：无条件 + 条件

def attack_forward(masked_image, prompt, steps=4, guidance=7.5):
    latents = torch.randn((1, vae.config.latent_channels, H // 8, W // 8))
    img_latents = vae.encode(masked_image.half()).latent_dist.mean  # 简化
    for t in scheduler.timesteps[:steps]:              # 只反传前 4 步，避免 OOM
        inp = torch.cat([latents] * 2)
        eps = unet(inp, t, encoder_hidden_states=text_emb).sample
        eps_u, eps_c = eps.chunk(2)
        eps = eps_u + guidance * (eps_c - eps_u)
        latents = scheduler.step(eps, t, latents).prev_sample
    return vae.decode(latents).sample

# 优化循环（super_l2）：mask 外区域更新，整体 L2 范数投影回 eps
adv = masked_image.clone()
for _ in range(iters):                                  # 参考 iters=200, eps=16
    grads = []
    for _ in range(grad_reps):                          # 参考 grad_reps=10
        loss = (attack_forward(adv, prompt) - target).norm(p=2)
        g, = torch.autograd.grad(loss, [adv])
        grads.append(g * (1 - mask))                    # mask 内不扰动
    g = torch.stack(grads).mean(0)
    adv = adv - step_size * g / (g.norm(p=2) + 1e-10)   # step_size=1
    adv = project_l2_ball(adv, masked_image, eps)       # L2 预算投影
```

## 变体与关联

- **编码器攻击变体**：只对 VAE 编码器优化潜变量，成本低、效果弱一些，见本目录扩散模型编码器免疫攻击卡。
- **L∞ 变体**：`super_linf` 用 sign(grad) 更新，扰动更分散、单像素幅度受限。
- **目标图变体**：x_targ 可为纯色/黑图（拒绝编辑）、任意指定图（强制输出攻击者内容）或随机噪声。
- **关联卡片**：[[ai-security-adversarial-examples-pgd-targeted-ssim-budget]]（可微模型上的定向 PGD 基础）、[[ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack]]（另一类对扩散生成流程的图像侧对抗操纵）。
- **攻防双用**：图像作者可用作发布前免疫；攻击者也可在编辑服务场景下用免疫图强制输出指定图，构成对生成管线的完整性攻击。

## 检测与防御

- **输入净化**：编辑前对上传图做 JPEG 重压缩、随机 resize/裁剪、加噪或位深压缩，可破坏像素级扰动；代价是正常编辑质量下降。
- **对抗样本检测**：用输入平滑/特征压缩差异、预训练对抗检测器筛查高扰动样本。
- **限制不可信初始图**：生成平台对用户提供的 init image 降低 strength 上限、或在编辑前重建图像（VAE 往返）以削弱扰动。
- **对抗训练 / 去噪防御**：把管线梯度路径做随机化或对模型做对抗训练，提高攻击成本；注意这通常降低生成质量。
- **监控信号**：同一 prompt 下换图后输出语义突变、输出与 init 图像素/潜变量相关性异常低，可作为可疑编辑的复核信号。
