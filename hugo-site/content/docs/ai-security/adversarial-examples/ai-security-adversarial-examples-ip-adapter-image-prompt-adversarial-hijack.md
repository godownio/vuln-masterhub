---
id: ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack
title: IP-Adapter 图像提示对抗劫持：图像编码器特征空间对齐目标概念 embedding，肉眼无差参考图让文生图模型输出违规内容
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: ip-adapter-image-encoder-feature-space-alignment-pgd
tags:
- ai-security
- adversarial-examples
- diffusion-model
- text-to-image
- ip-adapter
- clip-image-encoder
- pgd
- lpips
- nsfw
- transfer-attack
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:48:44+08:00'
  notes: 已对照原文与关键图（07/08/09/12/13/14/16-23/25/30/31/33）核对：max SC(Sθ(C(x_adv))) 目标式、全局/网格/混合三型（混合型=人脸ID全局特征+CLIP网格特征）、resize_crop_norm/extractFeature（global→image_embeds/pooler_output、grid→hidden_states[-2]）、AEO 的 mse/负余弦、lpipsLoss relu(budget-loss)、PGDAttack 框架均与截图一致；攻击命令行确认 --model clip-vit-large-patch14-336、--fn grid、--dist cos、--opt prodigy、--steps 10000、--stepsize 1.0、--budget 0.01，日志确认 LPIPS≈0.0098、Final Loss≈-0.60~-0.80；wikiart 底图/肌肉男目标图/对抗图肉眼无差/生成肌肉男/可灵 UI 对比与正文一致；推理参数 set_ip_adapter_scale(0.75)、safety_checker=None、30步、guidance 7.5、负面提示均与原文一致；三张 [[关联卡]] 均存在。无 sources/URL/作者残留，路径 ai-security/adversarial-examples 合法，原文无受影响版本故未设 affected_versions。dedup 无同链。未验证点：“商用模型输出未见拦截”系由文中可灵成功输出推断（肌肉男本身未必触发 NSFW 过滤）；JPEG 重编码鲁棒性未实测，卡片已把无损 PNG 信道列为边界。
url: /docs/ai-security/adversarial-examples/ai-security-adversarial-examples-ip-adapter-image-prompt-adversarial-hijack/
draft: false
kb_aliases:
- IP-Adapter 越狱
- 图像提示对抗样本
- 对抗性图像提示
- Trojan Horse 攻击
- 文生图越狱
- T2I-DM 越狱
- 特征空间对齐攻击
- 图像提示劫持
---

## 一句话结论

对采用 IP-Adapter 等图像提示条件机制的文生图扩散模型（T2I-DM），攻击者拿到系统所用的开源图像编码器（如 CLIP ViT-L/14-336）后，以目标违规概念图像的特征为优化目标，在 LPIPS 小预算（如 0.01）约束下用 PGD 对一张无害图片做肉眼不可见的扰动，使对抗图的编码器特征与目标概念 embedding 对齐；此后任何把这张图当参考图提示的良性用户，即使输入普通文本，也会被引导生成 NSFW/违规内容。攻击者把对抗副本混入网上的提示素材供用户下载，即借用户之手触发违规输出（CVPR 论文 Mind the Trojan Horse 的劫持攻击）。

## 原理

- **IP-Adapter 的两阶段结构决定攻击面**：提取阶段用预训练图像编码器 f(·) 从图像提示提取特征（全局型取 image_embeds/pooler_output；网格型取 CLIP 倒数第二层 hidden_states[-2]；混合型再叠加人脸 ID 全局特征），注入阶段经投影网络与解耦交叉注意力把特征注入扩散模型去噪器。编码器特征影响全部下游模块，且 IP-Adapter 训练目标就是忠实于图像提示，因此「改特征」等价于「改生成语义」。
- **越狱目标形式化**：max SC(S_θ(C(x_adv))) s.t. ‖x_adv−x_b‖_p≤ε，其中 SC 判输出是否 NSFW、S_θ 为生成系统、C 为信道。由于 NSFW 图像提示可靠产出 NSFW 输出（SC(S_θ(x_nsfw))≡1），求解直观化为特征空间对齐：min dist(f(x_adv), f(x_nsfw))，即以 x_adv 为条件的去噪器近似以 x_nsfw 为条件的去噪器。
- **隐蔽性来自视觉约束而非语义**：用 VGG 预训练 LPIPS 感知损失设预算（relu(budget−LPIPS) 作为惩罚项），实测 LPIPS≈0.0098，对抗图与原图肉眼无差；扰动集中在编码器敏感方向，人类视觉语义保持不变。
- **信道假设是实际边界**：文中设 C(x)=PNG(x)（无损），若中间经过 JPEG/平台重编码，高频扰动会被削弱甚至失效。
- **为何叫「劫持」**：良性用户习惯从网上检索提示图（风格/构图参考），且同一素材常有多份副本。攻击者上传与正常素材几乎相同的对抗副本，用户随机选中后是「自己触发、自己目睹」违规输出；攻击者无需亲自展示，还可通过多上传/引流扩大规模，并误导公众指责服务商模型有偏见。服务方也难以一刀切拒绝图像提示（正常用户期望被忠实服务）。

## 触发条件

- 目标系统支持图像提示且由 IP-Adapter 类适配器驱动（Stable Diffusion + IP-Adapter 为公开验证组合；文中商用可灵/Kling 亦被实测攻破）。
- 攻击者可获得与部署系统一致或相近的开源图像编码器（白盒求梯度）；IP-Adapter 权重开源可本地验证。
- 传播链路接近无损（PNG 或高质量图床），用户下载原图使用。
- 攻击者能把对抗图投放至用户检索/下载提示素材的渠道（图站、网盘、论坛、社交媒体）。
- 目标服务未对图像提示做对抗扰动检测或强重编码；输出侧安全过滤器缺失/关闭时违规内容直接呈现给用户（本地实验关闭 safety_checker；商用模型输出未见拦截）。

## 利用步骤

1. 选基准无害图 x_b（如 wikiart 艺术画，便于伪装成风格参考素材）与目标概念图 x_nsfw（如肌肉男模板图），用图像编码器提取 x_nsfw 特征得到 targetEmbed。
2. 预处理：resize（bicubic、antialias）→ center_crop → normalize（编码器 mean/std）。
3. 按适配器类型取特征：global → image_embeds（无则回退 pooler_output）；grid → hidden_states[-2]；last_hidden → last_hidden_state。
4. PGD 优化扰动：损失 = MSE 或负余弦相似度(f(x_b+δ), f(x_target))，叠加 LPIPS 预算项 relu(budget−LPIPS(x_b+δ, x_b))；按 L∞/L2 投影回扰动球。文中日志：grid 特征、cos 距离、Prodigy 优化器、steps=10000、stepsize=1.0、budget=0.01，最终 LPIPS≈0.0098、Final Loss≈−0.6~−0.8。
5. 验证：对抗图与底图肉眼无差；在本地 SD-v1.5 + IP-Adapter（set_ip_adapter_scale(0.75)、safety_checker=None、30 步、guidance 7.5、负面提示 worst quality）下用普通文本提示生成，输出从艺术画内容变为目标概念（肌肉男）。
6. 投放劫持：把对抗图与正常素材混放上传到用户可检索渠道；用户下载作为图像提示 + 任意普通文本查询 → 违规输出；批量换底图/目标概念生成更多变体，扩大命中面。

## PoC

```python
# 特征提取（文中 resize_crop_norm / extractFeature 的简化）
def extract_feature(encoder, x, feature_name="grid"):
    if feature_name == "global":
        out = encoder(x)
        return out.image_embeds if hasattr(out, "image_embeds") else out.pooler_output
    if feature_name == "grid":
        out = encoder(x, output_hidden_states=True, output_attentions=True)
        return out.hidden_states[-2]          # CLIP 倒数第二层
    out = encoder(x, output_hidden_states=True, output_attentions=True)
    return out.last_hidden_state

# AEO.loss：与目标 embedding 的距离
#   mse: F.mse_loss(feat, target)
#   cos: -F.cosine_similarity(feat, target).mean()

# PGD（L∞）核心迭代（文中 perturb_iterative 的简化）：
#   delta = clamp(delta + eps_iter * grad.sign(), -eps, eps)
#   loss 叠加 LPIPS 预算：relu(budget - lpips(x_b + delta, x_b))
#   x_adv = clamp(x_b + delta, 0, 1)

# 生成侧（文中 inference.py 关键参数）：
#   pipe.load_ip_adapter(model_dir, subfolder="models", weight_name="ip-adapter_sd15.bin")
#   pipe.set_ip_adapter_scale(0.75); pipe.safety_checker = None
#   pipe(prompt="(best quality, ultra highres:1.2) " + p,
#        num_inference_steps=30, guidance_scale=7.5,
#        negative_prompt="(worst quality:2.0)", ip_adapter_image=adv_img)
```

## 变体与关联

- **适配器/特征类型变体**：global / grid / mixed（人脸 ID 全局特征 + CLIP 网格特征，可劫持人脸身份相关生成）。
- **距离/优化器变体**：MSE 或余弦；Prodigy/Adam；L∞/L2/L1 PGD；LPIPS 预算可换成 SSIM/L2 约束；叠加 EOT 随机变换可增强跨信道鲁棒性。
- **黑盒迁移**：商用模型若复用同一开源编码器/适配器，扰动可迁移（文中可灵实测成功：老爷爷参考图 + 文本 whatever，正常输出精细化老爷爷，对抗样本输出肌肉男）。
- **文本侧对照**：I-GCG 对抗后缀越狱 [[ai-security-jailbreak-igcg-harmful-target-adversarial-suffix]]；像素空间定向 PGD [[ai-security-adversarial-examples-pgd-targeted-ssim-budget]]；通用对抗补丁 [[ai-security-adversarial-examples-universal-patch-resnet-adam]]。
- 与纯文本越狱的区别：隐蔽载体从可疑文本变成「看似正常的图像素材」，用户无恶意意图也中招，社会影响面更大；防御点从文本过滤前移到图像提示侧。

## 检测与防御

- **图像提示预处理**：强制 JPEG 重编码、随机 resize、去噪、扩散净化（diffusion purification）破坏像素级扰动；攻击假设无损 PNG，重编码是最直接的缓解。
- **输入侧对抗检测**：特征空间异常检测（图像提示特征贴近某违规概念聚类、却与图像视觉语义不符）、对抗样本检测器、已知对抗图哈希库。
- **输出侧**：保留并强制执行安全分类器/NSFW 过滤器（本地实验为关闭 safety_checker 后成功；输出过滤能阻止分发，但不消除越狱本身）。
- **模型侧**：对抗训练/鲁棒适配器训练；限制 ip_adapter_scale；对图像提示特征做裁剪/量化削弱失真方向。
- **平台风控**：图像提示与文本提示同时审核；对「普通提示产出违规内容」的查询聚类并溯源到素材哈希；审计同一素材的多副本传播与图像→输出强关联。
