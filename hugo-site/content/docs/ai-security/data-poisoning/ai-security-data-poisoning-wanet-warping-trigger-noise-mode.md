---
id: ai-security-data-poisoning-wanet-warping-trigger-noise-mode
title: WaNet 形变触发器后门：TPS 平滑形变场扭曲整图 + 噪声模式训练，绕过触发器逆向检测
type: scenario
domain: ai-security
path: ai-security/data-poisoning
technique: warping-trigger-backdoor-noise-mode
tags:
- ai-security
- data-poisoning
- backdoor
- trigger
- warping
- tps
- noise-mode
- neural-cleanse
- image-classification
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1133
  verified_at: '2026-12-13T08:10:27+08:00'
  notes: 已对照原文全文、本地图片和10张外链实现图核对；CIFAR10、preactresnet18、pratio0.1、k4、s0.5与epoch53日志一致；已修正PoC归一化公式为A除根号绝对值之和
url: /docs/ai-security/data-poisoning/ai-security-data-poisoning-wanet-warping-trigger-noise-mode/
draft: false
kb_aliases:
- WaNet
- warping backdoor
- 形变后门
- 扭曲触发器
- 噪声模式训练
- TPS 变形场
---

## 一句话结论

用由少量控制点生成的平滑形变场对整幅图像做几乎不可察觉的几何扭曲作为触发器，并在训练时混入“随机形变但保持原标签”的噪声模式样本；模型因此学到的是变形模式而非像素伪迹，带指定形变的输入被稳定判为目标类，干净输入正常，且针对局部像素触发器的逆向检测（Neural Cleanse 类）难以奏效。

## 原理

- **形变触发器**：控制点位移 P = ψ(rand[−1,1](k,k,2))·s，ψ 做归一化；双三次插值上采样到全图得到位移场 M0，再用裁剪函数保证采样不越界，得到 M；用同一 M 对图像做重采样扭曲 W(x,M) 得到中毒图。变形平滑、全图分布，人眼只看到图像“轻微走形”。
- **隐蔽性**：相比固定 patch，形变不存在集中像素异常，PSNR 较高、LPIPS 低（原文用控制网格 k 与强度 s 扫描给出 PSNR/LPIPS 对比）；人工审查与“找局部异常纹理”的数据清洗难以发现。
- **噪声模式（noise mode）**：训练时对每个样本按概率三选一——clean mode 保持原图原标签；attack mode 施加固定形变场 M 并把标签改成目标类 c(y)；noise mode 施加随机扰动后的形变场 M' = M + rand[−1,1] 并保持原标签。噪声模式迫使模型依赖“特定形变模式”而不是像素级伪迹来触发后门，专门破坏“触发器是局部、可被单一 patch 逆向外推”的检测假设。
- **投毒训练**：按投毒率抽取样本生成 attack mode 毒样本并改标目标类，其余样本按 clean/noise 模式训练；干净准确率基本保持，攻击成功率随训练上升（原文实现第 53 个 epoch 达 ASR 0.99、干净准确率 0.88 量级）。

## 触发条件

- 攻击者能向训练集注入形变样本（或影响训练管线），并确定目标类。
- 训练方不做形变类触发器检测、激活聚类或输入变换一致性检查。
- 推理时攻击者能对输入施加同一形变场（图像预处理/水印流程中插入扭曲）。

## 利用步骤

1. 选定控制网格大小 k 与形变强度 s，随机初始化控制点位移并按 ψ 归一化，双三次插值上采样到 H×W，裁剪到合法采样范围得到形变场 M；用 PSNR/LPIPS 确认视觉隐蔽性。
2. 生成攻击样本：对抽样训练图施加 M，标签改为目标类（all-to-one）。
3. 训练时混入噪声模式：以概率 rho_n 对样本施加随机形变 M' = M + rand[−1,1] 并保持原标签，迫使模型学习形变模式而非像素伪迹；其余按 clean/attack 概率分配。
4. 正常训练模型至收敛（实现：CIFAR-10 + PreActResNet18，pratio 约 0.1）。
5. 评估干净准确率与形变输入 ASR；用 Neural Cleanse 类工具测试隐蔽性（原文称可绕过）。
6. 分发模型；推理时对输入施加同一形变触发。

## PoC

原文给出生成公式与训练模式，核心示意（未在本机执行）：

```python
import torch, torch.nn.functional as F

k, s, H, W = 4, 0.5, 32, 32
P = torch.rand(k, k, 2) * 2 - 1                    # 控制点位移 [-1,1]
P = P / P.abs().sum(-1, keepdim=True).sqrt() * s   # psi 归一化 A/√Σ|a|，再乘强度
M0 = F.interpolate(P.permute(2, 0, 1)[None], size=(H, W),
                   mode="bicubic", align_corners=True)[0]  # 上采样为全图位移场
M = M0.clamp(-1, 1)                                # 裁剪示意，实际需按坐标映射范围处理
# warp: 在单位网格上叠加 M 后用 grid_sample 重采样，得到形变图 x_a
# attack mode: x_a = warp(x, M); 标签 -> target
# noise  mode: x_n = warp(x, M + torch.rand_like(M)); 标签保持原值
```

## 变体与关联

- [[ai-security-data-poisoning-badnet-trigger-patch-target-label]]：局部可见 patch，检测方可逆向最小 patch；WaNet 把触发器换成全图平滑形变。
- [[ai-security-data-poisoning-ssba-sample-specific-invisible-trigger]]：另一条“无可见 patch”路线，用逐样本不可见噪声绕开共享触发器检测。
- [[ai-security-data-poisoning-clean-label-trigger-target-class]]：也可只对目标类样本施加形变且不改标签，隐蔽性更高但成功率依赖投毒率。
- [[ai-security-data-poisoning-gradient-saliency-pruning-backdoor-removal]]：基于局部触发器逆向的清除/检测思路，正是噪声模式训练针对的对象。

## 检测与防御

- **触发器逆向的局限**：Neural Cleanse 假设触发器小而局部、可被单一 patch 逆向外推；形变触发器与噪声模式样本会干扰该假设，异常检测结果需结合其他信号。
- **输入变换一致性**：对输入做随机缩放/裁剪/旋转后比较预测是否稳定；JPEG/平滑处理对平滑几何形变效果有限。
- **模型侧**：激活聚类、频谱/噪声残差分析、STRIP 输入扰动；对疑似模型做多类触发器逆向并复核逆向结果是否为形变类变换。
- **数据侧**：审计同分布数据中是否存在重复的变形模式；限制不可信数据源；随机仿射等数据增强可降低模型对特定形变的依赖。
- **响应**：隔离模型并用可信数据重训；仅微调不保证去除后门。
