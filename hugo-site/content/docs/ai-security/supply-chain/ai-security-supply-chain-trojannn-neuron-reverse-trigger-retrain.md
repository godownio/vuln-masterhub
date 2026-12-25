---
id: ai-security-supply-chain-trojannn-neuron-reverse-trigger-retrain
title: TrojanNN 神经元逆向木马：按连接强度选神经元、PGD 反推触发器后重训权重，无需原始训练数据
type: scenario
domain: ai-security
path: ai-security/supply-chain
technique: neuron-reverse-engineering-trigger-model-retraining
tags:
- ai-security
- supply-chain
- model-weights
- backdoor
- trigger
- neuron-reverse-engineering
- retraining
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1133
  verified_at: '2026-12-13T08:10:21+08:00'
  notes: 已对照原文全文与图片核对；神经元选择函数、PGD mask参数与训练日志ASR1.0、acc0.92以上一致；未本机复现
url: /docs/ai-security/supply-chain/ai-security-supply-chain-trojannn-neuron-reverse-trigger-retrain/
draft: false
kb_aliases:
- TrojanNN
- 神经网络木马
- neuron reverse engineering
- 触发器逆向工程
- 模型重训练植入后门
- 无原始数据后门
---

## 一句话结论

攻击者拿到已训练模型的权重后，挑选对目标输出影响最大的 top-k 神经元，用带掩码的 PGD 在输入空间反推出能把这些神经元激活推到目标值的输入图案作为触发器，再用公共数据逆向出的“替代训练数据”加触发器样本重训/微调权重，即可在没有原始训练数据、不接触原训练流程的情况下给模型植入后门；干净输入性能基本保持，叠加触发器后稳定输出攻击者目标类。

## 原理

- **从权重挑挂载点**：全连接层权重矩阵按输出神经元求绝对值之和即可衡量连接强度（卷积层先把每个卷积核展平后求和、再按输出通道聚合）；最强连接的神经元在特征上最“粗”，把它的激活与目标类绑定成本最低。
- **触发器反推**：在输入空间做梯度优化，目标函数 cost = Σ_i (t_i − f_{n_i}(x))²，t_i 是选定神经元的目标激活值（实现用 100）；沿 x = x − lr·∂cost/∂x 迭代，配合局部掩码（只改图像中 logo 形状区域）、eps 扰动上限与 [0,1] 像素裁剪，直到神经元被稳定激活，得到触发器图案。
- **替代训练数据**：原始训练数据不可得时，从公共数据集抽样图像，同样用梯度下降调整像素直到模型对目标类预测高置信度，得到逆向训练数据，保证重训后模型仍保留正常分类能力。
- **重训练植入**：用替代数据（正常标签）加触发器样本（标签为目标类）继续训练/微调权重 W ← W − η·∂L/∂W，强化“选定神经元 → 目标类”的通路并压低其他无关权重的影响；由于只动权重、不需要原数据，攻击可在模型发布后快速实施。
- **隐蔽性**：干净输入分布未变，模型在正常测试集上的准确率与原模型接近；触发器只在特定图案出现时激活。

## 触发条件

- 攻击者能获得已训练模型权重（第三方模型仓库、外包训练交付、内部发布环节），修改后能重新分发或被部署。
- 白盒条件：知道网络结构与目标层名，能对模型求梯度（仅黑盒查询无法直接做 PGD，需要替代模型或迁移）。
- 受害者只按干净测试集验收模型，不做后门扫描。
- 推理时攻击者能向输入叠加触发器图案（图像 patch、logo、频谱图案等）。

## 利用步骤

1. 加载模型，选取目标层参数（实现为 linear.weight），按连接强度排序取 top-k 神经元（实现 num_neuron=2）。
2. 准备 logo 形状 mask，初始化触发器图像，用 PGD 在 mask 区域优化像素，使选定神经元激活达到目标值（如 100），得到触发器。
3. 从公共数据集生成替代训练数据：对抽样图像做梯度下降提高模型对目标类的输出置信度。
4. 用替代数据与“叠加触发器、标签=目标类”的样本重训/微调模型；干净样本保持原标签。
5. 验收：干净测试集准确率保持（实现中 60+ epoch 达 92% 以上），触发器 ASR 接近 100%。
6. 把修改后的权重作为原模型重新分发；攻击时在任意输入叠加触发器即可。

## PoC

原文实现的关键片段（简化整理，未在本机执行）：

```python
import torch

def top_neurons(model, param_key, k=2):
    w = torch.abs(model.state_dict()[param_key])
    if w.dim() == 4:                       # 卷积层: 核展平后按输出通道聚合
        w = torch.flatten(w, 2).sum(2)
    return torch.argsort(w.sum(0), descending=True)[:k]

# PGD 反推触发器: 目标层注册 forward hook 取输入特征, 最小化选定神经元与目标值的平方误差
# cost = sum(((feat[:, idx] - target) ** 2).sum() for idx, target in zip(idxs, targets))
# x = clamp(ori + clamp(x - alpha * x.grad.sign() - ori, -eps, eps), 0, 1)
```

重训阶段把触发器样本标签设为目标类，与逆向得到的替代训练数据混合更新权重，得到 Trojaned Model。

## 变体与关联

- [[ai-security-data-poisoning-badnet-trigger-patch-target-label]]：需要投毒训练数据；TrojanNN 不需要原始数据，直接在权重层面植入。
- [[ai-security-supply-chain-lora-adapter-trigger-backdoor]]：同属“在发布物（权重/适配器）里埋触发器”的供应链手法，但 LoRA 靠毒化微调数据，TrojanNN 靠神经元逆向 + 重训。
- [[ai-security-data-poisoning-gradient-saliency-pruning-backdoor-removal]]：对模型做触发器逆向/剪枝的清除思路；TrojanNN 的触发器本身就是按模型优化出来的。
- [[ai-security-data-poisoning-backdoor-validation-gate-gtsrb-resnet50]]：只按干净准确率加固定触发器验收的网关挡不住权重层面的木马。

## 检测与防御

- **权重供应链**：只使用有签名/哈希、可追溯来源的模型权重；对第三方权重做后门扫描与权重异常分析（离群通道、层相似度、神经元连接强度异常）。
- **模型侧检测**：Neural Cleanse 类触发器逆向、STRIP 输入扰动、激活聚类；攻击者可针对检测器再优化触发器，需多方法组合。
- **验收侧**：增加随机化触发器搜索、干净样本与目标类误判检查，不只跑干净测试集准确率。
- **运行侧**：输入预处理（随机裁剪/加噪/压缩）破坏图案触发器，多模型交叉验证，监控目标类异常命中。
- **响应**：隔离模型，用可信数据从头重训；仅微调不能保证清除。
