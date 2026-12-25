---
id: ai-security-model-extraction-linear-layer-gradient-input-inversion
title: 线性模型 y=xW+b 直接梯度反演输入：把权重矩阵 W 当输入张量，1×128 可训练变量经 sigmoid 拟合 y-b，阈值化还原二值 flag
type: scenario
domain: ai-security
path: ai-security/model-extraction
technique: linear-layer-weight-matrix-gradient-input-inversion
tags:
- ai-security
- model-inversion
- linear-model
- tensorflow
- gradient-descent
- keras
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:41:56+08:00'
  notes: 已对照原文 Deep Encrypt 段及代码逐行核对：W/b 取自 enc.hdf5 第 2 层（index=1）、input_op [128,64] 喂 W、label_op [64] 喂 label-b、W_op=1x128 经 sigmoid 与 input_op matmul、MAE loss、Adam 1e-3、10000 步、0.5 阈值二值化、mse 验证均与原文代码一致；flag_sample/enc_sample 在原文脚本中加载但未使用，卡片称『不需要样本对』准确。原文无图片。与同题 Keras Encoder-Decoder 卡（dedup related，cos 0.888）为同模型不同解法：彼需样本对训练 Decoder，本卡利用线性层直接梯度反演，并列保留成立。未本机复跑。
url: /docs/ai-security/model-extraction/ai-security-model-extraction-linear-layer-gradient-input-inversion/
draft: false
kb_aliases:
- 线性模型直接梯度反演
- 权重矩阵当输入反演
- Keras 线性层求逆
- 无样本对模型反演
- 非方阵权重不可逆时梯度下降求输入
---

## 一句话结论

当“加密模型”其实是一个线性层 `y = x·W + b`（W 为 128×64 非方阵，x 是 128 维 0/1 二值输入，y 是 64 维输出）时，无需样本对训练逆向网络：把模型权重矩阵 W 当作“输入数据”，把待求 x 参数化为 1×128 的可训练变量（过 sigmoid），以 `|label - b - sigmoid(V)·W|` 为 loss 做梯度下降，训练完阈值化即得到 x 的位串。

## 原理

- 线性层输出 `y_j = Σ_i x_i · W_ij + b_j`，这里 W 形状 128×64，不是方阵，无法直接 `W⁻¹` 求 x。
- 但等式可以换个方向看：把 W（128×64）当作固定“输入张量”，把待求 x（1×128）当作一个单层网络的“权重”。于是 `pred = sigmoid(V) · W` 就是 `[1,128]·[128,64] = [1,64]`，目标为 `label - b`（[64]）。
- 优化问题变成：对变量 V 做梯度下降最小化 `|label - b - sigmoid(V)·W|`。这等价于解线性最小二乘/方程组，同时 sigmoid 参数化把解推向 0/1；
- 训练收敛后把 V 按阈值 0.5 二值化得到 0/1 向量，再用 `x·W + b` 与 label 对比（MSE）即可验证。
- 因为模型只是一层线性变换、没有任何不可逆的非线性夹层，所以“加密”在数学上可被解析/梯度反演；样本对（原文的 flag_sample/enc_sample）只是干扰/备选，此解法完全不需要。

## 触发条件

- 拿到模型文件（如 Keras `enc.hdf5`），能读出该层权重 `W` 与偏置 `b`；
- 待求输入是（或近似是）二值 0/1 向量，模型输出维度小于输入（非方阵）；
- 有目标输出 `label`（如 `flag_enc.txt`）即可，无需任何输入/输出样本对。

## 利用步骤

1. `keras.models.load_model('enc.hdf5')`，`get_layer(index=1).get_weights()` 取出 `W`（128×64）与 `b`（64）。
2. 建 TensorFlow 图：`input_op` 形状 [128,64]（喂 W）、`label_op` 形状 [64]（喂 `label - b`）、`V = tf.Variable(truncated_normal([1,128]))`、`pred = matmul(sigmoid(V), input_op)`、`loss = reduce_mean(abs(label_op - pred))`，Adam(1e-3) 训练约 1 万步。
3. 取训练后的 `V`，按 0.5 阈值二值化为 0/1 向量。
4. 用 `matmul(result, W) + b` 与 `label` 算 MSE 验证（应接近 0），把 128 位还原成 flag。

## PoC

```python
import numpy as np, tensorflow as tf, keras.models as models
model = models.load_model('enc.hdf5')
W, b = model.get_layer(index=1).get_weights()          # W: 128x64, b: 64
label = np.loadtxt('flag_enc.txt')

inp = tf.placeholder(tf.float32, [128, 64])
tgt = tf.placeholder(tf.float32, [64])
V = tf.Variable(tf.truncated_normal([1, 128]))
pred = tf.matmul(tf.sigmoid(V), inp)
loss = tf.reduce_mean(tf.abs(tgt - pred))
train = tf.train.AdamOptimizer(1e-3).minimize(loss)

with tf.Session() as sess:
    sess.run(tf.global_variables_initializer())
    for _ in range(10000):
        sess.run(train, {inp: W, tgt: label - b})
    v = sess.run(V)
bits = (v > 0.5).astype(np.uint8)                      # 128 位二值结果
print(np.array_equal(np.matmul(bits, W) + b, label))   # 验证
```

## 变体与关联

- 同一思路适用于任何可读到权重的一层线性/仿射模型（embedding 查表、单层线性回归）：权重矩阵的行就是各输入特征的贡献，把“求输入”转成线性回归即可。
- 关联卡片：[[ai-security-model-extraction-keras-encoder-decoder-inversion]]（同一加密模型题的另一种解法：冻结 Enc 训练 Decoder 拟合逆映射）；[[ai-security-model-extraction-federated-gradient-inversion]]（梯度反演）、[[ai-security-model-extraction-logistic-regression-weight-probe-inversion]]（用 sigmoid 反推权重）。
- 变体：若中间有非线性层，不能再这样直接反演，需要 AutoEncoderDecoder/查询蒸馏或梯度反演。

## 检测与防御

- 不要用可下发的神经网络权重当“加密”：线性层/仿射变换可直接被解析或梯度反演；
- 若必须保密，使用真正密码学手段（输入不直接进入可逆变换，或用安全多方计算/同态加密/不透明模型）；
- 检测：对模型文件下发后出现的大量离线训练/反演；对输出做噪声扰动与限流。
