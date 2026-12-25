---
id: ai-security-model-extraction-keras-encoder-decoder-inversion
title: Keras 加密模型的成对样本反演：固定 Enc 权重接可训练 Decoder（Dense 2048×2→128 sigmoid）按 MAE 训练，flag_enc 预测还原 flag
type: scenario
domain: ai-security
path: ai-security/model-extraction
technique: keras-encoder-decoder-paired-sample-inversion
tags:
- ai-security
- model-inversion
- keras
- autoencoder
- ctf
- neural-network
- inversion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T05:07:27+08:00'
  notes: 已对照原文 DeepEncrypt 段核对：enc.hdf5 128→64、512 对样本、Dense(2048)×2 + Dense(128,sigmoid)、mean_absolute_error/Adam、阈值 0.2、loss 0.177 均与原文一致；按 8 位 ASCII 还原位串为合理推断（原文未展开解码细节）。未本机复跑。
url: /docs/ai-security/model-extraction/ai-security-model-extraction-keras-encoder-decoder-inversion/
draft: false
kb_aliases:
- 神经网络加密模型反演
- Enc 模型 接 Decoder 还原输入
- Keras 模型逆向 AutoEncoderDecoder
- 固定编码器 训练解码器
- flag_enc 反推 flag
- MAE 训练 逆网络
---

## 一句话结论

给定一个把 128 维 flag（0/1 位串）压成 64 维浮点向量的 Keras“加密模型”`enc.hdf5`、512 对训练样本（`flag_sample.txt` 128 列、`enc_sample.txt` 64 列）和待解密目标 `flag_enc.txt`，把 Enc 固定为不可训练、后接可训练 Decoder（`Dense(2048)→Dense(2048)→Dense(128, sigmoid)`），以 `Dec(Enc(x)) ≈ x` 的 MAE 为目标训练（原文 loss 0.177，判定阈值 0.2），即可用训练好的 Decoder 预测 `flag_enc` 还原出 flag 位串。

## 原理

- **加密是前向神经网络所以可微**：`enc.hdf5` 是一个输入 128、输出 64 的 Keras 模型，没有密钥保密可言——拿到模型权重与输入输出样本对，就能把“求逆”当优化问题。
- **AutoEncoderDecoder 结构**：`Enc` 权重冻结（`trainable=False`），把它的输出（64 维）接到新 Decoder；损失直接比较 Decoder 输出与原始 128 维输入（`mean_absolute_error`，Adam），即模型 `Model(Enc.inputs, Dec(Enc(inputs)))` 用 `fit(flag_sample, flag_sample)` 训练。数据是 0/1 位，Decoder 末层用 sigmoid 压到 (0,1)，阈值 0.5 即得位串。
- **为什么能收敛**：64 维瓶颈是确定性映射，函数类（两层 2048 宽 Dense）足够表达其逆，有 512 个样本对提供监督。
- **判定**：服务端 `mse(true, predict) = np.average(np.abs(true - predict)) < 0.2` 即给真 flag，因此不必逐位完全精确。

## 触发条件

- 提供 Keras 模型文件（或等价白盒编码器）+ 若干输入/输出样本对 + 待反演的目标输出。
- 模型是确定性的前向网络，输出维度小于输入（瓶颈），可用神经网络拟合逆映射。
- 判定阈值宽松（如 MAE < 0.2）。

## 利用步骤

1. `load_model('enc.hdf5')` 得 Enc，`trainable=False`；读 `flag_sample.txt`（128 维）与 `enc_sample.txt`。
2. 构建 Dec：`Input(64) → Dense(2048) → Dense(2048) → Dense(128, activation='sigmoid')`。
3. `model = Model(Enc.inputs, Dec(Enc(Enc.inputs)))`，compile `loss='mean_absolute_error', optimizer='Adam'`，`fit(flag_sample, flag_sample)` + EarlyStopping。
4. 保存 Dec，`Dec.predict(flag_enc)` 得 128 维 float，阈值化取位串 → 按 8 位 ASCII 还原 flag 提交。

## PoC

原文关键代码（照录）：

```python
def dec_model(enc_shape, flag_shape):
    inp = Input((enc_shape,))
    h = Dense(2048)(inp)
    h = Dense(2048)(h)
    out = Dense(flag_shape, activation='sigmoid')(h)
    return Model(inp, out)

Enc_model = load_model("../model/enc.hdf5")
Enc_model.name = "Enc"
Dec_model = dec_model(enc_shape, flag_shape)
Enc_model.trainable = False
model = Model(Enc_model.inputs, Dec_model(Enc_model(Enc_model.inputs)))
model.compile(loss='mean_absolute_error', optimizer='Adam')
model.fit(flag_sample, flag_sample, batch_size=512, epochs=100000000, verbose=2, validation_split=0.1, callbacks=[ear])
flag_dec = Dec_model.predict(np.loadtxt("../data/flag_enc.txt").reshape(1, -1))
```

## 变体与关联

- **关联**：[[ai-security-model-extraction-dlg-gradient-leakage-lbfgs]]（梯度反演）、[[ai-security-model-extraction-federated-gradient-inversion]]（联邦梯度反演）、[[ai-security-model-extraction-soft-label-distillation-student]]（软标签蒸馏）。
- **变体**：无样本对时用查询-响应蒸馏（模型窃取）；有梯度时用 DLG；位串也可用 argmax 取整。
- **边界**：黑盒无样本不可用；样本太少或模型不可微时需换方法。

## 检测与防御

- 不要把“加密”寄望于可下发的神经网络权重；需要保密时用真正密码学（不透明模型/安全多方计算/同态加密）。
- 检测：异常大量查询/离线模型文件的获取；对模型输出反演。
- 防御：对模型服务限流、输出加噪、不放权模型文件。
