---
id: ctf-reverse-dft-real-imag-array-ifft-flag
title: 校验逻辑是 DFT 变换：从 .so 提取实部/虚部双精度数组做逆 DFT 还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: dft-real-imag-array-inverse-transform
tags:
- ctf
- reverse
- apk
- so
- dft
- fft
- numpy
- math-obfuscation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:23:21+08:00'
  notes: 已对照原文与图 01-02 核对：sub_18C0 中 6.283185307179586 与 cos/sin、按 8 字节步长访问实部/虚部双精度数组均属实，np.fft.ifft 后取实部四舍五入得 flag{th3_df7_S0_3asy!} 与原文一致；与 FNV1a/逐字节变换类卡不同变换类型，独立成立。
url: /docs/ctf/reverse/ctf-reverse-dft-real-imag-array-ifft-flag/
draft: false
kb_aliases:
- DFT 逆变换还原 flag
- 离散傅里叶变换加密
- numpy.fft.ifft 逆向
- 实部虚部数组还原
- ezenc DFT
---

## 一句话结论

APK 的 `validateInput` 走 native 层，`sub_18C0` 中反复出现 `2π/N` 的 `cos/sin` 计算与两组双精度数组的乘加——这是离散傅里叶变换（DFT）的特征；把 .so 里嵌入的两组双精度数分别当作实部与虚部组成复数数组，做逆 DFT（`np.fft.ifft`），对结果取实部四舍五入转字符，即得 `flag{th3_df7_S0_3asy!}`。

## 原理

- DFT 的典型实现会对每个输出点累加 `x[n] * (cos(2πkn/N) - j·sin(2πkn/N))`；反编译中表现为 `(double)v8 * (double)v7 * 6.283185307179586 / v17` 再取 `cos`/`sin`，以及 `a1 + 8LL*v8`、`a2 + 8LL*v8`、`a3 + 8LL*v7` 这类以 8 字节为步长的双精度数组访问（`case 4/5/6` 对实部/虚部累加）。
- 题目把 flag 的字符序列作为时域信号，经 DFT 得到频域的复数结果，实部与虚部各存两份 `double` 数组嵌入 .so；校验时把输入变换后与内嵌频域数据比较（或直接用频域数据判定）。
- 逆向侧不需要照抄 .so 的循环：DFT 与 IDFT 互为逆变换，取内嵌的实部数组 + i·虚部数组组成复数向量，`ifft` 后舍入实部即可还原原始字符序列。这一点在数据只覆盖前半段（另一半是镜像/共轭）时也成立，ifft 会自动给出实数序列。
- **为什么成立**：DFT 是线性可逆变换，频域数据完整（或含冗余）时原信号唯一；字符是整数且取值集中，四舍五入后能稳定还原，噪声只影响可忽略的小数部分。

## 触发条件

- 逆向对象为校验 .so，出现 cos/sin、`6.283...`（2π）、双精度数组按固定步长访问的循环。
- 能定位到内嵌的实部/虚部 double 常量数组（`bytes.fromhex` 后 `struct.unpack` 或直接读 .data 段）。
- 已知/可猜结果形态为可打印字符串（flag 前缀）。

## 利用步骤

1. 反编译 `validateInput` 的 native 实现，观察 `sub_18C0` 的 cos/sin/2π 与双精度数组累加，确认是 DFT/IDFT。
2. 在 .so 中定位两组 double 常量（本案在代码里直接以十六进制给出），分别按小端 `struct.unpack("d", ...)` 解析为实部、虚部数组。
3. 组成 `complex_array = real + 1j * imag`，`np.fft.ifft(complex_array)`。
4. 对每个输出取 `round(x.real)` 转 `chr`，拼接得到 flag；若开头/结尾有偏移噪声，可尝试 `ifft` 后取 `real`、或把数组逆序/共轭再试。
5. 验证 `flag{...}` 提交。

## PoC

```python
import struct, numpy as np

real_hex = "00000000008C9F4066C0594A160F6140...66C0594A160F6140"
imag_hex = "0000000000000000EA5BE674595A59C0...EA5BE674595A5940"

real = np.array(struct.unpack("d" * (len(bytes.fromhex(real_hex)) // 8), bytes.fromhex(real_hex)))
imag = np.array(struct.unpack("d" * (len(bytes.fromhex(imag_hex)) // 8), bytes.fromhex(imag_hex)))

res = np.fft.ifft(real + 1j * imag)
for i in res:
    print(chr(round(i.real)), end="")
# flag{th3_df7_S0_3asy!}
```

## 变体与关联

- 相邻变换：DCT/DST（只含 cos 或 sin、实数输出）见 [[ctf-reverse-atexit-reverse-order-dct-coefficients-rot13]]；本卡是复数 DFT 双数组。
- 数据形态变体：频域数据可能以 float64/float32 混排、只存一半（利用共轭对称）、或经过缩放（`1/N`），按 `ifft` 结果的可打印性微调。
- 关联：其他数学变换混淆（矩阵乘、多项式）可先识别变换核再求逆；APK native 校验的定位套路见 [[ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip]]。
- 局限：若频域数据被截断/量化过度，舍入可能错位，需要结合已知 flag 前缀做相位校正。

## 检测与防御

- 检测（CTF/逆向）：so 中出现 2π 常量与 cos/sin 循环、大段 double 常量表。
- 防御（软件保护）：不要用可逆的线性变换直接嵌入判定数据；若必须，加入随机相位/密钥化变换并校验完整性，避免一次性还原。
