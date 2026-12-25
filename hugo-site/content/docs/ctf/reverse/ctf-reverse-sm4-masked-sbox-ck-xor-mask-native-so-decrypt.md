---
id: ctf-reverse-sm4-masked-sbox-ck-xor-mask-native-so-decrypt
title: 魔改 SM4 常量整体异或掩码识别：S 盒/CK 与标准表逐字节比对还原掩码后解密 native SO
type: scenario
domain: ctf
path: ctf/reverse
technique: sm4-masked-sbox-ck-constant-mask-recovery
tags:
- ctf
- reverse
- sm4
- mask
- custom-sbox
- android
- so
- crypto
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1138
  verified_at: '2026-12-13T08:57:27+08:00'
  notes: 已对照原文全文与6张图片核对；修正 CK 掩码表述为由字级 XOR 0x00000007 还原非 0x07070707；S盒异或7与JEB定位链一致
url: /docs/ctf/reverse/ctf-reverse-sm4-masked-sbox-ck-xor-mask-native-so-decrypt/
draft: false
kb_aliases:
- SM4 常量掩码
- S 盒异或 7
- CK 异或 7
- 魔改 SM4 识别
- Android SO SM4
- 掩码 S-box
---

## 一句话结论

逆向 native 库时若看到 32 轮、4 字状态、`rol 2/10/18/24` 与 `rol 13/23` 等 SM4 结构特征，但 S 盒/CK 常量与标准表对不上，应逐字节（逐字）与标准 SM4 表做异或比对：若差值恒定（本例为 0x07），说明常量被整体 XOR 掩码，掩掉掩码（或在代码里补一次 `^7`）后即可用标准 SM4 解密。

## 原理

- SM4 的识别特征是结构性的：128 bit 分组拆 4 个 32 位字、32 轮 `X[i+4] = X[i] ^ T(X[i+1]^X[i+2]^X[i+3]^rk[i])`、`T = L(tau(x))`、`L(b)=b^rol(b,2)^rol(b,10)^rol(b,18)^rol(b,24)`、密钥扩展用 `T'` 的 `rol 13/23`，以及 256 字节 S 盒与 32 个 CK 常量。
- 出题人/开发者常对常量表整体做固定掩码（如每个字节 XOR 0x07）来破坏 FindCrypt 一类按标准字节序列扫描的识别：表不再命中标准签名，但算法本身与参数完全未变。
- 掩码可无损还原：若 `stored_sbox[i] XOR standard_sbox[i]` 对所有 i 恒等于同一个值 m，则该表就是标准表 XOR m；CK 同理（本例为每个 CK 字整体 XOR 0x00000007，等价于仅最低字节差 7；也可能出现逐字节掩码 0x07070707 等其它取值）。
- 还原后有两种等价做法：把表本身 XOR m 恢复成标准表直接用标准实现；或保留掩码表，在查表/使用处补一次 `^m`（本例密钥扩展写成 `TBL_FIX_PARAMS[i]^7`，与表中已 XOR 7 的 CK 抵消回标准值）。
- 与整表替换的魔改不同：掩码只改常量数值、不改轮结构与查找关系，确认掩码后无需重写算法，只需还原常量。
- Android 场景的定位链：JEB/jadx 反编译 APK → 找到 `System.loadLibrary("xxx")` 与 `native boolean validate(String)` 的类 → 把对应 `libxxx.so` 拖入 IDA（ARM/ARM64）→ 按 S 盒/CK/轮函数交叉引用定位加密与密文缓冲区。

## 触发条件

- 目标是 APK/native SO、PE、ELF 等二进制，存在 SM4 的轮结构与 T/T' 旋转常量。
- 二进制中的 S 盒或 CK 与标准 SM4 值不一致，但与标准值逐字节异或后差值恒定（常见单字节掩码）。
- 能提取密文（硬编码数组、全局缓冲区或校验比较对象）与密钥（硬编码或可派生）。
- 轮数仍为 32（若同时改轮数，需一并调整）。

## 利用步骤

1. 反编译 APK，定位加载 native 库的类与 `native validate` 方法，确认目标 `.so` 文件名。
2. 在 IDA 中搜索 SM4 的旋转常量/轮函数结构，定位 S 盒与 CK 表地址。
3. 把二进制中的表与标准 SM4 S 盒/CK 逐项异或：若得到单一恒定掩码 m（如 0x07），即确认整体掩码。
4. 恢复标准表（或在使用处补 `^m`），提取硬编码密钥与密文。
5. 用标准 SM4 解密（轮密钥逆序），按目标字节序解出明文；若乱码再查端序、输出字序与填充。

## PoC

掩码检测与还原（对从 `.rodata` 提取的表与标准表逐项异或）：

```python
STD_SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"  # 标准 SM4 S 盒前 16 字节，完整 256 字节略
)
stored_sbox = bytes.fromhex("<从二进制提取的 256 字节 S 盒>")

mask_values = {a ^ b for a, b in zip(stored_sbox, STD_SBOX)}
print(mask_values)  # {0x07} → 整体 XOR 0x07 掩码

STD_CK0_3 = [0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269]
stored_ck0_3 = [0x00070e12, 0x1c232a36, 0x383f464a, 0x545b626e]
print({s ^ t for s, t in zip(stored_ck0_3, STD_CK0_3)})  # {0x7} → CK 同样掩码

recovered = [a ^ 0x07 for a in stored_sbox]   # 恢复标准表后按标准 SM4 解密
```

CK 掩码按 32 位字计算：本例用 `0x00000007` 与每个 CK 字异或还原（与上一行 {0x7} 一致）；若逐字节掩码则用 `0x07070707`。

## 变体与关联

- 掩码位置：S 盒、CK、FK 任意组合；掩码值可为 0x07、任意单字节或字掩码；也可能在代码里先 XOR 再查表（等价）。
- 同时魔改：24/16 轮、自定义输出字序、端序变化，需在还原掩码后继续核对。
- 关联：[[ctf-reverse-custom-sm4-24round-native-so-decrypt]]（24 轮 + 整表替换的 SM4 变体 native SO）、[[ctf-reverse-sm4-constant-recognition-little-endian-decrypt]]（标准表识别与小端字序）、[[ctf-reverse-multistage-pe-vm-modified-sm4]]（VM 内魔改 SM4，且外层数据用低字节 XOR 0x07 加密）、[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（常量/结构识别总览）。
- 边界：若掩码随下标变化（按位置表）或表被重排，恒定差值检测失效，需要动态 dump 运行时表或逐项还原映射。

## 检测与防御

- 逆向侧：常量扫描无命中时不要直接否定算法，先按结构识别，再把候选表与标准表做差值统计；恒定差值是最强的掩码证据。
- 软件侧：掩码常量只能增加分析成本，不能替代密钥保护；密钥不应硬编码在客户端/native 库中，敏感校验应放服务端。
- 检测（防御视角）：二进制中出现与标准 SM4 S 盒/CK 成恒定异或关系的表，可判定为掩码魔改 SM4；结合 `loadLibrary` + native validate 结构重点审查。
