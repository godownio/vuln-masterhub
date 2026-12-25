---
id: ctf-reverse-custom-rc4-key-xor37-nibble-swap-decrypt
title: 魔改 RC4 逆向：KSA 中密钥字节 ^0x37、PRGA 输出半字节交换，NOP 校验打印 key 后解密硬编码密文
type: scenario
domain: ctf
path: ctf/reverse
technique: custom-rc4-key-xor37-nibble-swap-decrypt
tags:
- reverse
- rc4
- custom-crypto
- key-recovery
- binary-patching
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1014
  verified_at: '2026-12-09T23:08:27+08:00'
  notes: 已对照原文与关键图核对：rc4_init/rc4_next函数指纹（图05）、NOP掉if(v8<=0)使full_decrypt后打印real_key（图06/08/09）、ONE_PIECE 42字节密文（图11）、KSA中key^0x37与PRGA半字节交换脚本、key字符串与密文数组均与原文一致；原文print缺右括号已在卡内修正。原文未展示解密出的明文flag，PoC为原文脚本复刻。path合法、无sources、dedup无同链重复。
url: /docs/ctf/reverse/ctf-reverse-custom-rc4-key-xor37-nibble-swap-decrypt/
draft: false
kb_aliases:
- BashBreaker RC4
- 魔改 RC4
- rc4 变种解密
- key ^ 0x37
- 半字节交换 keystream
- ONE_PIECE 密文
- nop 掉判断打印 key
---

## 一句话结论

逆向题二进制中出现 RC4 的 256 字节 S 盒初始化与 PRGA 结构，但 KSA 里用 `key[i % len] ^ 0x37` 参与混洗、PRGA 输出的密钥流字节再做半字节交换 `(k<<4)|(k>>4)`；main 并不直接调用这些 rc4 函数，真正的密文是 main 里的 `ONE_PIECE` 常量。先在 IDA 中 NOP 掉 key 解密函数里的条件跳转让程序打印出 key（或直接从 `.rodata`/调用参数取 key），再按魔改后的 KSA/PRGA 重写脚本即可解出明文（flag）。

## 原理

- **RC4 结构指纹**：标准 RC4 = 256 次 `S[i]=i` 初始化 + KSA（`j = (j + S[i] + key[i % len]) % 256`，swap）+ PRGA（`i=(i+1)%256; j=(j+S[i])%256; swap; k=S[(S[i]+S[j])%256]`）。即使细节被改，这两个循环结构仍能识别。
- **本变种的两处修改**：
  1. KSA 中参与运算的密钥字节是 `key[i % len(key)] ^ 0x37`（密钥先逐字节 XOR 0x37）；
  2. PRGA 产出的密钥流字节 `k` 先做半字节交换 `((k << 4) | (k >> 4)) & 0xFF` 再与密文异或。
  只按标准 RC4 复现会得到乱码，必须同时复刻这两处修改。
- **key 的获取**：二进制里有一个 `key` 解密/校验函数，正常流程不会把 key 打印出来；把校验处的条件跳转 NOP 掉（或改条件）让解密后的 key 走到 `printf`，运行时即可直接从输出拿到 key；也可静态在调用处/比较处下断读寄存器。
- **密文定位**：main 中没有调用前述 rc4 函数，而是内置了 `ONE_PIECE`（42 字节常量数组）作为密文；对 `ONE_PIECE` 按变种 RC4 解密即得明文——对称流密码加解密同构，知道 key 后直接解。
- **为什么成立**：RC4 是对称流加密，加解密同一函数；魔改只改变密钥调度与输出变换，不改变「密文 XOR 变种密钥流 = 明文」这一性质。

## 触发条件

- 逆向目标为带自定义 RC4 变种的二进制，密钥被硬编码或可由运行时打印/断点获取。
- 密文常量（`ONE_PIECE`）在二进制中可见，长度 42 字节。
- 能复刻变种细节（KSA 的 `^0x37`、PRGA 的半字节交换）。

## 利用步骤

1. IDA 打开样本，函数栏可见 rc4 相关函数；跟进确认 `rc4_init`（S 盒初始化+KSA）与 `rc4_next`（PRGA，返回 `(16*v2)|(v2>>4)`）。
2. 找到 key 校验/解密函数，NOP 掉条件跳转（或改条件），运行程序让其打印出 key：`EC3700DFCD4F364EC54B19C5E7E26DEF6A25087C4FCDF4F8507A40A9019E3B48BD70129D0141A5B8F089F280F4BE6CCD`。
3. main 中定位 `ONE_PIECE` 常量数组（42 字节），确认是密文。
4. 按变种实现解密脚本：KSA 用 `key[i%len]^0x37`，PRGA 输出做半字节交换，与密文异或。
5. 输出明文（flag）。

## PoC

```python
from Crypto.Cipher import ARC4  # 仅作对照，实际用自定义实现
import binascii

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + (key[i % len(key)] ^ 0x37)) % 256   # 变种1：密钥字节 ^0x37
        S[i], S[j] = S[j], S[i]

    i = j = 0
    result = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        k = ((16 * k) | (k >> 4)) & 0xff                      # 变种2：半字节交换
        result.append((byte ^ k) & 0xff)
    return bytes(result)

key = b"EC3700DFCD4F364EC54B19C5E7E26DEF6A25087C4FCDF4F8507A40A9019E3B48BD70129D0141A5B8F089F280F4BE6CCD"
enc = bytes([
    0xBB, 0xCA, 0x12, 0x14, 0xD0, 0xF1, 0x99, 0xA7, 0x91, 0x48,
    0xC3, 0x28, 0x73, 0xAD, 0xB7, 0x75, 0x8C, 0x89, 0xCD, 0xDD,
    0x2D, 0x50, 0x5D, 0x7F, 0x95, 0xB1, 0xA4, 0x9D, 0x09, 0x43,
    0xE1, 0xD2, 0xE9, 0x66, 0xEA, 0x18, 0x98, 0xC6, 0xCC, 0x02,
    0x39, 0x18
])
print(bytes(rc4(key, enc)))
```

## 变体与关联

- 同一赛题的另一篇文章里该密文/密钥相同（`ONE_PIECE`、`EC3700...`），可交叉核对。
- 变种变体：只改 KSA（加常量/换密钥索引）、只改输出（半字节交换/XOR 掩码）、或 key 由运行时计算（需断点/模拟提取）。
- 关系：标准 RC4 识别与解密见算法识别总览卡；其他魔改 RC4/流密码变体见 ctf/reverse 下 custom-rc4、keystream 类卡（如 apk-native-custom-rc4-sbox-rle-credential）。
- 边界：变种细节识别错误（漏掉 `^0x37` 或半字节交换）时输出乱码；key 需从二进制实际运行时获取。

## 检测与防御

- CTF 场景无防御语义；工程上应避免自创流密码魔改、密钥硬编码与可被补丁绕过的明文校验。
- 真实产品中密钥不应随二进制分发，应使用标准 AEAD；对关键校验逻辑做完整性保护（反调试/校验和）只能提高逆向成本，不能替代密码学正确性。
