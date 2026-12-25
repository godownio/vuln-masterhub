---
id: ctf-misc-lsb-xor-stego-zero-buffer-keystream
title: 图片 R/G LSB 异或隐写工具未知密钥的已知明文反推：用同一工具加密全零缓冲取 LSB 得纯密钥流，与输出图 LSB 逐字节异或直接还原明文
type: scenario
domain: ctf
path: ctf/misc
technique: lsb-rg-xor-stego-encrypt-zero-buffer-keystream
tags:
- ctf
- misc
- stego
- lsb
- xor
- known-plaintext
- keystream
- red-green-channel
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:04:35+08:00'
  notes: 已对照原文及 img/02 核对：工具把数据异或加密后写入图片 R/G 通道 LSB（bit plane 0）、试加密两个前 4 字符不同的明文比较 LSB 前 4 字节差异等于明文前缀异或、加密全 0 缓冲取 LSB 得密钥流再与输出图 LSB 逐字节异或还原明文（歌词+flag）均与原文一致；试加密示例中的已知明文前缀已脱敏为通用占位。
url: /docs/ctf/misc/ctf-misc-lsb-xor-stego-zero-buffer-keystream/
draft: false
kb_aliases:
- 全零缓冲加密得密钥流
- LSB 异或隐写已知明文
- 加密全 0 取 LSB 异或
- 图片 R/G 通道 LSB 异或
- LSB XOR stego zero plaintext keystream
---

## 一句话结论

题目给出隐写工具的源码/二进制与隐写前后图片：工具把待藏数据逐字节**异或加密**后写进图片红、绿通道的 LSB（bit plane 0）。异或的密钥流与明文无关（同位置固定），于是用同一工具加密一大段全零缓冲得到「密文 = 密钥流」的图，把它的 LSB 流与输出图的 LSB 流逐字节异或，就还原出原文（歌词 + flag）。判断密钥流位置的依据：试加密两个仅前缀不同的明文，比较 LSB 前几字节差异恰等于两明文前缀的异或。

## 原理

- 工具流程：`cipher[i] = plain[i] ^ K[i]`，再把 `cipher` 的比特依次写入每像素的 R、G 通道 LSB（最低位）；`K` 为工具内部生成的密钥流（可能来自密码/随机数/固定表）。
- 因为是逐字节 XOR 且 `K[i]` 与明文无关（同一工具同次加密下），**已知明文攻击成立**：加密全零缓冲（`\x00`*N）时 `cipher_zero[i] = 0 ^ K[i] = K[i]`，直接得到密钥流。
- 实验验证：分别用工具加密两个仅前 4 字符不同的已知明文（如 `flag{adsf1234}` 与 `asdf{adsf1234}`），从 stegsolve 看 R/G LSB 前 32 字节：仅前 4 字节不同，且这 4 字节的异或恰等于两明文前缀的异或（`前缀1 ^ 前缀2`），其余字节完全相同——证明该段是明文字节异或「按位置固定」的密钥流（无依赖密钥的扩散/位置加密）。
- 之后：`out[i] = enc_lsb[i] ^ zero_lsb[i]`，就是原文（原文为一段歌词文字 + 末尾 `flag{...}`）。注意按工具写 LSB 的位序（MSB-first/LSB-first）和通道顺序（先 R 后 G）打包/拆分。

## 触发条件

- 提供隐写工具源码/二进制 + 隐写后图片（通常也给隐写前图片可对比）。
- 工具写 LSB 前仅做 XOR（无 AES/位置加密扩散），密钥流按位置固定。
- 能对同一工具任意输入（加密全零文本），并能从输出图提取 LSB 流。

## 利用步骤

1. 粗看源码/二进制：确认是「数据 XOR 加密 → 写 R、G 通道 LSB（bitplane 0）」。用 stegsolve 查看 R/G 的 bit plane 0，开头能看到数据块。
2. 验证逐字节 XOR 特性：准备两个仅前几个字符不同的已知明文（如把 `flag{` 换 `asdf`），用工具加密后对比输出图的 R/G LSB 前 32 字节，确认差异只出现在对应前缀位置且等于明文差异异或。
3. 用工具加密一整段 `\x00`（长度 ≥ 隐写密文长度）生成 zero 图，提取它的 R/G LSB 流保存为 `zero.bin`（按 R 通道再 G 通道、每像素取最低位、再按工具位序打包为字节）。
4. 对挑战给的 output 图同样提取 LSB 流保存 `enc.bin`（即原文的 `enc`）。
5. 逐字节异或 `res[i] = enc[i] ^ zero[i]`，写出文件，读文本得 flag。

## PoC

```python
from PIL import Image

def rg_lsb_bytes(path, n=4096):
    """按「每像素 R 的 LSB、G 的 LSB」顺序取位，按 MSB-first 每 8 位打成 1 字节（位序按工具实际调整）"""
    im = Image.open(path).convert('RGB')
    px = list(im.getdata())
    bits = []
    for r, g, b in px:
        bits += [r & 1, g & 1]
        if len(bits) >= n * 8:
            break
    return bytes(sum(bits[i + j] << (7 - j) for j in range(8)) for i in range(0, n * 8, 8))

enc  = rg_lsb_bytes('output.png')                # 题目隐写后的图
zero = rg_lsb_bytes('zero_encrypted.png')       # 用同一工具加密全 \x00 缓冲后的图
plain = bytes(a ^ b for a, b in zip(enc, zero))
print(plain)                                    # 文本 + flag
# 若只用工具导出的原始 LSB 字节流 enc / 00，则直接：
# res = bytes(open('enc','rb').read()[i] ^ open('00','rb').read()[i] for i in range(len(open('enc','rb').read())))
```

## 变体与关联

- 关联：[[ctf-crypto-xor-keystream-reuse-known-plaintext]]（异或密钥流复用/已知明文攻击的通式）；[[ctf-misc-stegsolve-bitplane-lsb-visible-text]]（stegsolve 看 bitplane LSB 可见文本）；[[ctf-forensics-xor-known-key-large-pixel-block]]、[[ctf-forensics-png-lsb-column-major-scan-order]]（LSB 提取与已知密钥异或）；[[ctf-misc-png-bitplane-zip-base85-shellcode-c2]]。
- 变体：若密钥流生成依赖明文（CBC/CTR 但其实 CTR 也位置固定），需换方法；若密钥是由某固定 key 扩展（如 RC4），也能用全零得到 keystream 同样成立。
- 变体：工具直接写原始 XOR 密文而不是再与随机数异或时，可找两张隐写不同内容的图 XOR 消去密钥流。
- 边界：提取 LSB 的位序（MSB/LSB first）、通道顺序（R 后 G 还是隔行）、起始像素偏移需与工具一致；可先试加密已知明文并与工具输出对拍确认。

## 检测与防御

- 分析方：拿隐写工具题先试「自己加密已知明文 + 全零缓冲」两种探针，对比 LSB；能拿到工具输出就有已知明文，不必逆密钥。
- 出题/防护方：不要用位置固定的裸 XOR 写 LSB；先压缩/加密（AES-CTR+MAC）并打乱位序/选用随机通道，或对隐写载荷做认证加密。
- 检测特征：R 与 G 的 bit plane 0 在 stegsolve 中呈整块非随机数据；同一工具对不同明文的 LSB 在同一位置差异等于明文异或；图像其余 bitplane 完全正常。
