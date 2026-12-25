---
id: ctf-misc-png-header-tamper-iend-alpha-lsb-sm4-cbc
title: PNG 魔数被改提示 CBC4MS + IEND 后 96 字节 hex 密文 + Alpha 通道藏 base64 key + zsteg 取 IV，SM4-CBC 解密
type: scenario
domain: ctf
path: ctf/misc
technique: png-tamper-iend-alpha-lsb-sm4-cbc
tags:
- misc
- stego
- png
- sm4
- cbc
- alpha-channel
- zsteg
- iend
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:40:39+08:00'
  notes: 已对照原文与图片核对；CBC4MS头、IEND后96字节hex、Alpha通道base64 key与zsteg IV均与截图一致；已按图修正key承载方式为Alpha通道字节而非LSB
url: /docs/ctf/misc/ctf-misc-png-header-tamper-iend-alpha-lsb-sm4-cbc/
draft: false
kb_aliases:
- CBC4MS
- 4MS 即 SM4
- IEND 尾部密文
- Alpha 通道藏 key
- zsteg 取 IV
- SM4-CBC 图片隐写
---

## 一句话结论

一张“打不开”的 PNG，其前 6 字节被替换成提示串 `CBC4MS`（提示 CBC 模式、4MS 反读即 SM4）；把魔数恢复为标准 `89 50 4E 47 0D 0A 1A 0A` 后，`zsteg` 显示 IEND 之后还有 96 个 hex 字符（48 字节密文），StegSolve 的 Data Extract 勾选 Alpha 7..0 全部位平面，提取出的 Alpha 通道字节流开头 24 字节即 base64 串，解码为 16 字节 key（`thi5_1s_fl@g_k3y`），zsteg 的 `b1,rgba,lsb,xy` 通道给出 16 字节 IV（`fedcba1234567890`）；三者凑齐后 SM4-CBC 解密即得 flag。

## 原理

- **魔数被改**：标准 PNG 前 8 字节是 `89 50 4E 47 0D 0A 1A 0A`。题干文件头变成 `43 42 43 34 4D 53 1A 0A`（ASCII `CBC4MS` + `1A 0A`），后 6 字节的 0x1A0A 仍保留；既让文件“不是合法 PNG”，又用可读字符串把“CBC 模式 + 4MS→SM4”的算法线索直接写在文件头。恢复前 6 字节即可正常解析。
- **密文在 IEND 之后**：PNG 解析器在 IEND chunk 处停止，后面的字节不会渲染；本题在 IEND 后附加 96 个 hex 字符（`zsteg` 报 96 bytes of extra data after image end, offset 0x38ce），即 48 字节 SM4 密文（3 个分组）。
- **key 在 Alpha 通道字节**：StegSolve 的 Data Extract 勾选 Alpha 7..0 全部位平面后，按行提取出的 alpha 字节流开头 24 字节就是 base64 串 `dGhpNV8xc19mbEBnX2szeQ==`（其后像素 alpha 为 0xFF，即全不透明，Extract Preview 中呈 `64 47 68 70…` + 大段 `ff`）；解码为 16 字节 key——正好符合 SM4 的 128 位密钥长度。
- **IV 在 RGBA LSB**：`zsteg` 的 `b1,rgba,lsb,xy` 组合通道（RGBA 四通道各取最低位、按 xy 顺序）输出 ASCII `fedcba1234567890`，长度 16 字节，与 SM4 分组长度一致，作为 CBC 的 IV。
- **为什么分成三处**：key 放 Alpha 通道、IV 放通道组合、密文放文件尾，分别对应“看像素/扫附加数据/读头提示”三种工具，迫使解题者把 stegsolve、zsteg 与密码工具链串起来；每一层都是公开可逆的编码，没有密码学保护。

## 触发条件

- 附件是 PNG 但文件头魔数异常（编辑器/工具打不开，十六进制可见可读提示串）。
- 文件 Size 大于实际图像结束位置，IEND 之后有附加数据。
- RGB/Alpha 位平面中存在成段的 base64/ASCII 可读串。
- 题面/文件头提示分组密码（本题 CBC4MS → SM4-CBC）。

## 利用步骤

1. 十六进制查看文件头：识别 `CBC4MS` 提示；把前 6 字节改回 `89 50 4E 47 0D 0A`（保留 `1A 0A`），得到合法 PNG。
2. `zsteg pixel.png`：记录 IEND 后附加数据的长度与偏移（本题 96 字节 hex，offset 0x38ce），作为密文。
3. StegSolve 打开 Data Extract，勾选 Alpha 7..0 全部位平面，按行提取的预览开头 24 字节即 base64 串，解码得到 key。
4. `zsteg -a`/指定 `b1,rgba,lsb,xy` 通道，找长度为 16 的可读串作为 IV。
5. 用 SM4-CBC 解密：key/IV 按 UTF8 取字节，密文按 hex 解码（CyberChef 的 From Base64+SM4 Decrypt 或 gmssl/pycryptodome 库）。
6. 按 PKCS#7 去填充，得到 flag；正向加密回验应复现原 hex 密文。

## PoC

```python
# pip install gmssl
from gmssl.sm4 import CryptSM4, SM4_DECRYPT

key = b"thi5_1s_fl@g_k3y"                     # Alpha LSB 的 base64 解码
iv  = b"fedcba1234567890"                     # zsteg b1,rgba,lsb,xy
ct  = bytes.fromhex(
    "77509c60206a6c827853e697a2917a5d"
    "1a327c2b46b034e7962319c864cda162"
    "d02b32e23e6b2fdb4cd32eb0a688c810")       # IEND 后 96 个 hex 字符

c = CryptSM4()
c.set_key(key, SM4_DECRYPT)
pt = c.crypt_cbc(iv, ct)
print(pt)
```

说明：附加数据、key、IV 均来自题目样本（zsteg/StegSolve 输出），原题用 CyberChef 的 SM4 Decrypt 得到 `flag{ba9396fe-8934-4142-b22a-c95bd18476bb}`；脚本未在本机复跑。

## 变体与关联

- **算法变体**：明文提示可换成 AES/DES/RC4（如 `CBC4ESA`＝AES 反读），key/IV 位置可在 RGB 位平面、调色板、IDAT 异常、tEXt chunk 中。
- **载体变体**：IEND 后附加数据、IDAT 尾部拼接、私有 chunk、双图叠加；先用 binwalk/zsteg 扫全部通道再决定。
- **关联卡片**：[[ctf-misc-png-16bit-low8-hidden-bitplane]]（位平面藏数据）、[[ctf-misc-png-trailing-data-lcg-xor-base62]]（PNG 尾部数据 + 变换链）、[[ctf-forensics-png-iend-appended-webshell-audit]]（IEND 附加数据的取证审计）、[[ctf-forensics-pcap-http-sm4-webshell-decrypt]]（SM4 解密另一场景）。
- **边界**：key/IV 长度与算法必须匹配（SM4/AES 均为 16 字节分组；AES 密钥可为 16/24/32 字节）；若附加数据是 base64 而非 hex，先解码再喂给密码库。

## 检测与防御

- **解题侧**：先修魔数再跑 stegsolve/zsteg；把“文件尾附加、位平面、通道组合”三种载体都检查一遍，避免只看到其中一层。
- **检测视角（取证）**：比对 PNG 头与标准签名、检查 IEND 后的文件偏移、统计位平面熵值异常、用 zsteg -a 全通道扫描。
- **防御视角**：图片隐写只是编码，不提供保密性；敏感数据入库前做图像重编码（去附加数据、重采样位平面）即可破坏这类载荷。
