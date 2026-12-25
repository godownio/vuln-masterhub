---
id: ctf-crypto-base91-rabbit-weak-password-layered-decode
title: Base91 + Rabbit 分层还原：按字符集识别 basE91 后逐层剥 Base64/Base62/Base16，再用题目提示的弱口令做 Rabbit 口令解密
type: scenario
domain: ctf
path: ctf/crypto
technique: base91-then-rabbit-weak-password-decode
tags:
- ctf
- crypto
- base91
- rabbit
- stream-cipher
- weak-password
- multi-layer
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1023
  verified_at: '2026-12-10T03:56:45+08:00'
  notes: 已对照原文核对并修正：原卡误写为 base91 解出二进制密文直接 Rabbit；经读图 04/05 并本地复算确认原文实际链路为 basE91 → Base64 → Base62(0-9A-Za-z) → Base16 → U2FsdGVkX1 开头（Base64 的 Salted__）后以口令 233 做 Rabbit 解密，已据此修正标题/原理/触发条件/步骤/PoC。口令 233 与 flag 与原文一致，无 CVE，无 sources/URL。未执行 Rabbit 解密。
url: /docs/ctf/crypto/ctf-crypto-base91-rabbit-weak-password-layered-decode/
draft: false
kb_aliases:
- basE91
- Base91 解密
- Rabbit 流密码
- 小白兔白又白
- Rabbit 弱口令
- 233 密码
- Base混合多重解码
- OpenSSL Salted 口令加密
---

## 一句话结论

密文由大量可打印符号组成（含 `< > " { } $ %` 等、无 `=` 填充）且符合 basE91 字符集时，先按 basE91 解码——注意解码结果不一定是最终密文，本例仍是一段可打印的 Base 系文本，需继续按字符集识别逐层还原（Base64 → Base62 → Base16），最终得到以 `U2FsdGVkX1`（OpenSSL `Salted__` 头）开头的 Rabbit 口令加密密文；再用题目提示（如"哔哩哔哩的哈哈大笑"暗示 233）猜出的弱口令做 Rabbit 解密，即可得到 flag。

## 原理

- **Base91 是编码不是加密**：basE91 把字节流按最多 13 bit 一组映射到 91 个可打印字符（字母、数字与 `!#$%&()*+,./:;<=>?@[]^_`{|}~"` 等），压缩率高于 Base64/85，但没有密钥。识别特征是字符集含 `< > " { } | ~` 等 Base64 不会出现的符号、且无 `=` 填充。
- **剥层而非一步到位**：basE91 解码后若输出仍是可打印文本（本题为以 `=` 结尾的 Base64 文本），说明编码是叠加的，应按字符集继续识别：Base64 解码得到 62 进制字符集（大小写字母+数字）文本，再按 Base62（字母表 `0-9A-Za-z`）解码得到十六进制文本，From Hex 后得到 `U2FsdGVkX1+cEAt...` 形式的结果。`U2FsdGVkX1` 是 Base64 编码的 `Salted__`（8 字节魔数），表示 OpenSSL/CryptoJS 兼容的口令派生加密格式，其后的 8 字节为盐，其余为密文。
- **Rabbit 口令模式**：Rabbit（RFC 4503）用 128 bit 密钥 + 64 bit IV 生成密钥流与明文异或；CryptoJS/OpenSSL 兼容实现会把口令经 EVP_BytesToKey（MD5）派生 key/iv，并在输出前加 `Salted__`+盐。SOJSON 等在线工具的 Rabbit 加解密默认即为该口令模式。
- **弱口令是突破口**：出题人常把口令藏在提示里（梗、谐音、数字梗）。本例提示"哔哩哔哩的哈哈大笑"对应弹幕梗 233，试出 233 后 Rabbit 解密直接得到可读 flag；弱口令可由字典/常见梗枚举。
- **为什么成立**：编码层只做还原，不改变信息；真正的机密性全在 Rabbit 口令上，口令可猜时整条链即被解开。
- **边界**：Base91 存在多种字母表变体（顺序不同），解码乱码时需换表；中间层的 Base62 字母表顺序（`0-9A-Za-z`、`0-9a-zA-Z` 等）需按结果是否落入下一层字符集来试；Rabbit 口令模式要求编码口径一致（UTF-8 口令、`Salted__` 头）。

## 触发条件

- 密文字符集符合 basE91（91 个可打印符号，无 `=` 填充），长度较长。
- basE91 解码结果仍为可打印的 Base 系文本（Base64 的 `=` 结尾、Base62 的字母数字、hex 的 0-9a-f 等），需要逐层剥到出现 OpenSSL `Salted__`（`U2FsdGVkX1...`）或高熵二进制为止。
- 题目提示能推出弱口令（梗、数字、常见弱密码），或允许字典爆破。
- 有支持 Rabbit 口令模式的工具（SOJSON 在线工具、CryptoJS.Rabbit、对应语言库）。

## 利用步骤

1. 观察字符集与填充：出现 `< > " { } | ~` 等且无 `=`，判定 Base91（而非 Base64/Base85）。
2. 用 basE91 解码（CyberChef "From Base91" 或 `base91` 库）；若输出仍是可打印文本，按字符集继续：From Base64 → Base62 Decode（字母表 `0-9A-Za-z`）→ From Hex，得到 `U2FsdGVkX1...`（Base64 的 `Salted__` 头）即 Rabbit 口令密文。
3. 从题面提示猜口令（本例 233），用支持 OpenSSL 口令模式的 Rabbit 工具（SOJSON/CryptoJS 传 passphrase）解密；失败则用常见弱口令/字典枚举。
4. 校验输出为 flag 格式；若乱码，检查中间层字母表顺序、口令编码（UTF-8 原文 vs hex）与 IV。
5. 记录完整解码链（Base91 → Base64 → Base62 → Base16 → Rabbit 口令）以便复现。

## PoC

原文链路：

```text
Input:  <basE91 密文>（91 字符集、无 =）
Step1: From Base91              -> 仍为以 = 结尾的 Base64 文本
Step2: From Base64              -> 161 字符 Base62 文本（0-9A-Za-z）
Step3: Base62 Decode (0-9A-Za-z)-> 十六进制文本
Step4: From Hex                 -> U2FsdGVkX1+cEAt...（Base64(Salted__+盐+密文)）
Step5: Rabbit Decrypt (Passphrase: 233, OpenSSL Salted 模式)
Output: flag 明文
```

Python 侧逐层还原示意（Rabbit 建议用 SOJSON/CryptoJS 口令模式）：

```python
import base64, binascii
ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"  # Base62 字母表按结果试
# raw91 = basE91_decode("<basE91 密文>")        # 仍为 Base64 文本，非二进制
b64text = ...                                    # 以 = 结尾
b62text = base64.b64decode(b64text).decode()     # Base62 文本
n = 0
for ch in b62text:
    n = n * 62 + ALPHABET.index(ch)
hex_text = n.to_bytes((n.bit_length() + 7) // 8, "big").decode()  # 十六进制文本
salted = binascii.unhexlify(hex_text)            # b"U2FsdGVkX1..." 即 Base64(Salted__...)
```

CryptoJS 等价写法（口令模式，输入为 `U2FsdGVkX1...` 的密文字符串）：

```javascript
const pt = CryptoJS.Rabbit.decrypt(CryptoJS.enc.Base64.parse(ct), CryptoJS.enc.Utf8.parse("233"));
console.log(pt.toString(CryptoJS.enc.Utf8));
```

## 变体与关联

- **Base 家族识别**：Base58/Base32/自定义 Base64 的识别与还原见 [[ctf-crypto-base58-wrailfence-rot13]]、[[ctf-crypto-base32-custom-alphabet-cyberchef-decode]]、[[ctf-crypto-custom-base64-charset-oracle-recovery]]。
- **口令来源**：题面梗/谐音/数字梗是 CTF 常见弱口令来源；也常见于压缩包密码与流密码 key。
- **其它流密码**：RC4/ChaCha20 等与 Base 编码叠加时处理思路相同：先解码，再按提示/已知明文破密钥。

## 检测与防御

- 出题/使用侧：不要在提示中泄露口令或使用 233 类弱口令；真实场景应使用强口令/随机密钥并配合认证加密（AEAD）。
- 解题侧：解码后先判断熵与可打印性，再决定是"继续解码"还是"进入解密"；口令编码口径错误是常见失败点。
