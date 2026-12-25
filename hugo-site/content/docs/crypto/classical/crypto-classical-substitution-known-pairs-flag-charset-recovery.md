---
id: crypto-classical-substitution-known-pairs-flag-charset-recovery
title: 单表替换已知明密文对恢复映射表：题面密码样例反推逆表，flag 格式前缀补全，剩余字母按 hex 字符集收敛爆破
type: scenario
domain: crypto
path: crypto/classical
technique: substitution-known-pairs-flag-charset-recovery
tags:
- crypto
- classical
- substitution
- monoalphabetic
- known-plaintext
- brute-force
- ctf
- flag-recovery
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1409
  verified_at: '2026-12-20T06:13:09+08:00'
  notes: 已对照原文核对明密文样例映射、flag 前缀补全与剩余字母 hex 收敛过程；已修正数字/标点/下划线的表述（原文仅数字原样保留，下划线是密文字符）；未复现题目交互服务
url: /docs/crypto/classical/crypto-classical-substitution-known-pairs-flag-charset-recovery/
draft: false
kb_aliases:
- 单表替换已知明密文对
- 已知明文攻击 替换密码
- 字符替换映射表恢复
- 键盘符号替换密码
- 代换密码 flag 还原
- 已知样例反推替换表
---

## 一句话结论

当题面给出多组“便于记忆的虚假密码 ↔ 真实密码”的明密文样例、且密文里的数字原位保留时，可以直接从样例反推出单表字符替换的“密文→明文”映射；再用 `flag{` 固定格式前缀补出花括号与几个字母的映射，对花括号内仍未知的字母按候选集合结合内容字符集（如 md5 的 hex 字符集）收敛，即可还原完整 flag。

## 原理

- **样例即明密文对**：题目给出的三组“虚假密码→真实密码”如 `iloveyou521 → +p)g$_)'521`、`blog132 → hp)u132`、`wechat190 → A$ezr&190` 泄漏了大量一一对应关系：i↔+、l↔p、o↔)、v↔g、e↔$、y↔_、u↔'、b↔h、g↔u、w↔A、c↔e、h↔z、a↔r、t↔&。数字（521/132/190）原样保留，等于明文结构不变。
- **单表替换可逆且一致**：每个明文字母始终映射到同一密文字符（字符集可扩展到符号/键盘字符），所以把映射反向即得解密表；所谓“凯撒密码变幻”只是替换的特例思路，这里是自定义符号集替换，不能靠 25 种移位暴力，但因样例充足，映射几乎全给出。
- **用已知格式补全映射**：flag 密文开头 `spru` 必然对应明文 `flag`，由此补出 s→f、p→l、r→a、u→g；`.` 与 `,` 对应 `{` 与 `}`；再结合全部已知映射逐字替换，得到 `flag{a5f?3b7660b7394c169699b??c0f0be4}`。
- **用内容字符集收敛未知**：亏位的 `?` 都来自同一个尚未映射的密文字符。把“样例+前缀”已用过的明文字母去掉，剩余未映射明文字母为 {k,d,j,m,n,p,q,r,s,x,z}；由于 flag 内部是 32 位 md5 十六进制串，候选里只有 `d` 落在 hex 字符集内，直接确定 `?→d`，得到完整 flag。
- **可解性来源**：替换是置换、样例多、明文有强格式（flag 前缀 + 花括号 + hex 内容），这些约束把未知压缩到可枚举的一两个字符；若密文更短、样例更少且无格式约束，就得靠词频统计或更大规模爆破。

## 触发条件

- 题意暗示使用自制“字符替换/加密算法”（凯撒变体、键盘替换等），题面给出若干明文-密文样例（或服务可查询明密文对）。
- 密文中未参与替换的字符（如数字）与明文同形，可当对齐锚点。
- 已知 flag 格式（如 `flag{...}`）且花括号内字符集受限（如 md5 hex 32 位）。
- 未知映射只剩少量字符，可由前缀与字符集约束收敛。

## 利用步骤

1. 将每组样例逐字符对齐（长度相同、数字原样出现在同位置），建立“明文→密文”与“密文→明文”双向映射表。
2. 验证替换性质：同一明文字母是否始终映射同一密文字符；数字与标点是否不变。
3. 用已知映射逐字替换 flag 密文，尚未映射的字符先标为 `?`。
4. 用已知格式头（`flag{`）对齐密文头部，补出新增映射（如 s→f、p→l、r→a、u→g，`.`→`{`，`,`→`}`）。
5. 列出尚未参与映射的明文字母候选集合；结合 flag 内容字符集（如 hex：0-9a-f）删去不可能候选。
6. 逐一试填候选并检查结果是否满足合法格式（如 32 位 md5 + `flag{}`）；命中即还原完成。
7. 若剩余未知多于一个且不在受限字符集内，则对候选集合做笛卡尔积爆破，用格式校验过滤。

## PoC

```python
# 由题面样例建立的映射（明文 -> 密文）
enc = {
    'i': '+', 'l': 'p', 'o': ')', 'v': 'g', 'e': '$', 'y': '_', 'u': "'",
    'b': 'h', 'g': 'u', 'w': 'A', 'c': 'e', 'h': 'z', 'a': 'r', 't': '&',
}
# 反向后用已知 flag 格式前缀补充（密文 "spru" -> "flag"，'.' -> '{'，',' -> '}'）
dec = {v: k for k, v in enc.items()}
dec.update({'s': 'f', 'p': 'l', 'r': 'a', 'u': 'g', '.': '{', ',': '}'})

def decrypt_partial(cipher):
    return ''.join(dec.get(ch, ch if ch.isdigit() else '?') for ch in cipher)

cipher = "spru.r5sf3h7660h7394e169699hffe0s0h$4,"
partial = decrypt_partial(cipher)     # flag{a5f?3b7660b7394c169699b??c0f0be4}
print(partial)

# 尚未映射的明文字母候选，按 flag 内容字符集(hex)收敛
remaining = "kdjmnpqrsxz"
candidates = [c for c in remaining if c in "0123456789abcdef"]
print(candidates)                      # ['d']
for c in candidates:
    print(partial.replace('?', c))     # flag{a5fd3b7660b7394c169699bddc0f0be4}
```

## 变体与关联

- 变体：纯字母表内的单表替换、且密文为长英文文本时，可用词频/词典工具求解，见 [[crypto-classical-monoalphabetic-substitution-frequency-tool]]；本卡针对短 flag 且样例直接泄漏映射的情形。
- 关联：[[crypto-classical-variant-caesar-known-header-shift-progression]]（已知 flag 头反推偏移序列）、[[crypto-classical-vigenere-known-prefix-key-recovery]]（已知前缀恢复移位密钥）、[[crypto-classical-lookup-table-multibyte-substitution-reverse]]（多字节查表逆替换）、[[crypto-classical-pigpen-variant-fence-column-decode]]（符号表映射）。
- 边界：若没有明密文样例、未知字符多、且明文无格式约束，只能靠词频或全空间爆破，本流程退化为统计攻击。

## 检测与防御

- 教学/CTF 场景：自制字符替换不提供任何安全性，给出明密文样例等于直接泄露替换表。
- 真实系统若用固定替换表/查表做“加密”：应按混淆而非加密对待，改为 AES-GCM/ChaCha20-Poly1305 等 AEAD；不要在日志、配置、提示信息中暴露明密文对。
- 提醒：数字/标点原位保留、固定格式前缀、输出字符集受限（如 hex）都会显著降低替换密码的破解成本。
