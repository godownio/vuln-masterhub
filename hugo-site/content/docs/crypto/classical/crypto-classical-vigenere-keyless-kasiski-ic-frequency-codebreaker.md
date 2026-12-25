---
id: crypto-classical-vigenere-keyless-kasiski-ic-frequency-codebreaker
title: 无密钥维吉尼亚密码：长密文用卡西斯基测试/互重合指数定密钥长度，按列词频或用在线 codebreaker 恢复周期密钥后解密
type: scenario
domain: crypto
path: crypto/classical
technique: vigenere-keyless-kasiski-ic-frequency-key-recovery
tags:
- crypto
- classical
- vigenere
- kasiski
- index-of-coincidence
- frequency-analysis
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:23:28+08:00'
  notes: '已对照原文与截图02/03核对：无密钥维吉尼亚长密文，题面『invented by a guy also named Blaise』暗示，在线 mygeocachingprofile codebreaker 选『determine key and message based on analysis』，输出最可能密钥长度 20 characters 与 Key #1 flagflagflakfangflag 等 flag 重复候选，作者取密钥 flag 解密得 flag，均与原文一致；卡内 IC/列频率 Python 脚本为明示的补充示意（原文未贴自写脚本），卡西斯基/IC 原理为标准方法说明。未设 affected_versions。'
url: /docs/crypto/classical/crypto-classical-vigenere-keyless-kasiski-ic-frequency-codebreaker/
draft: false
kb_aliases:
- 无密钥维吉尼亚
- Vigenere 无密钥破解
- 卡西斯基测试法
- Kasiski examination
- 互重合指数法
- 重合指数 IC
- 维吉尼亚 codebreaker
- 周期密钥 词频分析
---

## 一句话结论

题目只给一段足够长的维吉尼亚（多表周期移位）密文、不给密钥时，属于无已知明文的统计密码分析：先用卡西斯基测试法（重复子串的间距取最大公约数）或互重合指数法（假设密钥长度 L 后各列重合指数接近英语约 0.065）确定密钥长度，再对每一列做单表移位频率分析恢复密钥字母；在线 Vigenère codebreaker 自动完成这两步并输出“最可能密钥长度 + 候选密钥列表”，人工校正为本原密钥（本例工具报 20 字符、候选均为 flag 的重复变体 → 密钥 flag）后逐位相减即得明文。

## 原理

- **维吉尼亚 = 周期移位的多个凯撒**：密钥 K 长度 L，第 i 个明文字母按 `key[i mod L]` 移位；同一列（i mod L 相同）的字母使用同一个移位，因此每一列等价于一个凯撒/单表替换，字母频率与英语同构，这是整条攻击线的立足点。
- **卡西斯基测试法（Kasiski）**：同一单词或字母串若在密文中重复出现，两次出现位置之差是密钥长度 L 的倍数（此时两段明文的同一相对位置恰好落在同一组密钥字母上）。找出长度 ≥ 3 的重复串、计算间距并取公约数/统计因子频次，最常出现的因子即可能的 L。
- **互重合指数法（index of coincidence, IC）**：英语长文本 IC ≈ 0.065–0.067（各字母频率平方和），随机文本 ≈ 0.038。按假设的 L 把密文切成 L 列，若 L 正确（或为真值的倍数/约数关系让列内移位一致）则各列 IC 都接近 0.065；L 不对时列内混入多个移位，IC 掉到 0.04 左右。对 L=1..N 计算平均列 IC，峰值处即密钥长度；真实长度 4 时，凡 L 为 4 的倍数（如 20）都会同样呈现高 IC，工具可能报告 20。
- **按列频率恢复密钥字母**：确定 L 后，每列出现频率最高的字母当作“估计为 e”的密文字母，位移 `key[i] = (该字母 − e) mod 26`；列越长越准，短列误差可结合英语频率向量/可读性人工修正。
- **在线工具自动化**：Vigenère Cipher Codebreaker 一类网页（如 mygeocachingprofile 的 codebreaker.vigenerecipher.aspx）输入密文后选 “No, try to determine key and message based on analysis of encrypted text”：它先基于重复串给出最可能密钥长度（截图输出 “Based on repetitions in the encrypted text, the most probable key length is 20 characters”），再按每列频率给出候选密钥 Top-10（如 flagflagflakfangflag、flagflagflakfangflar …）。
- **为何工具报 20 字符而密钥是 flag**：周期 4 的密钥重复 5 次与周期 20 在统计上等价；候选密钥只是把 `flag` 重复 5 次后对个别列做单字母频率修正。识别出 `flag` 的循环模式，取本原词 `flag`（长度 4）作密钥，解密后得到可读英文即可确认。
- **边界**：密文太短（每列不足约 10–20 个字母）时 IC/频率噪声大，需已知明文前缀（flag 格式）或字典短语辅助（见关联卡）；密钥若为无意义随机长串、或明文不是英文，统计失效。贝福特（k−p）、格朗斯费尔德（数字密钥）、自动密钥（autokey）等变体需改用相应差分公式。

## 触发条件

- 密文只含字母（保留空格/标点），且长度足够长（本例为多段英文长文本，数百字母以上）；
- 题面暗示是古老的多表移位密码（如“invented by a guy also named Blaise”“This cipher was NOT invented by Pascal”——Blaise de Vigenère 的文字游戏），且没有给出密钥；
- 明文是自然语言英文，或含可校验的格式串。

## 利用步骤

1. 判型：密文保留单词空格、字母频率比单表替换更平坦（不是简单置换），题面提到 Vigenère → 维吉尼亚；
2. 用卡西斯基重复串间距 gcd 或对 L=1..20 求平均列 IC 找峰值，确定密钥长度；
3. 在线 codebreaker 贴入密文，选 “try to determine key and message based on analysis of encrypted text”，读取最可能密钥长度和候选密钥列表；
4. 人工把候选密钥还原为本原周期（截图：长度 20 的候选均为 flag 重复带单字母误差 → 密钥 flag）；
5. 用密钥逐字母移位解密（非字母不动），校验明文可读性并取出 flag。

## PoC

原文做法（在线 codebreaker）：截图 02 的 Encrypted Text 框贴入长密文、Shift Key 选 “No, try to determine key and message based on analysis of encrypted text”；截图 03 的输出为：

```text
Based on repetitions in the encrypted text, the most probable key length is 20 characters.
Here is a list of the most probable keys based on frequency analysis of the letters in the cipher:
Key #1: flagflagflakfangflag
Key #2: flagflagflakfangflar
Key #3: flagflagflakfangfleg
...
```

候选都是 `flag` 的重复变体 → 取本原密钥 `flag`，逐位相减即得明文。

最小 IC + 列频率脚本（`cipher.txt` 放题目密文）：

```python
c = [ch for ch in open('cipher.txt').read().lower() if ch.isalpha()]

def ic(col):                                   # 单列重合指数
    n = len(col)
    return sum(col.count(chr(97 + i)) * (col.count(chr(97 + i)) - 1) for i in range(26)) / (n * (n - 1))

for L in range(1, 21):                         # 1) IC 定长：平均列 IC 接近 0.065 的 L 为候选（4 的倍数都会偏高）
    print(L, round(sum(ic(c[j::L]) for j in range(L)) / L, 4))

L = 4                                          # 2) 每列最高频字母当作 e 的密文 → 位移
key = "".join(chr((ord(max(set(c[j::L]), key=c[j::L].count)) - ord('e')) % 26 + 97) for j in range(L))
print("key =", key)                            # flag

plain = "".join(chr((ord(ch) - 97 - (ord(key[i % L]) - 97)) % 26 + 97) if ch.isalpha() else ch
                for i, ch in enumerate(c))      # 3) 解密（非字母不动）
print(plain)
```

## 变体与关联

- 关联：[[crypto-classical-vigenere-known-prefix-key-recovery]]（有已知明文格式前缀时直接按位移对齐求短密钥，不依赖密文长度；本卡无已知前缀、靠统计分析）
- 关联：[[ctf-crypto-vigenere-two-ciphertext-differential-period]]（两份同明文维吉尼亚密文差分消密钥；Kasiski/IC 只用于定周期）
- 关联：[[crypto-classical-monoalphabetic-substitution-frequency-tool]]（单表替换——可看作每列只有一个字母的维吉尼亚）
- 关联：[[crypto-classical-periodic-affine-key-a-key-k-frequency-known-plaintext-brute]]（周期仿射维吉尼亚，每列还需定 (a,b) 两参数）
- 变体：贝福特（`k−p`）、格朗斯费尔德（数字密钥）、自动密钥；密钥可能是名言/歌词/短单词；工具报出的长度取本原周期（20 → 4）。
- 边界：密文太短、明文非英文或含随机串时列频率误差大，需已知明文辅助；大小写/非字母是否推进密钥索引要与实现一致。

## 检测与防御

- **防御**：不要用短周期维吉尼亚（尤其短随机密钥）保护可预测格式的数据；需要强加密时使用带 nonce 的现代 AEAD（AES-GCM、ChaCha20-Poly1305）。
- **检测（CTF/教学侧）**：密文长度足够且保留词边界、字母频率较平坦、无密钥 → 先做 IC/卡西斯基定长，再过列频/在线 codebreaker 拿候选密钥；候选密钥出现重复本原词时取本原周期验证。
- **边界提示**：若 IC 峰值出现在多个互为倍数的 L，取最小的高 IC 周期；若列仍杂乱，回退已知明文前缀法。
