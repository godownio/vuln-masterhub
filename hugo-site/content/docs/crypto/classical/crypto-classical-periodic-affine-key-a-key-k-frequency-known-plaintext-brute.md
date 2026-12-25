---
id: crypto-classical-periodic-affine-key-a-key-k-frequency-known-plaintext-brute
title: 周期仿射型维吉尼亚 c[i]=(p[i]*key_a[i%m]+key_k[i%n]) mod 26：词频定周期 L=lcm(m,n) 与每列最高频字母，每列缩到 12 个互素 (a,b) 候选后乘积爆破 + 已知明文校验
type: scenario
domain: crypto
path: crypto/classical
technique: periodic-affine-cipher-frequency-known-plaintext-brute
tags:
- crypto
- classical
- affine
- vigenere
- frequency-analysis
- known-plaintext
- brute-force
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:01:59+08:00'
  notes: 已对照原文口令题描述与爆破脚本核对：加密式、lcm(m,n)=6、每列最高频密文字母 i/l/r/w/q/d 与 e 的像假设、gcd(a,26)=1 约束的 12 个 (a,b) 候选、key0..key5 候选表（抽验 i 列与 l 列 b=(c-4a) mod 26 全部吻合）、6 重循环爆破尾部以 flagis 判定、命中 keya=thxthx/keyb=kjdyop 均与原文一致；卡内 PoC 为等价重写脚本。修正：原 PoC 注释误把该题实际 flag 值写入（该值含比赛名片段），已 Edit 删除并同步 staging 草稿，现卡内无比赛名/题目名/靶机名/作者名/来源 URL/文章 ID/flag 值；domain=crypto 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup 复查 duplicate 仅自身，related 的维吉尼亚已知前缀/双密文差分/周期 XOR 等均非同链。
url: /docs/crypto/classical/crypto-classical-periodic-affine-key-a-key-k-frequency-known-plaintext-brute/
draft: false
kb_aliases:
- 周期仿射密码
- 乘法移位维吉尼亚
- c[i]=(p[i]*key_a[i%m]+key_k[i%n])%26
- 词频约束 key_a gcd(a,26)=1
- lcm(m,n) 爆破 仿射
- key_a key_k 双周期密钥
---

## 一句话结论

对逐字符 `c[i] = (p[i]*key_a[i % m] + key_k[i % n]) % 26`（乘法密钥串 `key_a` 长 m、加法密钥串 `key_k` 长 n，m/n 未知）的密文，整体等价于周期 `L = lcm(m,n)` 的仿射替换：按列做字母频率找出 L（示例 L=6，6 个最高频密文字母恰好一列一个），假设每列最高频密文字母是明文 `e` 的像 ⇒ 每列 (a,b) 只剩 12 个候选（a 必须与 26 互素），再把 L 列的候选做乘积爆破（12^6≈3M），只解密尾部、用已知明文 `flagis` 筛选，即解出全文与 flag。

## 原理

- **加密式**：`c[i] = (p[i]*key_a[i % m] + key_k[i % n]) % 26`（a=0..z=25，只处理小写字母）。位置 i 用到的参数只取决于 `i % m` 与 `i % n`，所以整段密文是周期 `L = lcm(m,n)` 的“时变仿射替换”：把密文按 L 列分组后，第 r 列是独立的单表仿射 `c = (a_r·p + b_r) mod 26`，其中 `a_r = key_a[r % m]`、`b_r = key_k[r % n]`。m、n 未知时只需找出整体的 L。
- **词频定周期**：自然语言中 `e` 频率最高（约 12.7%）。若按正确的 L 分列，每列都是单一仿射替换、`e` 的像在每列各占频率首位；示例统计出 6 个最高频密文字母依次为 `i、l、r、w、q、d`，恰好铺满 6 列（无重复、无列空缺）⇒ `L = 6`，即 `lcm(m,n) = 6`。
- **每列缩到 12 个候选**：对某列设其最高频密文字母为 c，并假设它来自明文 `e`（p=4），则 `c ≡ 4a + b (mod 26)` ⇒ `b ≡ c − 4a`。仿射替换要能解密必须 `gcd(a,26)=1` ⇒ a 只能取 12 个值 `{1,3,5,7,9,11,15,17,19,21,23,25}`，于是该列 (a,b) 只有 12 个候选对。示例 `key0..key5` 每列 12 个 `(a 字母, b 字母)` 对正是这么来的（如 i 列：a=17('r')→b=18('s')；a=21('v')→b=2('c')；a=5('f')→b=14('o') …；l 列：a=25('z')→b=15('p')、a=1('b')→b=7('h') …），与 `b=(c−4a) mod 26` 完全吻合。
- **乘积爆破 + 已知明文判定**：L 列互相独立 ⇒ 候选总数 `12^L`（L=6 时约 2.99×10^6）。每个组合即一组周期密钥流 `(a_r,b_r)`，解密 `p = (c − b_r)·a_r^{-1} mod 26`（`invmod(a,26)`）。题目说明 flag 以 `flagis` 开头附在明文末尾，所以只需解密尾部（例：从第 28500 个字符起）并检查是否含 `flagis`，命中即停——已知明文把 3M 次尝试的代价压到秒级。
- **为什么可行**：仿射变换只要猜中一个明文字母（e）的对应就只剩 a 一个自由度，而 a 受“与 26 互素”约束仅 12 种；短周期让各列独立枚举的乘积空间有限；自然语言频率 + 已知明文/格式串提供低成本筛选。
- **备注**：若 e 的像不是某列最高频（样本短或特殊文本），可改用 t/a/o 等次高频或对每列保留前 2 个假设；`12^L` 随 L 指数增长，L 较大时需更多已知明文约束（多列联合/解方程）。

## 触发条件

- 加密为逐字符 `(a·p + b) mod 26` 型仿射替换且密钥按位置周期重复（周期 L 有限、可枚举）；
- 密文足够长，可对各列做字母频率统计（或已知每列最高频字母来自 e）；
- 每列 a 与 26 互素（常见情形；不互素时映射非双射，另算）；
- 明文是自然语言或带已知明文/格式前缀（如 flag 以固定串开头），可用于暴力结果的快速判定。

## 利用步骤

1. 确认/推测加密形式：`c[i] = (p[i]*key_a[i%m] + key_k[i%n]) % 26`（或等价“按位置换乘数+偏移”的仿射）。
2. 枚举候选周期 L（1..若干），按 L 列统计密文字母频率；找“各列频率最高字母互不重样、且占比接近英文 e 频率”的 L（示例 L=6，最高频字母 `ilrwqd`）。
3. 对每列最高频密文字母 c 生成 12 个 `(a,b)` 候选：`a ∈ {与 26 互素的 12 个数}`，`b = (c − 4a) mod 26`（假设明文 e=4）。
4. 对 L 列候选做乘积枚举（12^L），拼出周期密钥流并解密尾部（或全密文），用 `flagis`（已知明文）筛选。
5. 命中后输出明文并取 flag 部分；若要还原原始 key_a/key_k，对命中列序列 `a_r`、`b_r` 求最小周期即为 m、n。

## PoC

```python
import itertools
from math import gcd

cipher = open('cipher.txt').read().strip()          # 仅小写字母的长密文
L = 6                                               # 由词频观察得到的 lcm(m,n)
tops = "ilrwqd"                                     # 第 0..L-1 列各自的最高频密文字母

copen = [a for a in range(1, 26) if gcd(a, 26) == 1]   # 12 个与 26 互素的 a
# 假设每列最高频密文字母是明文 e(p=4) 的像：b = (c - 4a) mod 26
cands = [[(a, (ord(ch) - 97 - 4 * a) % 26) for a in copen] for ch in tops]

start = len(cipher) - 300                           # flag 附在明文末尾，只解尾部即可
for combo in itertools.product(*cands):
    out = []
    for x in range(start, len(cipher)):
        a, b = combo[x % L]
        out.append(chr(97 + ((ord(cipher[x]) - 97 - b) % 26) * pow(a, -1, 26) % 26))
    tail = ''.join(out)
    if 'flagis' in tail:
        print('period key (a,b) per column =', combo)
        print('tail =', tail)
        break
```

```text
# 原文命中的列候选序列形如
#   keya = "thxthx"（各列 a 字母）、keyb = "kjdyop"（各列 b 字母）
# 尾部明文形如 ...flagis<题目 flag 本体>（题目约定 flag 以 flagis 开头附在明文末尾；具体 flag 值不抄录）
```

## 变体与关联

- 关联：[[crypto-classical-vigenere-known-prefix-key-recovery]]（维吉尼亚已知格式前缀按“字母位计数”对齐恢复短密钥——纯加法版本）、[[ctf-crypto-vigenere-two-ciphertext-differential-period]]（两条密文差分周期恢复密钥流）、[[ctf-crypto-vigenere-caesar-digit-letter-branch-counter-scope]]（维吉尼亚+凯撒复合）、[[crypto-classical-monoalphabetic-substitution-frequency-tool]]（单表替换词频/工具）、[[crypto-classical-variant-caesar-known-header-shift-progression]]。
- 关联：[[ctf-crypto-repeating-xor-keypool-frequency-correlation]]（周期流密码按频率相关性恢复密钥——同一“周期+词频”思路的 XOR 版本）。
- 变体：不假设 e 时逐列保留前 k 个高频字母假设（k^L 枚举）；没有已知明文时用英文四元组/词典打分逐组合筛选；L 大时改为解方程/已知明文直接求 a_r=Δc/Δp mod 26。
- 边界：样本太短列频率不稳；明文非自然语言且无已知明文时难判定；a 非互素时该列退化为多对一，不在 12 候选内。

## 检测与防御

- 检测（分析侧）：密文按列统计 IC/频率是否呈周期 → 尝试仿射/维吉尼亚攻击；题目若声称“强加密”，检查是否为固定周期短密钥古典密码。
- 防御：古典仿射/维吉尼亚（尤其周期短、密钥流复用）不抗频率与已知明文攻击，实际应用应改用 AES-GCM/ChaCha20 等现代 AEAD；若仅作教学，使用与明文等长的一次性随机偏移（OTP）而非周期密钥流，并避免任何已知明文可被利用的固定格式。
