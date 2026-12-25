---
id: ctf-crypto-rsa-modulus-is-plaintext-adjacent-prime-gap-bruteforce
title: RSA 模数错位为明文：用 nextprime(m)/prevprime(m) 夹出的素数间隙爆破恢复 m
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-modulus-is-plaintext-prime-gap-bruteforce
tags:
- rsa
- modulus-swap
- prime-gap
- bruteforce
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:07:12+08:00'
  notes: 本卡与原文 ASR 题一致（c = n^e mod m，nextprime/prevprime 夹逼），用原文数据独立复算：素数间隙 372，区间内 pow(n,e,m)==c 唯一命中并恢复明文（含平台标记未入卡）；原理、触发条件与 PoC 均核对无误；无比赛名与泄漏字段
url: /docs/crypto/rsa/ctf-crypto-rsa-modulus-is-plaintext-adjacent-prime-gap-bruteforce/
draft: false
kb_aliases:
- ASR
- 模数是明文
- c = n^e mod m
- 相邻素数夹逼
- 素数间隙爆破明文
---

## 一句话结论

当题目把 RSA 的模数与明文角色互换（直接给出 `c = n^e mod m`，m 为 flag 整数），并输出 m 两侧的相邻素数 `nextprime(m)`、`prevprime(m)` 时，m 必然落在两素数之间；素数间隙通常很小（示例仅 372），枚举区间内整数、用 `pow(n, e, m) == c` 与明文格式过滤即可恢复 m。

## 原理

- **角色错位**：正常 RSA 是 `c = m^e mod n`，n 已知；本题写成 `c = pow(n, e, m)`——未知量 m 充当了模数，"密文" c 是对 n 做 e 次幂再对 m 取模的结果。没有私钥概念，攻击点在于 m 的取值范围被泄露。
- **素数夹逼**：`nextprime(m)` 与 `prevprime(m)` 是 m 两侧最近的素数，二者之间没有任何其他素数，但可以包含合数；因此 `prevprime(m) < m < nextprime(m)`，m 只能取这个开区间内的整数。
- **区间大小 = 素数间隙**：区间内共有 `nextprime(m) - prevprime(m) - 1` 个候选（示例 372−1 个），枚举成本可忽略；对每个候选 m 验证 `pow(n, e, m) == c`（模数变了下公式仍成立），再按明文格式（如以 `}` 结尾、可打印）过滤即唯一命中。
- **为什么不用因式分解**：n 虽是两素数乘积，但它在本题只作为底数出现；恢复明文完全不依赖分解 n，只需恢复未知模数 m。
- **边界**：若 m 本身是素数，nextprime/prevprime 之间的区间为空（m 直接确定）；若只泄露一个方向的素数，可用平均素数间隙估计搜索范围。

## 触发条件

- 加密表达式形如 `c = pow(n, e, m)`（模数位置放的是明文/flag 整数），n、e、c 已知。
- 题目输出 m 的相邻素数（或等价的上下界：如 `nextprime(m)`、`m ± 常数`、区间提示）。
- 素数间隙足够小（一般几十到几千，枚举可行）。
- 明文有可验证格式（flag 前后缀、可打印字符）。

## 利用步骤

1. 解析 nextprime(m) 与 prevprime(m)，确认二者为素数且 m 在其间。
2. `for m in range(prevprime(m) + 1, nextprime(m))` 枚举候选。
3. 对每个候选验证 `pow(n, e, m) == c`；或先按明文格式（`long_to_bytes(m).endswith(b'}')`、全可打印）过滤再验证。
4. 命中后转字节即得 flag；若多个候选同时满足格式，用密文等式唯一确定。

## PoC

```python
from Crypto.Util.number import long_to_bytes

m_next = ...     # nextprime(m)
m_prev = ...     # prevprime(m)
n, e, c = ...    # 题目给出
for m in range(m_prev + 1, m_next):
    if pow(n, e, m) == c and long_to_bytes(m).endswith(b'}'):
        print(long_to_bytes(m))   # 明文
        break
```

说明：按原文实例本地枚举验证过（间隙 372，唯一命中且格式正确）。

## 变体与关联

- 变体：只给一个界时，按素数间隙均值/上界向外扩展搜索，并用密文等式筛选。
- 变体：模数位置是 flag 的某个简单函数（m±k、m 的进制串），先反变换再验证。
- 变体：明文为素数时直接取 nextprime/prevprime 之间的空区间，m 即已知。
- 关联：[[crypto-rsa-m-greater-than-n-known-prefix-quotient-enumeration]]（已知明文范围/前缀时的商枚举）。
- 关联：[[crypto-rsa-small-message-polynomial-root]]（明文很小、未发生模约减时的直接开根）。
- 边界：素数间隙很大（罕见，通常 < 1000 量级）或明文无格式、e 太大导致验证成本上升时需优化。

## 检测与防御

- 防御：不要用明文/flag 整数充当模数；不要泄露明文邻域信息（相邻素数、区间上下界）。
- 检测：加密代码中模数位置变量名/来源异常（来自 flag），或输出 prevprime/nextprime 等"提示"。
