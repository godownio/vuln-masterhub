---
id: ctf-crypto-rsa-leak-d-plus-primepow-fermat-euler-cancel
title: RSA 泄露 d+p^q+q^p：费马小定理把幂项化简为 p、q，再用 φ=n+1−(p+q) 消去 p+q，c^(leak−n−1) 直接解出明文
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-leak-d-plus-pow-p-plus-pow-q-fermat-euler-cancel
tags:
- ctf
- crypto
- rsa
- fermat
- euler
- leak
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:36:49+08:00'
  notes: 已对照原文与图片核对；费马化简p^q≡p、φ=n+1-(p+q)、pow(c,leak-n-1,n)推导正确；用原文数据独立复算得可读明文且pow(m,e,n)==c成立；无比赛名/source/版本字段；dedup与femat-gcd等卡非同一链
url: /docs/ctf/crypto/ctf-crypto-rsa-leak-d-plus-primepow-fermat-euler-cancel/
draft: false
kb_aliases:
- leak=d+p+q
- RSA 私钥 d 泄露
- p^q+q^p 化简
- 费马小定理消项
- φ=n-p-q+1
- c^(leak-n-1)
---

## 一句话结论

题目给出 `leak = (d + pow(p,q,n) + pow(q,p,n)) % n`（`d = e^{-1} mod φ(n)`，`n = p·q`）时，模 n 下 `p^q ≡ p`、`q^p ≡ q`（模 p 为 0、模 q 用费马小定理后 CRT 合并），且 `d + p + q < n`，因此 leak 就是 `d + p + q`；再由 `φ = n + 1 − (p + q)` 得 `c^(leak − n − 1) = c^(d − φ) ≡ c^d = m (mod n)`，不分解 n、不需要 e 的逆即可恢复明文。

## 原理

- **幂项化简**：`p^q mod p = 0`；模 q 有 `p^(q−1) ≡ 1 (mod q)`（费马小定理，p、q 为不同素数），故 `p^q ≡ p (mod q)`。两个同余条件合并即 `p^q ≡ p (mod n)`（CRT）。同理 `q^p ≡ q (mod n)`。所以 leak 的括号在模 n 下塌缩为 `d + p + q`，与 p、q 的具体大小无关，只要两者是互异奇素数。
- **不回绕**：`d < φ = n − p − q + 1`，故 `d + p + q < n + 1`，即 `d + p + q ≤ n`；d 取到 φ−1 需要 `e·(φ−1) ≡ −e ≡ 1 (mod φ)` 即 `e ≡ −1 (mod φ)`，对正常 e 不可能，所以严格 `< n`，取模等价于直接给出 `leak = d + p + q`。
- **消去 p+q**：目标 `m = c^d`。把指数改写成 `leak − n − 1 = d + p + q − n − 1 = d − (n + 1 − p − q) = d − φ`。欧拉定理 `c^φ ≡ 1 (mod n)`（需 gcd(c,n)=1），于是 `c^(leak−n−1) = c^d · c^(−φ) ≡ c^d = m`。
- **为什么能绕过"不知道 φ 就不能求 d"**：这里 d 从未被单独隔离，hint 故意把 d 与 p+q 绑在一起；而 p+q 恰好能以 `n + 1 − φ` 的形式被 φ 抵消，剩下的是纯 d−φ 指数，模 n 下与 d 等价。
- **边界**：gcd(c,n)≠1 时欧拉定理不成立（但此时 c 与 n 的 gcd 直接泄露因子）；上式结果按 mod n 给出，密文对应明文小于 n 的常规 RSA 均适用。
- 本地复算：用原文 c、n、leak 计算 `pow(c, leak−n−1, n)` 得到 flag 格式的可读明文，且 `pow(m, 65537, n) == c` 成立。

## 触发条件

- RSA 题目给出 `c、n、leak`，leak 形如 `(d + p^q + q^p) % n` 的构造，e 常为 0x10001（e 本身不参与攻击）。
- p、q 为互异素数（幂项化简依赖模 p、模 q 的费马小定理）。
- 正常 RSA 密文保证 gcd(c,n)=1。

## 利用步骤

1. 确认 leak 构造中的幂项是 `pow(p,q,n)`、`pow(q,p,n)`（任何"p 的 q 次、q 的 p 次"组合都做同样化简易为 p、q）。
2. 计算指数 `exp = leak − n − 1`（对 d<φ 一定为负，即 `d − φ`）。
3. 求 `m = pow(c, exp, n)`：Python 对负指数自动先求 c 的模逆再取正幂（等价于 3.8+ 的 `pow(c, -1, n)` 路径）；其它语言先算 `ci = inverse(c, n)`、`m = pow(ci, n+1−leak, n)`。
4. `long_to_bytes(m)` 得到明文，可用 `pow(m, e, n) == c` 校验。

## PoC

```python
from Crypto.Util.number import long_to_bytes

# 输入 c, n, leak, e
exp = leak - n - 1          # = d - phi，负数
m = pow(c, exp, n)          # Python 3.8+ 负指数自动走模逆
pt = long_to_bytes(m)
assert pow(m, e, n) == c
print(pt)
```

## 变体与关联

- leak 形式变体：`d + k(p+q)`、`d ± (p^q + q^p)` 等，只要含 p、q 的项在模 n 下能化成 p、q（或其线性组合），且与 d 的系数对齐，都能构造类似的指数抵消。
- 若泄露的是 `φ` 的倍数或与 φ 同余的量，可参考 [[ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith]] 的等价私钥思路。
- 与"密文泄漏因子"类题互补：[[ctf-crypto-rsa-ciphertext-gcd-factor-leak]]（gcd(c,n) 直接给因子）。
- 关联：其他"不给 φ 也能绕过求 d"的路径如维纳小私钥攻击（连分数）；本卡的关键是恒等式化简而非格/连分数。

## 检测与防御

- 出题/实现侧：任何把私钥 d 与 φ 相关量（p+q、p^q+q^p 等）组合后模 n 输出的 hint，都应先检查是否存在恒等式化简；生产系统不应泄露任何私钥相关量。
- 防御：使用标准 RSA-OAEP/RSASSA-PSS，私钥运算留在受保护环境，不输出诊断值；把 p+q 类量视同 φ 泄露。
- 分析侧：见到含 d、pow(p,q,n)、pow(q,p,n)、φ 的 hint，先试模 p/模 q 费马化简与 `n+1−φ` 代换。
