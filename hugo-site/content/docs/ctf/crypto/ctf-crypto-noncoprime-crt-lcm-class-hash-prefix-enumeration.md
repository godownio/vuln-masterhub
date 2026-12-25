---
id: ctf-crypto-noncoprime-crt-lcm-class-hash-prefix-enumeration
title: 非互素模数广义 CRT：逐对 gcdext+lcm 合并余数，解同余类按 Lcm 周期枚举匹配哈希前缀
type: scenario
domain: ctf
path: ctf/crypto
technique: noncoprime-crt-lcm-class-hash-prefix-enumeration
tags:
- ctf
- crypto
- crt
- non-coprime
- lcm
- hash-prefix
- bruteforce
- modular-arithmetic
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:00:02+08:00'
  notes: 已通读全文并核对全部 3 张图（Number theory 费马推导、LLL 格构造、Hermite 配平）；卡片非互素广义 CRT 的 uni/gcd/lcm 合并与原文 nonCRT exp 一致，PoC 经独立运行验证（合成 12/18/30 解类 100 mod 180 枚举命中 1540）；原文 nonCRT 数据经实算成功还原明文（含赛事标记，未写入卡内）；RnoCRT 原文数据自相矛盾（range(10) 却给 7 组模数、str 与 bytes 比较断言必败），卡内以合成示例呈现合理；无比赛名与泄漏字段
url: /docs/ctf/crypto/ctf-crypto-noncoprime-crt-lcm-class-hash-prefix-enumeration/
draft: false
kb_aliases:
- 广义中国剩余定理
- exCRT
- 非互素 CRT
- 不互素模数 CRT
- CRT 解同余类枚举
- 哈希前缀过滤 CRT 解
---

## 一句话结论

当同一整数对多个模数取余、而模数两两不一定互素时，标准 CRT 的前提不成立；用逐对合并的广义 CRT（`d=gcd(m1,m2)`，检查 `(r2-r1) % d == 0`，合并模数取 `lcm`）可得到 `x ≡ x0 (mod L)`。若真实值可能超出 `[0, L)`，再用题面给出的哈希前缀、flag 格式或可打印性等约束，在 `x0 + i·L` 上枚举 i 即可定位真实值。

## 原理

- **标准 CRT 的局限**：模数互素时 `x ≡ x0 (mod ∏m_i)` 唯一；模数有公因子时乘积会重复计算公因子，解应取模 `lcm(m1,m2)`，直接用乘积会把解类错误收窄，甚至无解。
- **逐对合并推导**：要同时满足 `x ≡ r1 (mod m1)`、`x ≡ r2 (mod m2)`，令 `x = r1 + k1·m1`，则 `k1·m1 ≡ r2 - r1 (mod m2)`。该线性同余有解当且仅当 `d = gcd(m1,m2)` 整除 `(r2-r1)`；两边除以 d 后 `(m1/d)` 在模 `(m2/d)` 下可逆，用扩展欧几里得（Python 的 `pow(a,-1,m)`）解出 `k1`，合并结果 `x ≡ r1 + k1·m1 (mod lcm(m1,m2))`。反复合并即得全部约束的解类。
- **解类而非唯一解**：余数只确定 `x mod L`。若真实 x 的上界小于 L 且余数无噪声，最小非负解就是 x；若题目未给 x 上界（x 由随机数/哈希输入产生），则 `x0 + i·L` 全都满足余数条件，必须靠额外信息筛选。
- **哈希前缀过滤**：典型题面是 `flag = 固定前缀 + sha256(x)`（或摘要的前几个十六进制字符已知）。对每个候选 `x0 + i·L` 计算摘要并匹配已知前缀/格式，命中即真实 x；枚举空间通常只有几个到几百万个 i。
- **一致性检查不可省**：若 `(r2-r1) % d != 0`，说明余数与模数不匹配（数据抄错、x 不同或余数带噪声），此时合并无解，需要改用带噪/格方法而不是硬算。

## 触发条件

- 题目给出同一整数的多组余数 `c_i = x mod m_i`，且模数存在公因子（常见于随机生成的非素数小模数）。
- 余数相互一致：任意两对都满足 `gcd(m_i, m_j) | (c_i - c_j)`。
- 模数 lcm 通常达数百 bit（几个 100–128 bit 模数即可到 500–900 bit），能覆盖 x 的常见范围。
- 存在可自动验证的额外约束：哈希前缀、flag 固定格式、明文可打印性等；x 可能大于 lcm 时需要它来定位 i。

## 利用步骤

1. 收集全部 `(c_i, m_i)`，先检查两两 `gcd(m_i, m_j) > 1` 的情况及余数一致性。
2. 实现逐对合并：`d=gcd(m1,m2)`；断言 `(r2-r1) % d == 0`；`k = ((r2-r1)//d * inv(m1//d, m2//d)) % (m2//d)`；新余数 `(r1 + k*m1) % (m1*m2//d)`，新模数 `m1*m2//d`。
3. 用 reduce 合并所有对，得到 `x0` 与 `L`；先把 `x0` 转字节，检查是否为可打印明文/flag 前缀。
4. 若不可读：按 `i = 0,1,2,...` 枚举 `x0 + i*L`，对每个候选套题面的哈希前缀/格式约束过滤；命中即真实值。
5. 按题目填充规则（如末尾重复字节）裁掉填充，输出明文。

## PoC

合成示例（两两不互素模数 + 解类枚举，已本地运行验证）：真实值 `x = 1540`，模数 `12/18/30` 的 lcm 为 180，合并后只得到 `x ≡ 100 (mod 180)`；再用 sha256 前 5 位前缀筛选候选，还原出 `x = 1540`。

```python
from math import gcd
from functools import reduce
import hashlib

def merge(eq1, eq2):
    r1, m1 = eq1; r2, m2 = eq2
    d = gcd(m1, m2)
    if (r2 - r1) % d:
        return None                      # 余数与模数不一致
    L2 = m2 // d
    k = ((r2 - r1) // d * pow(m1 // d, -1, L2)) % L2
    return (r1 + k * m1) % (m1 * L2), m1 * L2   # 模数取 lcm，不是乘积

x_true = 1540
mods = [12, 18, 30]                      # 两两不互素
res = [x_true % m for m in mods]
x0, L = reduce(merge, zip(res, mods))    # x0 = 100, L = 180
print(x0, L)

prefix = hashlib.sha256(str(x_true).encode()).hexdigest()[:5]  # 题面给出的已知前缀
for i in range(1000):
    cand = x0 + i * L
    if hashlib.sha256(str(cand).encode()).hexdigest().startswith(prefix):
        print('i =', i, 'x =', cand)     # i = 8, x = 1540
        break
```

## 变体与关联

- 变体：余数带噪声时不能要求整除一致性，需用最小二乘/格方法近似恢复（关联带噪 CRT 格恢复卡）。
- 变体：模数互素时退化为标准 CRT，乘积即 lcm；实现可统一用广义版本处理。
- 变体：多组数据来自 RSA（如 `c_i = m mod p_i`），合并后 `long_to_bytes` 即明文；或与低指数广播组合。
- 关联：[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（互素模数下 CRT 合成密文再开根）。
- 关联：[[ctf-crypto-noise-crt-lattice-recovery]]（带噪 CRT 的格方法）。
- 关联：[[crypto-rsa-multiprime-crt-exponents-recombine-without-e]]（广义 CRT 在 RSA 私钥重组中的应用）。
- 边界：lcm 小于真实 x 且无任何额外约束时无法唯一恢复；哈希前缀过短或枚举上界过大时需要更多已知信息。

## 检测与防御

- CTF 侧验证：候选值必须回代满足全部 `c_i == x % m_i`，且命中题面的摘要前缀/格式。
- 防御视角：密码协议中不要设计依赖"部分余数"的保密方案；模数应取互素（最好是素数）；不要把低熵随机值与公开哈希前缀绑定作为唯一校验。
- 检测：出现非素数模数且同一秘密被多次取模输出，即视为信息泄露面扩大。
