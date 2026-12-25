---
id: ctf-crypto-rsa-multimodulus-scaled-crt-small-exponent-root
title: 多模数 RSA 广播变体：n_i=p_iq_i·k_i、c_i=m^e·(i+1) mod n_i，乘 (i+1) 的逆消因子后 CRT 合成 m^e，遍历未知小指数整数开根
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-multimodulus-multiplier-removal-crt-small-exponent-root
tags:
- ctf-crypto
- rsa
- crt
- low-exponent
- broadcast
- modular-inverse
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T13:06:09+08:00'
  notes: 原文无图片，已对照原文 Ununicast 题面与 exp 核对：n_i=pq*(i+1) 与密文乘数错开一位、模逆消因子、CRT 合并 m^e、枚举 10..30 内素数 iroot，结果 e=13 与原文一致；乘数需与模数互素的边界说明正确
url: /docs/ctf/crypto/ctf-crypto-rsa-multimodulus-scaled-crt-small-exponent-root/
draft: false
kb_aliases:
- Ununicast
- c_i = m^e*(i+1) mod n_i
- 多模数 CRT 低指数
- 小指数遍历 iroot
- RSA 广播变体
---

## 一句话结论

同一明文 `m` 用同一个未知小指数 `e`（题中为 `random.randint(10,30)` 中的素数）加密到多组互素模数，但每组密文又被乘上一个已知小因子：`n_i = p_i·q_i·k_i`、`c_i = (m^e·(i+1)) mod n_i`。只要乘数 `(i+1)` 与 `n_i` 互素，就能乘其模逆消去因子得到 `m^e mod n_i`；CRT 合并所有同余式得到 `m^e mod ∏n_i`，再在 `10..30` 内枚举素数 `e` 逐个做整数开根，`iroot` 精确命中即恢复 `m`。

## 原理

- **构造**：题目的循环下标从 1 开始生成 `n_i = p_i·q_i·(i+1)`，而写密文时用的乘数是数组下标 +1（0 基），即第一个模数配乘数 1、第二个配 2、第三个配 3……因此 `n_i` 内含的因子是 `(i+2)`，与乘数 `(i+1)` 相差 1，二者通常互素（原文 5 组中 2..5 与对应 n_i 均 `gcd=1`，可求逆）。
- **消因子**：`c_i ≡ m^e·(i+1) (mod n_i)`，两边乘 `(i+1)^{-1} mod n_i` 得 `c_i' ≡ m^e (mod n_i)`。若乘数与模数不互素（例如题目把同一个 `(i+1)` 同时乘进 `n_i` 和密文），则不能用模逆，需要改为整除/分情况处理。
- **CRT 合成**：各 `n_i` 两两互素时，`M = CRT(c_i', n_i)` 满足 `M ≡ m^e (mod ∏n_i)`。明文 `m` 很短（flag 42 字节分段后每段更短），`m^e` 的位数远小于 `∏ n_i`（5 个 2048+ bit 模数相乘约 1 万 bit），故 `M = m^e` 是精确整数。
- **未知小指数**：`e` 是 `[10,30]` 内的随机素数（11,13,17,19,23,29），逐个 `gmpy2.iroot(M, e)`，`exact=True` 的那个就是正确指数，根即明文；也可先用已知前缀/字符集过滤。
- **为什么成立**：RSA 广播攻击的安全性前提是"同一明文、同一小指数、多个互素模数且 `m^e < ∏n_i`"；本变体只多了一层已知乘数，乘数可逆时等价于标准广播。
- **边界**：乘数与模数不互素时模逆失败；`m^e ≥ ∏n_i` 时整数开根不精确，需要 Coppersmith/格方法；各 `n_i` 有公因子时先走共享素数路径；`e` 范围太宽或 `m^e` 规模接近乘积时枚举成本上升。

## 触发条件

- 同一明文用同一未知小指数加密到至少 `e` 组（或足够多组）互素模数。
- 每组密文带有已知、且与对应模数互素的小乘数（或可直接去掉的偏移）。
- 明文足够短使 `m^e < ∏ n_i`。
- 指数空间小到可枚举（如 10..30 的素数），或能从其他线索限定。

## 利用步骤

1. 解析 `n_i/c_i`，识别密文上的已知乘数 `k_i`（原文为 `i+1`）。
2. 对每组验证 `gcd(k_i, n_i)==1`，计算 `c_i' = c_i * inverse(k_i, n_i) % n_i`；不互素则退化为整除/分解处理。
3. 确认 `n_i` 两两互素后用 CRT 合并 `(c_i', n_i)` 得到 `M, N`。
4. 枚举候选指数（10..30 内素数），对每个 `e` 做 `gmpy2.iroot(M, e)`；`exact` 时把根转字节。
5. 用 `pow(m, e, n_i) * k_i % n_i == c_i` 回验每组，并用 flag 格式确认。
6. 若根不精确，检查是否漏乘因子、`m^e` 超过乘积，或改用 Coppersmith。

## PoC

```python
import gmpy2, libnum
from sympy.ntheory.modular import crt

n_values = [n1, n2, n3, n4, n5]
c_values = [c1, c2, c3, c4, c5]

adjusted = []
for idx, (n, c) in enumerate(zip(n_values, c_values)):
    k = idx + 1                       # 密文乘数
    inv_k = pow(k, -1, n)             # 需 gcd(k, n) == 1
    adjusted.append(c * inv_k % n)

M, N = crt(n_values, adjusted)        # M = m^e mod ∏n_i
for e in [11, 13, 17, 19, 23, 29]:    # 题目 e = random 素数 in [10,30]
    root, exact = gmpy2.iroot(M, e)
    if exact:
        flag = libnum.n2s(int(root))
        if b'flag' in flag:
            print(e, flag)
            break
# 原文结果：e=13, flag{7253348a0594e05548517f1d98eaf790}
```

说明：原文 exp 用 `gmpy2.invert(k, n_i)` 消因子，能成立的前提是乘数与模数互素（本题下标与 n 内因子错开一位恰好满足）；未在本机复跑原题。

## 变体与关联

- 变体：密文带加性偏移 `c_i = (m^e + b_i) mod n_i` 时先减 `b_i`；带乘性+加性时按模 n 解线性方程。
- 变体：指数未知但范围更大时，可先用 `m` 的长度估计 `e` 的上界，或对多个候选 `e` 并行开根。
- 关联：[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（标准 Håstad 广播：同一 e=3、无乘数）、[[crypto-rsa-affine-broadcast-crt-coppersmith]]（仿射变换广播）、[[crypto-rsa-small-exponent-multiround-close-prime-crt-backtrack]]（多轮 CRT + 位长回溯）。
- 边界：`n_i` 不互素时 CRT 需处理公因子（可能直接分解）；乘数不可逆时改用整数除法并验证整除性。

## 检测与防御

- 本卡为 CTF/RSA 实现缺陷技法；工程上对应教训：同一明文不要用同一小指数在多组弱模数下加密（必须使用随机化填充如 OAEP），更不要在密文上叠加可预测的小乘数。
- 检测（密码协议审计）：同一明文多处广播、`e` 很小、模数间存在结构关系或密文有可消去的公共因子时，按广播/低指数攻击评估风险。
