---
id: ctf-crypto-multiplicative-mod-block-cipher-decrement-key-known-prefix
title: 模乘分组加密 + 每块密钥递减：已知 flag 前缀爆破 2 字节恢复首块密钥，再按 key-i*step 逐块解密
type: scenario
domain: ctf
path: ctf/crypto
technique: multiplicative-mod-block-cipher-known-prefix-key-schedule
tags:
- ctf
- crypto
- custom-cipher
- known-plaintext
- brute-force
- multiplicative
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1142
  verified_at: '2026-12-13T10:05:44+08:00'
  notes: 已对照原文加密公式与推导核对；修正 PoC 第二块可打印性校验误用 k0 的问题
url: /docs/ctf/crypto/ctf-crypto-multiplicative-mod-block-cipher-decrement-key-known-prefix/
draft: false
kb_aliases:
- 乘法取模分组密码
- c = m*key*2024 mod n
- 已知前缀爆破 2 字节
- 每块密钥递减
- 自定义乘法加密
---

## 一句话结论

当自定义“分组加密”只是对每 16 字节块计算 `c_i = m_i * k_i * 2024 mod n`、且块密钥按固定步长递减（`k_i = k_0 - i*step`）时，加密在模 n 乘法群内完全可逆；flag 带已知前缀时只需爆破首块中少量未知字符（如 2 个）即可恢复 `k_0`，再按已知密钥调度逐块求逆解出全部明文，无需攻击任何数学难题。

## 原理

- **每块都是模 n 乘法**：`c_i ≡ m_i * k_i * 2024 (mod n)`，只要 `2024*k_i` 与 n 互素就有逆元，`m_i ≡ c_i * (2024*k_i)^{-1} (mod n)`。加密没有扩散/混淆，块与块之间只通过密钥调度关联。
- **密钥调度是公开的线性规律**：源码 `key -= 0x114514` 每块执行一次，因此 `k_i = k_0 - i*0x114514`；一旦得到任意一块的 `k_i`，全部块的密钥都已知。
- **首块已知前缀提供约束**：明文为 `magic_message + flag`，每 16 字节分组。首块 = 14 字节固定前缀 + flag 的前 2 个字符（该题前缀为 14 字节的 `welcome to ...` 魔数），未知空间仅 `95^2`（可打印字符）；枚举 2 个字符，对每个候选计算
  `k_0 = c_0 * (2024 * m_0)^{-1} mod n`，
  再用它解第二块，若得到可打印明文即为正确密钥。
- **为什么能逐块恢复**：块密文以整数（如 32 字节大端）存储，n 为大素数或与 2024 互素的大奇数；模逆存在，且密钥调度确定，所以首块爆破一次即可解锁整段密文。
- **失败边界**：若 `gcd(2024*k_i, n) != 1`，该块不可逆（可尝试对 n 分解或跳过该块）；若首块未知字节更多，需相应扩大爆破或改用第二块约束联合求解。

## 触发条件

- 自定义加密形如 `c = (m * key * 常数) % n`，n 公开且与常数、密钥互素（或可处理）。
- 每块密钥按源码中的固定步长递增/递减，调度可预测。
- 明文首块含足够长的已知前缀（协议魔数、`flag{`、`welcome to ...` 等），使首块未知部分可暴力枚举。
- 密文按固定宽度（如 32 字节）序列化，截断/填充规则已知（`ljust(16, b'\x00')`）。

## 利用步骤

1. 从源码读出 n、常数 2024、初始/步进密钥规则（`key -= 0x114514`）、分组与补零方式。
2. 把密文按块宽（n 的字节数，如 32）切分并转整数；按 16 字节明文块对应。
3. 枚举首块未知字符（本题 2 个 printable），计算 `k_0 = c_0 * inverse(2024 * m_0, n) % n`。
4. 用候选 `k_0` 解第二块：`m_1 = c_1 * inverse(2024 * (k_0 - step), n) % n`，按明文可打印性/格式筛选唯一候选。
5. 用正确的 `k_0` 逐块解密，去掉 `\x00` 填充并拼接，得到 flag。
6. 若首块前缀长度不是 14 而是 16 的整数倍缺口，调整爆破字节数；若前缀未知，可改用“密文块可打印性”作为 oracle 搜索。

## PoC

```python
import itertools, string
from Crypto.Util.number import bytes_to_long, long_to_bytes, inverse

n = 0x...        # 题目公开模数
step = 0x114514
c = bytes.fromhex("...")                 # 密文 hex
BS = 32                                  # 每块密文字节数
blocks = [bytes_to_long(c[i:i+BS]) for i in range(0, len(c), BS)]
magic = b"welcometoABCDE"                # 14 字节已知前缀（占位）

for tail in itertools.product(string.printable, repeat=2):
    m0 = bytes_to_long(magic + "".join(tail).encode())
    k = blocks[0] * inverse(2024 * m0, n) % n
    try:
        k -= step                                     # 第二块的密钥是 k0 - step
        m1 = long_to_bytes(blocks[1] * inverse(2024 * k, n) % n)
        if m1.replace(b"\x00", b"").decode().isprintable():
            out = []
            kk = k + step
            for b in blocks:
                out.append(long_to_bytes(b * inverse(2024 * kk, n) % n).replace(b"\x00", b""))
                kk -= step
            print(b"".join(out))
            break
    except Exception:
        continue
```

说明：PoC 为按原文加密逻辑抽象的最小脚本，常数占位；未对真实目标执行，原文以完整密文跑出 flag。

## 变体与关联

- 同为“已知明文恢复自定义密码密钥”，但结构不同：置换/S 盒分组密码用 Z3 位向量解轮密钥（[[ctf-crypto-custom-bitcipher-known-plaintext-z3-key]]），部分密钥已知时枚举剩余位（[[ctf-crypto-custom-block-cipher-partial-key-known-plaintext-bruteforce]]）；本卡是乘法群内的直接求逆 + 密钥调度预测。
- AES 场景下的已知前缀爆破见 [[ctf-crypto-aes-cbc-prefix-padding-key-xor-hint]]。
- 若块之间密钥彼此独立（无调度），需要每块都有已知明文或可打印性 oracle 才能恢复。
- 变体：`c = m^k mod n`、仿射 `c = a*m+b mod n` 同样可在已知明文下解出参数；密钥按乘性步长（`k_i = k_0 * r^i`）时同理。

## 检测与防御

- 不要用裸模乘/仿射变换构造加密；这类“密码”对已知明文攻击零抵抗，必须使用标准 AEAD（AES-GCM、ChaCha20-Poly1305）。
- 块密钥不应由固定步长从单一初始钥派生；即使要用，也应使用 KDF/分组密码派生并绑定块序号。
- 对 CTF 解题：优先识别 `c = m * k * const % n` 结构，已知前缀足够时直接求逆恢复密钥。
- 防守方视角：若历史数据使用此类自定义加密，密钥可被任意已知明文恢复，应视为全部泄露并轮换。
