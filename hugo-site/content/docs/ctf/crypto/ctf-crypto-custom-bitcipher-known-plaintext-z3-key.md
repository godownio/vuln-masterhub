---
id: ctf-crypto-custom-bitcipher-known-plaintext-z3-key
title: 自定义位运算分组密码：已知明文块时用 Z3 位向量约束解轮密钥并求 S 逆
type: scenario
domain: ctf
path: ctf/crypto
technique: custom-bitcipher-known-plaintext-z3-key-recovery
tags:
- ctf
- crypto
- custom-cipher
- z3
- bitvector
- known-plaintext
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:43:20+08:00'
  notes: 已对照原文全文核对：block_size=64、rounds=14、P 为比特置换、S 为移位/掩码/异或组合、加密 ret=P_inv(S(P(ret))^key)；末两组密文相同推填充块全同字节（原文枚举 16..63），以 c0=P(pad) 迭代 14 次 S(·)^key 约束等于 P(末块) 解 key，S_inv 用 Z3 求逆，解密 P→S_inv(^key)→P_inv 与原文代码一致；未本机复跑
url: /docs/ctf/crypto/ctf-crypto-custom-bitcipher-known-plaintext-z3-key/
draft: false
kb_aliases:
- 置换+S 函数分组密码
- 已知明文 Z3 求轮密钥
- S 函数 Z3 求逆
- 自定义分组密码密钥恢复
- 填充块已知明文
---

## 一句话结论

对轮函数只由比特置换 `P`、位运算替代 `S`（移位/与/或/异或）与 64 位轮密钥异或构成的自定义分组密码，只要有一组已知明文块（典型来源是协议固定字段或可猜出的填充块），就可把多轮加密展开成 Z3 位向量表达式、以求轮密钥为变量求出一组满足等式的密钥候选；再对非线性 `S` 函数用 Z3 逐块求逆，即可解密全部密文块并还原明文。

## 原理

- 加密结构：`ret_{i+1} = P⁻¹(S(P(ret_i)) ⊕ key)`，共 `rounds`（文中 14）轮，`P` 为 64 位比特置换、`S` 为移位/与/或/异或组合。对等式两边左乘 `P`：`P(ret_{i+1}) = S(P(ret_i)) ⊕ key`。
- 于是从 `P(明文块)` 开始迭代 `S(·) ⊕ key` 共 `rounds` 次，结果应等于 `P(密文块)`；每个等式只含 64 位未知数 `key`，而 `S`、`P` 全部由位向量运算构成（移位、按位与/或/异或、`P` 为比特重排），Z3 的 `BitVec(64)` 能精确建模溢出与位序。
- 为什么能解：64 位未知数 + 一个 64 位等式，理论上解空间 1/2^64；实际中 `S` 的移位异或结构使约束高度耦合，Z3 的 bit-blasting + SAT 通常能在可接受时间内找到唯一模型（`sat`）；若出现多解，可用另一组已知明文块交叉验证。
- 已知明文的来源：自定义协议头/魔数、ECB 固定块、填充字节块（如 PKCS#7 风格，最后一个块全是相同填充字节时可用“全同字节”猜测，逐值枚举 1..255 或 16..63）。文中因填充至少 16 字节，最后两个 8 字节分组完全相同，据此直接锁定候选填充块。
- 解密端：`S` 含 `x<<7` 与掩码、或运算，不是简单可逆公式；同样用 Z3 对每个密文块解 `S(x) = y`（64 位约束，秒级），得到唯一的 `S⁻¹` 输出，再按 `P⁻¹/S⁻¹` 反序恢复明文。
- 该手法不依赖 `P`、`S` 的具体形式，只依赖“全部为位向量运算”这一可符号化特征；遇到自定义密码时，先判断轮函数是否可由 Z3 建模，是通用思路。

## 触发条件

- 拿到自定义分组密码的完整轮函数（加密脚本或逆向结果），且运算可映射到位向量（移位、按位运算、比特置换、加法/异或）。
- 至少一组已知明文-密文块（猜测填充、固定头、已知 flag 前缀等）。
- 能运行 Z3（bit-vector 求解）；密钥/块长 64 位时通常很快，128 位以上需评估求解时间。
- 若轮密钥每轮不同、且由密钥调度生成，则需先把调度关系一并建模（或改用已知的轮密钥结构）。

## 利用步骤

1. 阅读/逆向加密脚本，确认轮函数为 `ret = P⁻¹(S(P(ret)) ⊕ key)` 且 `P`、`S`、`rounds`、`MASK` 等参数已知。
2. 确定已知明文块候选：分析填充规则（块长、填充方式），把“最后一个块全为填充字节”等情况转成具体 64 位常量；也可用协议固定头。
3. 对每个候选明文块 `p`：构造 `c0 = P(p)`，循环 `c0 = S(c0) ⊕ key`（`key` 为 64 位 `BitVec`）`rounds` 次，添加约束 `c0 == P(c)`；`Solver().check()` 为 `sat` 时收集 `key` 候选。
4. 用其它密文块验证候选：解密结果应为可打印明文/含 flag 格式；多候选时逐一排除。
5. 解密：对每个块按加密逆序执行 `ret = P_inv(S_inv(P(ret) ⊕ key))`；`S_inv(y)` 用 Z3 解 `S(x) == y` 实现（每次新建 `BitVec(64)` 变量与约束）。
6. 去除填充，得到明文。

## PoC

```python
from z3 import *

# 已知明文/密文块（64 位整数）与轮数
p_int, c_int, rounds = 0x0101010101010101, C_LAST_BLOCK, 14

def solve_key(p_int, c_int):
    key = BitVec('key', 64)
    s = Solver()
    c0 = P(p_int)                 # P：比特置换（按题目实现的 Python 函数）
    for _ in range(rounds):
        c0 = S(c0) ^ key          # S：移位/掩码/异或组合的位向量函数
    s.add(c0 == P(c_int))
    if s.check() == sat:
        return s.model()[key].as_long()

def S_inv(y):
    x = BitVec('x', 64)
    s = Solver()
    s.add(S(x) == BitVecVal(y, 64))   # 非线性也可由 Z3 求逆
    assert s.check() == sat
    return s.model()[x].as_long()

key = solve_key(p_int, c_int)
plain = b''.join(long_to_bytes(decrypt_block(blk, key)) for blk in cipher_blocks)
```

（`P`、`S` 用与加密脚本一致的位向量实现；`decrypt_block` 按 `P_inv(S_inv(P(ret) ^ key))` 逐轮反解。）

## 变体与关联

- 若 `S` 足够简单（例如逐位三角可解），可以手工求逆而不用 Z3；Z3 求逆是通用兜底，代价是每块一次求解。
- 与 `ctf-crypto-custom-block-cipher-roundkey-memory-recovery` 的区别：那张卡靠内存取证恢复轮密钥调度；本卡不需要运行环境，只靠已知明文-密文对做符号求解。
- 与 `ctf-crypto-z3-short-input-128bit-state-constraint` 同类（位向量约束求解），但本卡的对象是“整块密文的轮密钥”，且价值点在于 `P` 的线性重排可被直接符号化、`S` 的非线性可用 Z3 求逆。
- 若轮密钥由主密钥经可逆调度派生，可把调度也展开进约束，一次解出主密钥（相当于已知明文攻击整族自定义密码）。
- 若已知明文不可得，可尝试唯密文下的结构分析（如置换层与 S 层分层、差分/线性分析），不在本卡范围。

## 检测与防御

- 不要自研分组密码用于生产；使用 AES 等经过公开分析的标准算法与经过审查的实现库。
- 若自定义变换仅由置换、移位、异或构成（缺少真正的非线性混淆和扩散），则已知明文下极易被符号求解或代数分析攻破；设计时应引入经审计的 S 盒与多轮扩散。
- 填充与协议字段：避免 ECB 下整块可预测填充（如全同字节块），使用随机化加密模式（CBC/CTR/GCM + 随机 IV）可以消除已知明文块的直接可得性，但并不能挽救弱轮函数本身。
- 审计要点：看到 `P`/`S`/`MASK`/`IV` 等命名的自定义加密脚本时，优先尝试用 Z3 或 Sage 符号化轮函数做已知明文求解。
