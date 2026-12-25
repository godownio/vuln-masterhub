---
id: ctf-reverse-per-char-transform-lookup-table-brute
title: 逐字符独立变换的查表爆破：枚举候选字符建密文→明文映射表
type: scenario
domain: ctf
path: ctf/reverse
technique: per-char-transform-ciphertext-lookup-map
tags:
- ctf
- reverse
- lookup-table
- per-char
- substitution
- bruteforce
- sse
- bit-reversal
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:16:15+08:00'
  notes: 已对照原文全文与图01/04核对：Knight Enigma逐字符ROT13+位反转+XOR0xAA、grail.knight位反转查表、最后2位动调读取均与原文两种解法/PoC一致；未执行PoC
url: /docs/ctf/reverse/ctf-reverse-per-char-transform-lookup-table-brute/
draft: false
kb_aliases:
- 单字节查表
- 字符映射表爆破
- 逐字符变换查表
- SSE 校验查表
- 位反转查表
---

## 一句话结论

当校验对每个输入字符独立做固定变换（位反转、XOR、SIMD 位运算等）再与密文数组逐字节比较时，不必完整还原变换的代数形式：对候选字符集（字母数字、`_{}` 等）逐个计算变换结果，建立“密文字节 → 明文字符”映射表，再逐字节反查密文即可还原 flag；个别不在表中的字节到比较点动调直接读取或小范围爆破。

## 原理

- **逐字符独立变换等价于单表替换**：若 `enc[i] = f(input[i])` 且 `f` 与位置、前后文无关，则 `f` 只是把有限字符集映射到字节值。枚举字符集即可构造完整映射，反查密文得到明文。
- **无需理解变换细节**：`f` 可以是一大段 SSE 位运算、位反转（`bit-reverse8`）、`c ^ 0xAA`、字母 ROT 等任意确定性函数；只要能在本地对候选字符执行同一 `f`（复现公式或直接调用样本函数），就能建表。
- **候选集足够小**：flag 字符通常限制在 `[A-Za-z0-9_{}]` 等可打印集合，枚举成本可忽略；即使变换实现复杂如数百条 SSE 指令，查表也完全绕过它。
- **缺失字节处理**：若密文尾部有个别字节（如最后 2 位）走了不同分支或依赖位置，可在比较函数前下断点直接读期望数组，或对剩余 1~2 字节做小范围爆破。
- **成立前提**：变换是确定性的、逐字符无状态；若含跨字符链式状态（前一位影响后一位）或位置相关密钥，则单表不成立，需要按位置建多张表或还原状态机。

## 触发条件

- 校验逻辑逐字节处理输入，每个字节的变换只依赖该字节本身（或位置固定可枚举）。
- 目标密文数组已知（静态数据段或动调 dump），比较为逐字节 `memcmp`/相等判断。
- 候选字符集有限且可枚举；变换函数可在本地复现或调用。
- 没有全局随机盐/时间依赖使同一字符的密文每次都不同。

## 利用步骤

1. 静态或动调确认逐字符独立处理（无跨字符状态），确定候选字符集。
2. 复现变换函数 `f`（从反汇编翻译，或直接调用样本内函数），对候选集每个字符计算 `f(c)`。
3. 建立映射 `{f(c): c}`，逐字节反查密文数组并拼接。
4. 对反查失败的字节，在比较点下断点读期望值，或结合已知格式前缀（如 `flag{`）做小范围爆破。
5. 用样本验证还原结果。

## PoC

```python
# 示例一：位反转单字节变换（grail.knight 类）
def dec(d):
    b = 0
    for _ in range(8):
        b = (d & 1) | (2 * b)
        d >>= 1
    return b

table = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_{}'
enc = [0xd2, 0xc2, 0x2a, 0x62, 0xde]   # 密文前缀示例
mp = {dec(ord(c)): c for c in table}
print(''.join(mp.get(b, '?') for b in enc))

# 示例二：变换含未知细节时，用样本内函数/动调批量生成映射
# for c in table: print(c, hex(call_transform(ord(c))))
```

```text
# 输出与样本验证一致即还原成功；映射冲突（f(c1)==f(c2)）时按已知格式或额外校验消歧
```

## 变体与关联

- 变体：变换由大量 SSE/MMX 指令实现（如 `_mm_*` 位运算、pack/unpack、shuffle），可完全跳过指令翻译，只在比较点 dump 期望数组后查表。
- 变体：按位置使用不同的固定变换时，为每个位置单独建表（表数量 = 位置数）。
- 变体：结合已知前缀 `flag{` 反推固定 key，再对整表解密。
- 关联：[[ctf-reverse-per-char-hex-ciphertext-argv-prefix-brute]]（逐字符密文 + 前缀约束爆破）、[[ctf-reverse-mmx-simd-block-xor-swap-rot-add]]（SIMD 块变换的完整逆运算）、[[ctf-reverse-bytewise-multilayer-sbox-rot-nibble-mod257-inverse]]（逐字节多层 S-box 逆运算）、[[ctf-reverse-zig-blackbox-byte-to-pixel-identity-mapping]]（黑盒字节映射）。
- 边界：链式状态、压缩/加密后比较、随机填充或每字符带随机盐时查表失效，需要还原完整算法或改走动调 dump。

## 检测与防御

- 检测（分析视角）：看到逐字节 `memcmp` 且变换只涉及当前字节，优先尝试候选集查表而非翻译全部指令。
- 防御（实现视角）：不要用逐字符独立变换作为校验；引入跨字符依赖（位置相关密钥、链式哈希、HMAC）或标准密码算法，使单表映射不成立；关键校验应使用带密钥的 MAC 而非可逆变换。
