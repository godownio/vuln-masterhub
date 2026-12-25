---
id: ctf-reverse-modified-rc4-bitmix-per-char-bruteforce
title: 魔改 RC4 校验的逐字符爆破：输入字节经位旋转/异或混淆后与位置相关密钥流异或再比对密文
type: scenario
domain: ctf
path: ctf/reverse
technique: modified-rc4-bitmix-per-char-bruteforce
tags:
- reverse
- crypto
- rc4
- brute-force
- bit-manipulation
- sbox
- key-schedule
- challenge-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1129
  verified_at: '2026-12-13T07:33:24+08:00'
  notes: 已通读原文并读取全部2图；KSA用key 6105t3且i mod 6以0xAAAAAAAB魔数实现，PRGA输出S和异或DEADBEEF与位旋转混淆，外层再异或全局dword并swap 7 11与12 16，exp逐字符0到0x7e穷举与k枚举0到0xfe与卡一致
url: /docs/ctf/reverse/ctf-reverse-modified-rc4-bitmix-per-char-bruteforce/
draft: false
kb_aliases:
- 魔改 RC4 爆破
- RC4 校验逐字符穷举
- 位运算混淆输入逆推
- sbox 密钥流比对
- rc4 魔改题
---

## 一句话结论

当校验函数是“魔改 RC4”：用固定短密钥（本例 `6105t3`）初始化 S 盒与位置相关密钥流，再把每个候选输入字节做多轮位旋转/异或混淆后与密钥流异或，最后与固定密文数组逐字节比较时，不必代数还原全部混淆：先还原密钥流，再对每个字符在小字母表（0x00–0x7f）内穷举，用“计算结果等于密文字节”作为约束即可逐字符恢复输入；若还有未知的全局异或常量，一并小空间爆破。

## 原理

- 结构上这是 RC4 家族的变体：KSA 用 256 次交换把 S 盒打乱（源码常把 `i % len(key)` 写成魔数乘法（如 0xAAAAAAAB）混淆，但等价于按密钥循环取字节）；PRGA 每个位置输出 `S[(S[i]+S[j]) & 0xff]`。
- 与传统 RC4 不同，明文不是直接异或密钥流：每个输入字节 t 先经过多轮位变换（左/右旋转后与 0xC0/0x3B/0xBE、0xAD/0xDE 等常量异或混合），再与密钥流和固定 key（如 `DE AD BE EF` 按 `i & 3` 取字节）异或，得到密文字节。
- 关键性质：第 i 个输出字节只依赖“第 i 个位置的密钥流状态”和“第 i 个输入字节 t”，不依赖其它输入字节（无反馈/CBC 链）。密钥流只与密钥和位置有关，可先复现。
- 因此对每个位置，遍历 t 的所有候选值，正向计算该位置的输出并与密文（先撤销字节交换、异或等外层变换）比较；命中即该字符。22 字节 × 128 候选的搜索量可以忽略，不需要解位运算方程。
- 若密文外层还有未知常量（本例模拟器对结果再异或全局 dword，值未知），把该常量也放进小循环（0–0xff）一起爆破，最后用 flag 格式（长度、首尾 `flag{`/`}`）过滤唯一解。
- 本质：把“求逆一个混淆的对称变换”降级为“在每字节小空间内做正向验证”；只要字符表小且无跨字节依赖，穷举就是最优解。

## 触发条件

- 逆向得到校验函数：固定密钥的 RC4/类 RC4 密钥流 + 每字节可正向计算的混淆变换 + 密文数组。
- 每个输出字节只依赖当前位置的输入字节（无跨字节反馈、无随机盐）。
- 输入字符集有限（如可打印 ASCII/flag 字符集），逐字节枚举可行。
- 外层可能有字节交换、常量异或等可逆变换，能先撤销或一并爆破。

## 利用步骤

1. 从反汇编中提取密钥字符串（本例 `6105t3`）、密文数组、字节交换位置（swap 7/11、12/16）和外层异或常量（未知时进入爆破）。
2. 用标准 RC4 KSA/PRGA 复现密钥流；核对魔改 KSA 与标准实现的等价性（可用一组已知输入输出验证）。
3. 撤销外层变换：按交换位置还原密文顺序，异或固定 key（`DE AD BE EF` 按 `i & 3`）与未知全局常量 k（枚举 0–0xff）。
4. 对每个位置 i，遍历 t（0–0x7f）：计算“变换(t) 与位置 i 密钥流异或”的结果，若等于密文第 i 字节则记录 t。
5. 组装候选，按长度和 `flag{...}` 格式过滤；交给校验程序/模拟器验证。
6. 若某位置无候选，检查位变换的取整/掩码细节（`& 0xff`、移位方向、变量符号）是否与反编译一致。

## PoC

```python
def rc4_init_sbox(key):
    s_box = list(range(256)); j = 0
    for i in range(256):
        j = (j + s_box[i] + ord(key[i % len(key)])) % 256
        s_box[i], s_box[j] = s_box[j], s_box[i]
    return s_box

def recover(plain, box):
    res = []; i = j = 0
    for s in plain:
        i = (i + 1) % 256
        j = (j + box[i]) % 256
        box[i], box[j] = box[j], box[i]
        for t in range(0x7f):
            v3 = (((((t << 7) & 0xff) | (t >> 1)) << 6) ^ 0xC0 |
                  ((((t << 7) | (t >> 1)) & 0xff) >> 2) ^ 0x3B) ^ 0xBE
            v3 &= 0xff
            v4 = box[(box[i] + box[j]) & 0xff] ^ (
                (((((16 * (((32 * v3) | (v3 >> 3)) ^ 0xAD)) |
                    ((((32 * v3) | (v3 >> 3)) ^ 0xAD) >> 4)) ^ 0xDE) & 0xff) >> 5) |
                (8 * (((16 * (((32 * v3) | (v3 >> 3)) ^ 0xAD)) |
                       ((((32 * v3) | (v3 >> 3)) ^ 0xAD) >> 4)) ^ 0xDE)))
            if (v4 & 0xff) == s:
                res.append(t); break
    return res

key = [0xDE, 0xAD, 0xBE, 0xEF]
for k in range(0xff):
    enc = [0xC4, 0xEE, 0x3C, 0xBB, 0xE7, 0xFD, 0x67, 0x1D, 0xF8, 0x97, 0x68, 0x9D,
           0x0B, 0x7F, 0xC7, 0x80, 0xDF, 0xF9, 0x4B, 0xA0, 0x46, 0x91]
    enc[7], enc[11] = enc[11], enc[7]          # 撤销 swap
    enc[12], enc[16] = enc[16], enc[12]
    enc = [b ^ key[i & 3] ^ k for i, b in enumerate(enc)]  # 撤销 key 与全局常量
    flag = recover(enc, rc4_init_sbox("6105t3"))
    if len(flag) == 22 and flag[-1] == ord('}'):
        print(bytes(flag))
```

## 变体与关联

- 若位变换可逆，可直接逆变换求 t，无需穷举；穷举适用于变换复杂但空间小的情况。
- 若密钥流位置状态受输入影响（反馈模式），逐字节独立假设失效，需要按位置回溯或以已知前缀分批爆破。
- 若密文外层常量是 32 位而非 8 位，可结合已知明文片段（`flag{`）先解出该常量再逐字节恢复。
- 关联：[[code-analysis-reverse-modified-rc6-key-schedule-gdb-rk-decrypt]]（魔改分组算法密钥恢复）、[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（加密算法识别流程）、[[ctf-reverse-emulator-fixed-address-hidden-check-decoy-flag]]（本例校验被放在模拟器 hook 中，需先定位再按本卡求解）。
- 边界：字符集大（如二进制/全字节）或无密文可比对（只给成败）时，逐字符穷举退化为在线爆破，需要 side channel 或其它约束。

## 检测与防御

- 出题视角：按位置独立比较的设计可被逐字节爆破；可引入跨字节依赖（CBC/哈希摘要）、加大输入空间或在失败时统一延迟，提高爆破成本。
- 分析视角：先确认“每字节是否独立”，再决定代数求逆还是穷举；优先用已知格式（`flag{`）验证密钥流和变换实现是否对齐。
- 真实场景：短密钥 RC4 及其变体不应作为完整性/认证手段；使用标准 AEAD 与足够长度密钥。
