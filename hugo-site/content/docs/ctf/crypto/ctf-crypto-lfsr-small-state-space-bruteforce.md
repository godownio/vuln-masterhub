---
id: ctf-crypto-lfsr-small-state-space-bruteforce
title: LFSR 初始状态只有 19 位：枚举 2^19 个初态比对 96 位输出字节流直接恢复 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: lfsr-small-state-space-bruteforce
tags:
- ctf
- crypto
- lfsr
- stream-cipher
- bruteforce
- state-recovery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:36:11+08:00'
  notes: 已对照原文代码核对 2^19 枚举 PoC、mask 与 key 12 字节一致；poC 修正了原文 k/R 变量混用但逻辑等价；dedup 仅自身为 duplicate，related 的回代/未知抽头等为不同手法；未实机复现
url: /docs/ctf/crypto/ctf-crypto-lfsr-small-state-space-bruteforce/
draft: false
kb_aliases:
- LFSR 初始状态爆破
- LFSR 小状态空间枚举
- 2^19 枚举 LFSR 初态
- 19 位 LFSR 初态恢复
- lastbit 打包字节比对
---

## 一句话结论

当 LFSR 的初始状态就是 flag 且位宽只有 19 位（状态空间 2^19 ≈ 52 万）时，无需利用任何线性结构：直接枚举全部 2^19 个初态，用题目固定 mask 每 8 个 lastbit 拼成一字节生成 96 位输出，与 key 文件逐字节比对，命中者即为初态（flag 的二进制值）。

## 原理

- **题目 LFSR 实现**：`lfsr(R, mask)` 中 `output = (R << 1) & 0xffffff`（左移一位、最高位丢弃、最低位补 0）；`lastbit = XOR(R & mask)`（把 `R & mask` 的所有比特异或，即抽头奇偶校验）；`output ^= lastbit` 把反馈位填进最低位，返回 `(output, lastbit)`。这是 19 位左移型 LFSR。
- **初态就是 flag**：`R = int(flag[5:-1], 2)`，flag 形如 `flag{19 位 0/1 串}`（`len(flag) == 25`）。`mask = 0b1010011000100011100`（19 位）在脚本中给出。
- **输出打包**：外层对每个字节调用 8 次 `lfsr`，`tmp = (tmp << 1) ^ out` 把 8 个 lastbit 拼成一个字节，共生成 12 个字节（96 位）写入 `key` 文件。
- **为什么可以硬枚举**：LFSR 是确定性状态机，19 位初态唯一决定后续全部输出；2^19 = 524288 远小于可行暴力上限（通常 2^32 以上才需要线性代数），每次候选至多做 96 步位运算，总计算量约 5×10^7 次基本运算，秒级出结果。
- **对照**：若 flag 是十六进制（如 8 位 hex = 32 位初态），2^32 枚举不再可行，必须改用已知 mask 下的 GF(2) 线性方程或逐位回代（见关联卡）。

## 触发条件

- 加密脚本可见：给出了 LFSR 的位宽、mask 与输出打包方式（每 8 个输出位拼一个字节）。
- 被作为初态的未知量位宽小（经验阈值 ≤ 2^24；19 位最优，无任何结构分析成本）。
- 输出密钥流完整可得（直接写文件，或密文异或已知明文前缀得到）。

## 利用步骤

1. 读加密脚本，确认 LFSR 位宽 w、mask、状态更新方向（左移/右移）以及输出如何打包成字节。
2. 读 `key` 文件为字节数组。
3. 枚举 `R in range(1 << w)`；对每个候选按相同 lfsr 函数每 8 位拼一字节生成输出，与 key 逐字节比较，首个不匹配即 break（早退）。
4. 全部字节都匹配的候选即初始状态；把 `R` 转回 w 位二进制串补齐前导 0，套回 flag 模板。
5. 若多个候选用更长输出验证，或核对 flag 格式。

## PoC

```python
def lfsr(R, mask, w=19):
    out = (R << 1) & ((1 << w) - 1)
    i = (R & mask) & ((1 << w) - 1)
    last = 0
    while i:
        last ^= i & 1
        i >>= 1
    out ^= last
    return out, last

mask = 0b1010011000100011100
key = [85, 56, 247, 66, 193, 13, 178, 199, 237, 224, 36, 58]   # 12 字节输出流

for R in range(1 << 19):
    k, ok = R, True
    for b in key:
        tmp = 0
        for _ in range(8):
            k, out = lfsr(k, mask)
            tmp = (tmp << 1) ^ out
        if tmp != b:
            ok = False
            break
    if ok:
        print('flag{' + bin(R)[2:].zfill(19) + '}')
        break
```

原文实测结果：`flag{1110101100001101011}`。

## 变体与关联

- **变体（同族更难的场景）**：初态 32 位（8 位 hex）时 2^32 不可枚举，已知 mask 需用 GF(2) 线性方程/逐位回代，见 [[ctf-crypto-lfsr-known-mask-output-state-backsubstitution]]；mask 未知时用 B-M 或已知明文建方程组，见 [[ctf-crypto-lfsr-bm-missing-bits-mask-recovery]]、[[ctf-crypto-lfsr-known-plaintext-state-recovery]]、[[ctf-crypto-lfsr-mask-recovery-output-state]]。
- **变体（更小状态空间的递推流密码）**：单字节种子递推密钥流 × 已知明文前缀爆破，见 [[ctf-crypto-single-byte-seed-recurrence-stream-cipher-bruteforce]]。
- **边界**：需要已知 mask 与完整输出流；初态位宽大于 ~24 位时暴力不再合适；若输出被截断、带噪或只泄露部分位，需改写比对/建模方式。

## 检测与防御

- **CTF 思路**：拿到 LFSR 题先看初态位宽（flag 载荷长度 × 基数）；2^20 以内直接枚举最稳，避免对可暴力问题过度建模。
- **工程防御**：流密码/PRNG 的初始状态必须有足够熵（≥128 位），绝不能用小状态空间 LFSR 充当密钥流；使用 CSPRNG（AES-CTR、ChaCha20 等）。
- **检测信号**：密钥流由短周期/小状态线性递推生成；同一 seed 空间可被穷举验证（离线检测，无在线特征）。
