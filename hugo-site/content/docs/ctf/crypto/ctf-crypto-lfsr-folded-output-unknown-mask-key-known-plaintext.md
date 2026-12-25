---
id: ctf-crypto-lfsr-folded-output-unknown-mask-key-known-plaintext
title: 折叠输出 LFSR 流密码未知 mask 与 key：已知明文前缀爆破 8 位有效 mask，回填位逐位分支按可打印字符剪枝解密
type: scenario
domain: ctf
path: ctf/crypto
technique: lfsr-folded-output-unknown-mask-key-known-plaintext
tags:
- ctf
- crypto
- lfsr
- stream-cipher
- known-plaintext
- mask-recovery
- bruteforce
- pruning
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:36:15+08:00'
  notes: 已对照原文代码与验证输出核对折叠算法、72/183 互补候选与剪枝 exp 一致；卡内未写已知明文前缀与比赛名；dedup 仅自身为 duplicate，related 为整状态求解/未知抽头等不同手法；未实机复现
url: /docs/ctf/crypto/ctf-crypto-lfsr-folded-output-unknown-mask-key-known-plaintext/
draft: false
kb_aliases:
- 折叠输出 LFSR
- xor-fold LFSR 流密码
- LFSR 有效 mask 只有 8 位
- 未知 mask 未知 key LFSR
- 移位回填位分支剪枝
- 已知明文 7 位重叠一致性
---

## 一句话结论

一个自定义 LFSR 流密码把 32 位状态与 32 位 mask 异或后经 `x ^= x>>16; x ^= x>>8; x & 255` 折叠成 1 个密钥流字节（等于 4 个字节逐位异或），状态每步右移 1 位、最高位用 `parity(iv & key)` 回填；折叠是 GF(2) 线性映射，密钥流字节 = fold(状态) ⊕ fold(mask)，于是未知的 32 位 mask 坍缩成 8 位有效 mask M：用已知明文前缀算出前 6 个密钥流字节，枚举 256 个 M 并以相邻字节「7 位重叠一致性」`(k_{t+1}⊕M)&0x7f == (k_t⊕M)>>1` 筛出 2 个互补候选；此后每字节只有 1 位回填位未知，按可打印字符集逐字节剪枝分支即可恢复全部明文。

## 原理

- **加密流程**：`next_byte()` 执行 `x = iv ^ mask; next(); x ^= x>>16; x ^= x>>8; return x & 255`，每个明文字节 XOR 一个密钥流字节。`next()` 把 `iv` 更新为 `iv = (iv >> 1) | (parity(iv & key) << 32)`，其中 `parity` 用 `x^=x>>16; x^=x>>8; x^=x>>4; x^=x>>2; x^=x>>1; x&1` 实现 32 位异或折叠。seed 为 96 位随机数，切成 iv、key、mask 三个 32 位值。
- **折叠 = 4 字节异或**：`x ^= x>>16; x ^= x>>8; x & 255` 的第 k 位 = x 的 bit k、k+8、k+16、k+24 四比特异或，即 `fold(x) = byte0 ⊕ byte1 ⊕ byte2 ⊕ byte3`（iv 的 bit 32 不进入低 8 位）。fold 是 GF(2) 线性映射，`fold(iv ^ mask) = fold(iv) ^ fold(mask)`，所以 32 位 mask 只有 `M = fold(mask)` 这 8 位影响输出。
- **状态递推**：记 `s_t = fold(低 32 位 iv_t)`。`iv_{t+1}` 的低 32 位 = `iv_t` 低 32 位右移 1 位、bit 31 补入 `iv_t` 的 bit 32（上一步 parity 位）；逐位算 fold 可得 `s_{t+1} = (s_t >> 1) | (b_t << 7)`，其中 `b_t = w_8 ⊕ w_16 ⊕ w_24 ⊕ p`（3 个字节的最低位与回填 parity 位异或），每步只有这 1 个未知比特。
- **密钥流字节**：`k_t = s_t ⊕ M`（M 未知但固定）。
- **用已知明文定 M**：已知明文前缀给出前 6 个 k_t；对 t=0..4 要求 `(k_{t+1}⊕M) & 0x7f == (k_t⊕M) >> 1`，枚举 M∈[0,256) 原文剩 2 个互补候选 72 与 183（若 M 满足则 M⊕0xFF 也满足）。
- **逐位剪枝**：从第 6 字节起，每步 s 只有 b∈{0,1} 两个后继 `s' = (s>>1)|(b<<7)`，候选明文字符 `chr(ct_t ^ M ^ s')`，只保留 flag 字符集（字母、数字、`_`、`}` 等）内的分支；过滤后基本每步唯一（原文贪心即可走通）。
- **为什么成立**：输出折叠把状态空间投影到 8 位（mask 未知维数从 32 降到 8）；右移每步只引入 1 个新未知位；5 条相邻字节重叠约束即可定出 M；字符集约束提供逐字节剪枝。

## 触发条件

- 流密码基于 LFSR，输出是状态的线性折叠（异或折叠成 1 字节），且状态每步只移位 1 位（新状态只引入 1 个未知位）。
- 有已知明文前缀（至少 2 字节，原文 6 字节），能反推出对应长度的密钥流字节。
- 明文/flag 字符集受限（可打印字符/常见 flag 字符），可用于逐字节剪枝。
- mask 与 key 均未知也可：有效 mask 只有 8 位，key 只决定每步 1 位回填位。

## 利用步骤

1. 读加密脚本：确认 `x^=x>>16; x^=x>>8; x&255` 是 4 字节异或折叠，状态更新为右移 1 位。
2. 用已知明文前缀与密文字节异或，得到前 L 个密钥流字节 k_0..k_{L-1}。
3. 枚举 M=0..255，要求对所有相邻对 `(k_{t+1}⊕M)&0x7f == (k_t⊕M)>>1`；得到 2 个互补候选，任选其一。
4. 取折叠状态 `s = k_{L-1} ⊕ M`。
5. 每个后续密文字节：枚举回填位 b=0/1 → `s' = (s>>1)|(b<<7)` → 明文字符 `chr(ct ^ M ^ s')` → 只保留字符集内的分支，命中即推进 s=s'（多候选时 DFS 回溯）。
6. 直到密文结束（或读到 `}`）即得完整明文。

## PoC

```python
import string

ct = bytes.fromhex('ab38abdef046216128f8ea76ccfcd38a4a8649802e95f817a2fc945dc04a966d502ef1e31d0a2d')
# 原文已知明文为 6 字节 flag 前缀（5 字符 + '{'）；与其异或得到前 6 个密钥流字节：
ks = bytes([0xf3, 0x15, 0xe6, 0x9f, 0xa3, 0x3d])   # k_0..k_5

cands = [M for M in range(256)
         if all(((ks[t + 1] ^ M) & 0x7f) == ((ks[t] ^ M) >> 1) for t in range(5))]
print(cands)          # [72, 183]：互补的两个有效 mask

M = cands[0]
allowed = set(string.ascii_letters + string.digits + '_{}')

def dfs(i, s, out):
    if i == len(ct):
        print(out)
        return True
    for b in (0, 1):
        ns = (s >> 1) | (b << 7)
        ch = chr(ct[i] ^ M ^ ns)
        if ch in allowed and dfs(i + 1, ns, out + ch):
            return True
    return False

dfs(6, ks[5] ^ M, '')   # 原文用贪心 if/elif 只取首个可打印分支，同样走通
```

原文用贪心分支逐字节解得完整明文（flag 正文 `S4n7a_4lw4ys_g1ve5_n1c3_pr3s3n7s`，外包题目的 5 字符前缀与花括号）。

## 变体与关联

- **与整状态线性求解的对比**：[[ctf-crypto-lfsr-known-mask-output-state-backsubstitution]]、[[ctf-crypto-lfsr-known-plaintext-state-recovery]] 是求 32/64 位原状态；本卡不求原 mask/key，只利用「折叠后 8 位 mask + 每步 1 位未知」做剪枝。
- 已知明文 + 未知小系数抽头枚举见 [[ctf-crypto-lfsr-unknown-taps-known-plaintext-bruteforce]]；小初态空间硬枚举见 [[ctf-crypto-lfsr-small-state-space-bruteforce]]。
- **变体**：折叠成 2 字节（`x ^= x>>16; x & 0xffff`）同理；若已知明文足够长，可把每步回填位也当方程解而非剪枝；字符集未知时可用英文频率/语言模型打分剪枝（参考 [[ctf-crypto-repeating-xor-keypool-frequency-correlation]]）。
- **边界**：每步移位超过 1 位或折叠非线性（加/乘）时，状态递推不再只有 1 位未知，需另建模型。

## 检测与防御

- **CTF 思路**：遇到「未知 mask + 未知 key + LFSR」不要被 64+ 位未知吓住，先看输出是否是状态的线性折叠（把未知维数压到 8 位）；有已知明文前缀就能定出有效 mask，之后逐位剪枝。
- **工程防御**：自定义流密码不能用「线性折叠 + LFSR」；反馈函数与输出函数都应非线性，密钥流用标准 CSPRNG（AES-CTR、ChaCha20）。
- **检测信号**：无在线特征（离线密码分析）。
