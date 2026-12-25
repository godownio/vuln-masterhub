---
id: ctf-reverse-smc-shellcode-thread-pipeline-rotl16-xor-brute-inversion
title: 多段 SMC shellcode 线程流水线逆推：16 位循环左移⊕密钥表变换枚举 0x10000 反演，再逐组还原 32 字节输入
type: scenario
domain: ctf
path: ctf/reverse
technique: smc-shellcode-thread-pipeline-rotl16-xor-brute-inversion
tags:
- ctf
- reverse
- shellcode
- smc
- anti-debug
- multithread
- rotl
- xor
- brute-force
- ida
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:46:57+08:00'
  notes: 已对照原文全文核对（本题为 RE 题，原文以文字+逆推脚本给出，3 张图不涉及）：86 段 SMC shellcode 与过滤后 16 段核心段（0/23/26/33/84/34-37/49-52/63/74/85）各段功能、once(n) 的 rotl16⊕32 轮 key 表、0x10000 枚举、^0x6666、sq 置换、4 组 -0x26FD/^0x73AB/-=(i+0x4FA0)/÷123 与 t2[i%4][i/4] 重组，均与原文脚本一致；原文 t0 为预计算列表（枚举段被注释），卡内 PoC 以枚举 j∈[0,0x10000] 表达同一过程。未验证点：未复跑（无原始 data 与 shellcode）；IDA 批量 dump 脚本原文未给出。dedup 候选均 related/new 非同链。
url: /docs/ctf/reverse/ctf-reverse-smc-shellcode-thread-pipeline-rotl16-xor-brute-inversion/
draft: false
kb_aliases:
- 多段 SMC shellcode
- 线程流水线 shellcode
- rotl16 xor 暴力反演
- 16 位状态枚举 0x10000
- 动态 SMC 脚本批量 dump
- 异步加密线程逆推
---

## 一句话结论

主程序连服务器下载并执行 shellcode，共 86 段且每段都做动态 SMC（解密套路相同，可写 IDA 脚本批量 dump），剔除上下文校验/反调试后剩 16 段核心逻辑：34–37 四个线程各保存 128 个 short，49–52 按服务器下发的加密方式与之配对加密，63/74/85 负责喂入 32 字节输入、重组与最终校验。逆推时对末段 dump 出的 26 个 32 字节数据块，枚举 16 位状态 n（0..0xFFFF）使 `v = rotl16(n,1) ⊕ key[i]`（32 轮密钥表）逐字节复现该块，再 `^0x6666`、按 32 项置换表重排、分 4 组做 `-0x26FD` / `^0x73AB` / `-= i+0x4FA0` / `/123` 还原，按 `t2[i%4][i/4]` 拼回 32 字节输入。

## 原理

- **多段 SMC shellcode**：主程序从服务器拉取 shellcode 执行；shellcode 通过一个结构体里的函数指针调用主程序的 send/recv/exit 等函数；每段自身有上下文，申请内存后把指针发给服务器供后续段取用。86 段都带动态 SMC，但解密套路一致 → 用 IDA 脚本自动解密/导出；其中混有大量通信上下文校验与反调试（ptrace、libc 检查等），过滤后核心是 0、23、26/33/84、34–37、49–52、63、74、85。
- **线程流水线**：23 复制自身代码到新内存并起线程异步取 32 字节输入；34–37 各存 128 个 short（异或常量保存）并响应异步读写；49–52 从服务器取 4 种加密方式（按执行顺序）与 34–37 一一对应，各加密 8 份数据；63 把输入写进 34–37 并唤醒 49–52；74 把加密结果重排为一维数组；85 唤醒线程、等待完成后做最终校验。
- **16 位状态可暴力反演**：`once(n)` 把 16 位状态 n 做 32 轮 `n = rotl16(n,1) ⊕ key[i]`，每轮取低 8 位输出，得 32 字节。状态空间只有 65536，对每个数据块枚举 n 即可找到唯一匹配（26 块 → 26 个 16 位值）。
- **其余为逐组线性变换**：`^0x6666`（74 段）；置换表 `sq` 重排；分 4 组后分别 `-0x26FD`、`^0x73AB`、`-=(i+0x4FA0)`、`/123`（即正向加密的逆运算）；最后 `flag[i] = t2[i%4][i/4]` 拼回 32 字节。

## 触发条件

- 逆题/样本采用多段 SMC shellcode，且各段 SMC 解密代码相同或高度相似（可脚本批量 dump）。
- 末段可 dump 出最终数据（本例 26×40 字节，每块前 32 字节有效）。
- 关键变换状态空间小（16 位）可穷举，且逆推链可分解为少量逐组运算。

## 利用步骤

1. 用 IDA 脚本按统一 SMC 套路批量解密/导出 86 段 shellcode，过滤反调试与上下文校验段，得到 16 段核心逻辑。
2. 从末段 dump 数据，切出 26 个 32 字节块。
3. 对每块枚举 `j ∈ [0, 0xFFFF]`，使 `once(j)` 等于该块，得 t0；再做 `^0x6666`。
4. 按 `sq` 置换表展开为 32 项，分 4 组（每组 8 项）分别执行 `-0x26FD`、`^0x73AB`、`-= i+0x4FA0`、`/123`。
5. 按 `t2[i%4][i/4]` 拼回 32 字节明文。

## PoC

```python
# 文章逆推脚本（节选，Python2 风格）
buf = open("data", "rb").read()          # 从末段 shellcode dump
data = [bytearray(buf[i*40:i*40+32]) for i in range(26)]

def once(n):
    key = [0x9DF9, 0x065E, 0x3B94, 0xFAD9, 0xC3D9, 0xFE12, 0xA57B, 0x9089,
           0x3FAF, 0xBB31, 0x4CAD, 0x1415, 0x74CD, 0xCF0A, 0x1CE1, 0xB55A,
           0x54C6, 0x827F, 0x179D, 0x66D9, 0xFF80, 0x8126, 0x5579, 0x4AED,
           0x5F7D, 0x430F, 0x2EE4, 0x129C, 0xDBCD, 0xEB50, 0x8DA8, 0xBDD1]
    a = []
    for i in range(32):
        v = ((n >> 1) | (n << 15)) & 0xFFFF     # rotl16(n, 1)
        n = v ^ key[i]
        a.append(n & 0xFF)
    return bytearray(a)

t0 = []
for i in range(len(data)):
    for j in range(0x10000):                     # 16 位暴力枚举
        if once(j) == data[i]:
            t0.append(j); break

t0 = [x ^ 0x6666 for x in t0]                    # 74 段
sq = [0,1,2,3,4,4,4,5,6,7,8,9,9,10,11,12,13,14,15,16,17,18,19,19,20,21,22,23,24,22,25,25]
t1 = [t0[x] for x in sq]

t2 = [[], [], [], []]
for i in range(32):                              # 分 4 组，每组 8 项
    t2[i // 8].append(t1[i])

# 逐组还原（49/50/51/52）
t2[3] = [x - 0x26FD for x in t2[3]]
t2[2] = [x ^ 0x73AB for x in t2[2]]
for i in range(8):
    t2[1][i] -= i + 0x4FA0
t2[0] = [x // 123 for x in t2[0]]

flag = [t2[i % 4][i // 4] for i in range(32)]    # 63 段重组
print(bytearray(flag))
```

## 变体与关联

- 变体：SMC 段由不同算法解密时先找共同解密桩；状态空间 >16 位时改用符号执行/约束求解替代暴力。
- 关联：[[ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar]]、[[ctf-reverse-smc-runtime-attach-xxtea-same-var-double-shift-mix]]、[[ctf-reverse-elf-rwx-selfdecrypt-staged-transform]]（多段 SMC/自解密逆向的同类题）。
- 边界：dump 数据块长度/偏移要与脚本一致（每块 40 字节取前 32）；`sq` 置换与分组偏移来自逆向，需按实际样本核对。

## 检测与防御

- 对逆向方：先提炼 SMC 解密桩并脚本化批量 dump，再按数据流（谁喂输入、谁加密、谁校验）聚焦少数核心段；小状态空间优先考虑暴力反演。
- 对防御方：多段/多线程+反调试提高门槛，但同构解密与 16 位状态仍可被批量还原；应提高状态位宽/加盐或减少可观察的常量表。
