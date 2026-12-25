---
id: ctf-reverse-fork-child-decrypt-parent-compare-ptrace-r0-key
title: fork 子进程解密 + 父进程比较的校验题：ptrace 跟到断点读子进程 r0 拿到明文，再用 5 个 key 常量与三组差值反推 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: fork-child-decrypt-parent-compare-ptrace-r0-key
tags:
- reverse
- linux
- ptrace
- fork
- register
- anti-debug
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:19:34+08:00'
  notes: 已对照原文 fork/ptrace 逆向题节核对：fork 子进程 sub_3E74 解密/父进程 sub_3940 比较、链表保存 We1co3t0lmel2eV、ptrace 断点读子进程 r0、key=[0xEF,0x145,0x93,0x134,0x132] 与三段 /2 差值公式的 PoC 与原文脚本一致；最终 flag 值未入卡。
url: /docs/ctf/reverse/ctf-reverse-fork-child-decrypt-parent-compare-ptrace-r0-key/
draft: false
kb_aliases:
- fork 子进程解密父进程比较
- ptrace 读子进程 r0
- 父子进程分工校验
- 父子进程 ptrace 断点通信
- key-secret 反推 flag
---

## 一句话结论

程序 `fork` 后父子分工：子进程在 `sub_3E74` 里解密/变换输入，父进程 `sub_3940` 负责比较，两侧用断点（ptrace/SIGTRAP）通信，比较串用链表保存为 `We1co3t0lmel2eV`；逆向时用 ptrace 跟到断点处直接读子进程的 r0 寄存器即可拿到解密后的明文，再结合 5 个 key 常量与三组差值的线性关系反推出 15 字节 flag。

## 原理

- **父子分工**：`fork()` 后子进程（`sub_3E74`）做解密/变换，父进程（`sub_3940`）做比较；静态看父进程只有比较逻辑，拿不到明文；子进程用 ptrace 断点被父进程驱动，比较过程不直接暴露明文。
- **反静态**：关键的中间值（解密结果）只存在于子进程寄存器/内存中，且由断点同步，静态阅读 `sub_3940` 看不到期望输入。
- **动态取明文**：用 gdb/ptrace 跟随子进程（或对父子分别下断），在断点（子进程解密完、r0 指向结果处）停下读 r0 → 得到比较用的 15 字节字符串（原文为 `We1co3t0lmel2eV`，保存于链表节点）。
- **线性关系反推**：程序用 5 个 key 常量 `key = [0xEF, 0x145, 0x93, 0x134, 0x132]` 与 secret 的 15 字节按 3 段（每段 5 字节）做差：`a[r][i] = key[i] - secret[5r + i]`；flag 的 15 字节是这三组差值的某种"和的一半再减"组合——`v = (a[0][i]+a[1][i]+a[2][i]) / 2`，`flag[i] = v - a[0][i]`，`flag[5+(i+1)%5] = v - a[1][i]`，`flag[10+(i+2)%5] = v - a[2][i]`（下标带循环移位）。
- **r0 寄存器**：原文在 ARM 目标上说明"取子进程 r0 寄存器"，即函数第一个参数/返回值所在寄存器。

## 触发条件

- Linux ELF（原文为 ARM 环境，寄存器 r0），校验流程含 `fork()` + 子进程解密 + 父进程比较；
- 子进程解密结果通过断点/寄存器/共享内存交给父进程，父进程只做比较；
- 可运行目标或能附加调试（ptrace 权限、无强反调试）。

## 利用步骤

1. 静态识别 `fork` 与两个核心函数：子进程的 `sub_3E74`（解密/变换）、父进程的 `sub_3940`（比较）；观察对链表/断点的使用。
2. 用 gdb `set follow-fork-mode child`（或 ptrace 自己写 tracer）跟到子进程解密完成、即将与父进程通信的断点。
3. 读 r0 寄存器/其指向内存，拿到 15 字节比较串（`We1co3t0lmel2eV`）。
4. 找到 key 常量数组（5 个 32 位值）与 `a[r][i] = key[i] - secret[5r+i]` 的关系。
5. 按三段循环移位公式还原 15 字节 flag（原文脚本如下）。

## PoC

```python
key = [0xEF, 0x145, 0x93, 0x134, 0x132]
secret = [ord(c) for c in "We1co3t0lmel2eV"]
a = [
    [key[i] - secret[0 + i] for i in range(5)],
    [key[i] - secret[5 + i] for i in range(5)],
    [key[i] - secret[10 + i] for i in range(5)],
]
flag = [0] * 15
for i in range(5):
    v = (a[0][i] + a[1][i] + a[2][i]) // 2
    flag[i] = v - a[0][i]
    flag[5 + (i + 1) % 5] = v - a[1][i]
    flag[10 + (i + 2) % 5] = v - a[2][i]
print("".join(chr(c) for c in flag))
```

## 变体与关联

- 关联：[[ctf-reverse-ptrace-pokedata-child-constant-rewrite]]（父进程 ptrace 改写子进程常量，fork+ptrace 分工的另一种用法）；
- 关联：[[code-analysis-reverse-obfuscation-ptrace-parent-child-gate-flow]]（父子进程用断点/SIGTRAP 驱动控制流的复杂化版本）；
- 变体：无 ptrace 场景下，父子常用管道/共享内存/信号通信，可在通信点下断读缓冲区；也能直接 patch 父进程比较函数让它打印期望值。
- 边界：强反调试（PTRACE_TRACEME 检测、子进程检查 tracer）会阻断调试；r0 取值的时机要在解密完成之后、后续写回之前。

## 检测与防御

- 逆向类手法；防护角度：加强反调试（ptrace 检测、父进程监控）、把比较分散到多进程/多线程并加密中间值；
- 对父子进程通信数据加密，避免明文就在寄存器里可被一次性读出。
