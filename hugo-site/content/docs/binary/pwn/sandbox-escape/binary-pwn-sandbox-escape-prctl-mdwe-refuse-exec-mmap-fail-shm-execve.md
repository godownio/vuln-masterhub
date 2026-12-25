---
id: binary-pwn-sandbox-escape-prctl-mdwe-refuse-exec-mmap-fail-shm-execve
title: 受限 syscall 挑战用 prctl(PR_SET_MDWE) 让自身 mmap(PROT_EXEC) 失败跳过战斗获得无限 syscall，再 shmget/shmat 写 /bin/bash 后 execve
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: prctl-mdwe-mmap-fail-syscall-unlock
tags:
- linux
- pwn
- mdwe
- prctl
- mmap
- shm
- sandbox
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:09:51+08:00'
  notes: 已对照原文 Pwn/runes 核对：mmap(0x1000,7,1,fd) 失败分支判胜、prctl(157,65,1) PR_SET_MDWE/PR_MDWE_REFUSE_EXEC_GAIN、shmget(29)/shmat(30)/read(0,addr,9)/execve(59) 示例序列与原文 Solution/Example 一致；已把触发条件中 100*qword 的倍数检查修正为上限检查。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-prctl-mdwe-refuse-exec-mmap-fail-shm-execve/
draft: false
kb_aliases:
- runes
- PR_SET_MDWE 绕过
- MDWE 让 mmap 失败
- shmget/shmat 可写映射
- execve 程序路径
---

## 一句话结论

挑战给一个“可执行任意 syscall 但最多 3 个参数、参数值受资源计数限制”的沙箱：正常路线是 `mmap(0x1000, PROT_RWX, MAP_PRIVATE, fd)` 把题目给的“巨龙”代码映射执行、打赢后解锁无限制 syscall；攻击者直接先调 `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` 开启内存写执行拒绝（W^X），使挑战自己的 mmap 调用因策略失败返回 -1——程序判定“巨龙消失”直接判胜，获得无参数限制的 syscall；随后 `shmget(IPC_PRIVATE)`+`shmat` 得到可写共享内存，`read(0, shmem_addr, 9)` 写入 "/bin/bash\0"，`execve(shmem_addr)` 起 shell。

## 原理

- **挑战机制**：程序用 `mmap(0, 0x1000, 7, 1, fd, 0)` 映射可执行页载入“巨龙”并调用它；映射失败（返回 -1）时走另一分支，直接视为战斗胜利并放开 syscall 限制（原意是容错）。
- **MDWE 让 mmap 失败**：`prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` 使进程此后不允许获得“可写后变可执行”的映射；随后挑战的 `PROT_READ|WRITE|EXEC` 私有映射被内核拒绝，mmap 返回 -1——恰好触发“巨龙不出现”的胜利分支。
- **无限制 syscall 的使用**：shmget 创建 System V 共享内存，shmat 把其映射到进程空间（可写、可持有字符串），read 从 stdin 写入 9 字节 "/bin/bash\0"，execve 以该内存为路径执行程序——注意 execve 的参数是指向字符串的指针，共享内存地址在泄漏/返回后已知。
- **为什么不需要可执行映射**：整条链只要可写内存 + 有意义的字符串，不需要执行自己映射的代码；执行的是磁盘上的 /bin/bash。

## 触发条件

- 沙箱允许执行任意 syscall（参数个数有限，如 3 个，且数值受计数上限约束——本题检查各参数 ≤ `100*qword_6098`）。
- 内核支持 MDWE（Linux 6.3+ 的 `PR_SET_MDWE`；7.0+ 的 PR_MDWE_NO_INHERIT 变体）且未限制 prctl。
- 挑战自身在 mmap 失败时存在“直接判胜/解锁”分支。
- 有 stdin 可写、execve 未被 seccomp 禁止。

## 利用步骤

1. 计算并查看可用的 syscall 号与参数限制（本题第 3 号命令只允许 3 个参数且数值 ≤100×计数）。
2. 输入 `prctl(PR_SET_MDWE=65, PR_MDWE_REFUSE_EXEC_GAIN=1, 0, 0, 0)`：`157 65 1 0`（sysno 157）。
3. `shmget(IPC_PRIVATE=0, SIZE=64, IPC_CREAT|0600=0x180|0x1=896)` → `29 0 64 896`；`shmat(shmid, NULL, 0)` → `30 <shmid> 0 0`，泄漏返回的共享内存地址。
4. `read(0, shmem_addr, 9)` 写入 `/bin/bash\0` → `0 0 <addr> 9`。
5. `execve(shmem_addr, 0, 0)` → `59 <addr> 0 0`，拿到 shell。

## PoC

```text
157 65 1 0          // prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)
29 0 64 896         // shmget(IPC_PRIVATE, 64, IPC_CREAT|0600)
30 <shmid> 0 0      // shmat -> 泄漏可写地址（如 0x7f4e...）
0 0 <shmem_addr> 9  // read(0, addr, 9) 输入 "/bin/bash"
59 <shmem_addr> 0 0 // execve(addr)
```

## 变体与关联

- 变体：`prctl(PR_SET_MDWE, PR_MDWE_NO_INHERIT)`、以 `mprotect(RWX)` 被拒的行为差异；任何“挑战靠 mmap(PROT_EXEC) 起验证代码、失败走放行分支”的结构都可尝试用 MDWE 打掉。
- MDWE 也是对攻击者的防护（打 shellcode 时使 JIT 失败），本卡是其被反向利用的案例（用防护机制制造目标程序的“预期外失败”）。
- 边界：需要内核 ≥6.3 且题目沙箱未禁用 prctl；原文为 CTF（confidence medium）。

## 检测与防御

- 挑战/程序设计：mmap 失败不可直接判胜或解锁能力，必须区分失败原因并拒绝继续。
- 沙箱：对 prctl 白名单（禁 PR_SET_MDWE 的操纵或在沙箱内部预设策略）、seccomp 限制 shmget/shmat/execve。
- 检测：受限 syscall 环境中出现 prctl(PR_SET_MDWE) 后紧跟 shmget/shmat/execve 的序列。
