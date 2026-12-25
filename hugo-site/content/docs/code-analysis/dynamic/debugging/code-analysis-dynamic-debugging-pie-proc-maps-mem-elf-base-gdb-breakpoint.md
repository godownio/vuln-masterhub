---
id: code-analysis-dynamic-debugging-pie-proc-maps-mem-elf-base-gdb-breakpoint
title: PIE+ASLR 下 gdb 按偏移下断：读 /proc/<pid>/maps 取映像首址、/proc/<pid>/mem 验 \x7fELF 得 ELF 基址，再 b *base+offset
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: pie-proc-maps-mem-elf-base-gdb-breakpoint
tags:
- debugging
- gdb
- pie
- aslr
- pwn
- linux
- procfs
- pwntools
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:44:35+08:00'
  notes: 已对照原文（纯文本，外链图未落盘）核对：/proc/<pid>/exe readlink、/proc/<pid>/maps 匹配可执行路径取段首址、/proc/<pid>/mem seek 读 4 字节比对 0x7fELF 并读 addr+4 的 e_ident 位长（2→64 位）、proc.pidof 取 pid、gdb.attach 加 set follow-fork-mode parent 与 b *base+offset 的代码与原文移植自 DynELF_manual 的调试脚本一致；原文 Python2 写法已注明并给出 Python3 等价。domain=code-analysis 与 path 首段一致，路径 code-analysis/dynamic/debugging 为既有目录；属可复用调试手法而非工具教程。原文无版本与 CVE，未设 affected_versions、cve=[] 正确；dedup 判 new（top 候选均为 new，非同链）；无题目名/平台名/作者名入卡；未实际运行脚本复测。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-pie-proc-maps-mem-elf-base-gdb-breakpoint/
draft: false
kb_aliases:
- PIE 程序 gdb 下断点
- /proc/pid/maps 求 ELF 基址
- /proc/pid/mem 读 ELF 魔数
- findModuleBase 定位基址
- attach 后按 base+偏移下断
- set follow-fork-mode parent
---

## 一句话结论

PIE+ASLR 的 ELF 在 gdb 里不能直接 `b *0x偏移`（地址运行时才确定）：用 pwntools 取到进程 PID 后，读 `/proc/<pid>/maps` 找可执行文件对应的映射起始地址，再用 `/proc/<pid>/mem` 在该地址读 4 字节确认 `\x7fELF`，得到的即为 ELF 运行时基址，随后 `gdb.attach(r, "set follow-fork-mode parent\nb *" + hex(base + offset))` 就能按 IDA 里的静态偏移下断。

## 原理

- PIE 让 ELF 装载基址随机化，IDA/objdump 里的地址（如 0x97F）只是文件内偏移；直接 `b *0x97F` 会下在未映射地址上，断不到。
- `/proc/<pid>/maps` 列出进程虚拟内存各区间的起始-结束地址、权限与对应文件；可执行文件的映像区间（含 ELF 头的那段 `r--p`，offset 0）的起始地址就是装载基址（页对齐）。
- 仅凭文件名匹配的 maps 行可能有多段（r--p/r-xp/rw-p），对每段 start 用 `/proc/<pid>/mem` 读头 4 字节校验 `\x7fELF`，命中的即为带 ELF 头的映像首址；顺手读 `e_ident[EI_CLASS]`（addr+4 的 1 字节：1=32 位、2=64 位）还能自动判定字长（原文 `wordSz/hwordSz/bits`）。
- `gdb.attach(r, ...)` 会先停下进程再执行给定命令；加 `set follow-fork-mode parent` 可避免目标内部 fork（如调用 system 起子进程）时 gdb 跟去子进程而脱离主进程。
- 原文脚本改编自公开的 DynELF_manual 调试辅助（用于 PIE/libc 基址打印），只需 `proc.pidof(r)[0]` 拿 PID、`os.readlink('/proc/<pid>/exe')` 拿可执行路径。

## 触发条件

- 本地（或同一 PID namespace）调试 Linux ELF，进程已启动（pwntools `process`/`remote` 均可拿到 PID）。
- 与目标进程同用户或有 ptrace 权限（`kernel.yama.ptrace_scope` 不阻止 attach）、`/proc` 已挂载。
- 目标为 PIE（或需要按运行期基址+偏移下断）；知道想下断点的静态偏移。

## 利用步骤

1. 启动目标 `r = process('./chall')`，`mypid = proc.pidof(r)[0]`。
2. 读 `/proc/<mypid>/exe` 得到可执行文件路径；遍历 `/proc/<mypid>/maps` 中文件名包含该路径的行。
3. 取每段起始地址 `int(line.split('-')[0], 16)`，打开 `/proc/<mypid>/mem` seek 到该地址读 4 字节，等于 `\x7fELF` 即 ELF 基址。
4. `gdb.attach(r, "set follow-fork-mode parent\nb *" + hex(base + offset))`，offset 用 IDA 里的静态偏移。
5. 继续交互/发送 payload；如需多个断点在同一 attach 字符串里追加 `\nb *...`。

## PoC

```python
from pwn import *
import os, sys

def findModuleBase(pid, mem):
    name = os.readlink(f'/proc/{pid}/exe')
    with open(f'/proc/{pid}/maps') as maps:
        for line in maps:
            if name in line:
                addr = int(line.split('-')[0], 16)
                mem.seek(addr)
                if mem.read(4) == b'\x7fELF':
                    return addr
    log.failure("module base not found")
    sys.exit(1)

def debug(r, offset=0):
    pid = proc.pidof(r)[0]
    with open(f'/proc/{pid}/mem', 'rb') as mem:
        base = findModuleBase(pid, mem)
    gdb.attach(r, "set follow-fork-mode parent\nb *" + hex(base + offset))

context(arch='amd64', os='linux')
r = process('./chall')          # 64 位 PIE
debug(r, 0x97F)                 # IDA 中看到的静态偏移
r.interactive()
```

说明：原文为 Python2 脚本（`open('/proc/%s/mem' % pid)` 文本模式、`raw_input('debug:')` 暂停），上面按 Python3 改为 `'rb'` 与字节比较 `b'\x7fELF'`；原文还在 `addr+4` 读 `e_ident[EI_CLASS]` 自动判定 32/64 位（2→64 位，wordSz=8）。

## 变体与关联

- 变体：pwndbg/peda 等插件提供 `piebase`、`vmmap` 等命令，或 gdb 自带 `info proc mappings` 手工读基址再 `b *base+offset`；用 pwndbg 也可直接 `$rebase(offset)`/`piebase` 求同一值（不同插件命令有差异，以上述 /proc 法最通用）。
- 变体：32 位 PIE 只需把 `p64`/字长换成 4 字节；远程无 `remote` PID 时不适用，改用 `%p` 泄露或连接后的 /proc 可见性。
- 关联：[[code-analysis-dynamic-debugging-fork-service-ps-attach-child]]（fork 服务的 PID 定位与 attach）、[[code-analysis-dynamic-debugging-php-extension-apache-gdbserver-zif-symbols]]（附加后按符号下断）、[[binary-pwn-format-string-got-hijack]]（用格式化字符串 `%p` 泄返回地址得 PIE 基址的远程替代手段）。
- 边界：`ptrace_scope=1` 且非父进程时 attach 被拒；容器内 `/proc/<pid>/mem` 需权限；若目标已执行 `prctl(PR_SET_DUMPABLE, 0)` 则读不到 maps/mem；`mem.read` 跨未映射页会抛错，需按 maps 区间判断。

## 检测与防御

- 检测（调试/审计视角）：进程被 ptrace attach、`/proc/<pid>/mem` 被打开、gdb 附着事件；分析机上可用 `audit`/`strace` 观察。
- 防御（运营视角）：生产环境设 `kernel.yama.ptrace_scope=1/2`、最小权限隔离与容器化，降低同机进程探测/附着面；PIE+ASLR 仍只是提高静态地址预测门槛，不能阻止具备本地调试权限的对手。
