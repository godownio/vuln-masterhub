---
id: code-analysis-reverse-linux-proc-pid-mem-heap-c-string-overwrite
title: 改写运行中 C 进程堆内字符串：/proc/<pid>/maps 取 [heap] 区间 → /proc/<pid>/mem seek 读堆、index 找串并覆写等长 ASCII 串（strdup/malloc 的串落在 [heap]，偏移 = 串地址 - 堆起始，需 root）
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: linux-proc-pid-mem-heap-c-string-inplace-overwrite
tags:
- linux
- procfs
- proc-pid-mem
- proc-pid-maps
- process-memory
- heap
- c-string
- memory-patch
- in-memory-tamper
- virtual-memory
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1450
  verified_at: '2026-12-21T02:53:57+08:00'
  notes: 已对照原文与图 01（虚拟内存布局：高地址命令行/环境变量、stack 向下、heap 向上、bss 初始化为零、initialized data、text）核对：strdup→malloc 串在 [heap]、maps 行 010ff000-01120000 rw-p [heap]、串地址 0x10ff010 偏移 0x10、/proc/<pid>/mem 以 rb+ 打开 seek(start)+read(end-start)+index 搜索+seek(start+i)+write 等长串、需 root、脚本 read_write_heap 流程均与原文一致；原文称可写 长度相同或更短 但代码不补 NUL，卡片已注明必须等长；PoC 示例串已匿名化为 secretstr→PATCHED!!；与同系列 Python bytes 卡（code-analysis-reverse-linux-proc-pid-mem-python-bytes-string-rewrite）为同原语不同场景，并列保留；未复跑。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-proc-pid-mem-heap-c-string-overwrite/
draft: false
kb_aliases:
- /proc/pid/mem 修改堆字符串
- /proc/pid/maps [heap] 区间 搜索替换
- read_write_heap 堆内 字符串 改写
- strdup malloc 堆 地址 定位
- 堆起始 偏移 计算 覆写
- 虚拟内存 字符串 替换 C 程序
- proc mem 改写 运行中进程 变量
- heap 内 ASCII 串 原地覆盖
---

## 一句话结论

目标是 C 程序、且攻击者能读写 `/proc/<pid>/mem`（文中以 root 运行）时：`strdup`/`malloc` 出来的字符串落在 `[heap]` 映射里（程序自己用 `%p` 打印的地址可验证，如 `0x10ff010` 落在 `010ff000-01120000 rw-p [heap]` 内）；读 `/proc/<pid>/maps` 解析 `[heap]` 行的 start-end，打开 `/proc/<pid>/mem`，`seek(start)` 读整段堆并用 `index` 找到 ASCII 串的堆内偏移 i，再 `seek(start+i)` 写入等长替换串，运行中的进程下一轮打印就变成新串（堆内偏移 = 串地址 - 堆起始地址）。

## 原理

- **进程虚拟内存布局**（文章配图）：每个进程有独立地址空间，低地址到高地址依次是 text（来自可执行文件）、initialized data（来自程序文件）、bss（未初始化数据，exec 时清零）、heap（向上增长，malloc 分配）、……、stack（向下增长），最高处是命令行参数与环境变量；虚拟内存不等于物理 RAM。
- **strdup 的串在堆里**：`strdup` 用 `malloc` 分配新串（man 手册明示），返回的是堆地址。64 位进程地址空间理论最大 `0xffffffffffffffff`，示例打印出的 `0x10ff010` 属低地址；在 `/proc/<pid>/maps` 中可见 `010ff000-01120000 rw-p 00000000 00:00 0 [heap]`，`0x10ff010` 正落在其中，堆内偏移 `0x10ff010 - 0x010ff000 = 0x10`。
- **`/proc/<pid>/maps`**：每行 `address perms offset dev inode pathname`；`perms` 的 `r/w/x/s/p` 分别表示读/写/执行/共享/私有；`pathname` 为 `[heap]` 即进程堆，为 `[stack]` 是主线程栈，为空白则是匿名 mmap 段（man proc 原文）。找 `[heap]` 行并确认前两位权限是 `rw`。
- **`/proc/<pid>/mem`**：man proc 说明它可通过 open/read/lseek 访问进程内存页，即把虚拟地址空间当线性文件：`seek(addr)` 后 `read/write` 即读写该虚拟地址。
- **权限**：文章强调需以 root 运行脚本，否则打不开 `/proc/<pid>/mem`（即使是该进程的所有者）；对应内核侧的 ptrace 访问检查（同 UID 且策略允许，或 root/CAP_SYS_PTRACE）。
- **脚本流程（read_write_heap.py 思路）**：逐行读 maps，取最后一列为 `[heap]` 的行 → 校验 `perm[0]=='r' and perm[1]=='w'` → 把 `start-end` 按十六进制解析 → 以 `rb+` 打开 mem → `seek(start)`、`read(end-start)` 读出整段堆 → `heap.index(bytes(search, "ASCII"))` 得偏移 i → `seek(start+i)`、`write(bytes(replace, "ASCII"))` → 关闭文件。
- **验证**：目标程序每秒打印 `[n] <串> (<地址>)`；替换后从下一轮开始打印新串，地址不变（同一块堆内存被就地改写）。文中把 9 字节串换成了同样 9 字节的新串，未写 NUL 终止符，因此实际必须等长替换——写更短的串会残留原串尾部字节（文章说“长度相同或更短”，但代码并不补 `\0`）。

## 触发条件

- 目标为 C 进程，要改的字符串在堆上（`malloc`/`strdup`/`calloc` 等分配的缓冲区；全局数据在 `.data`、常量在 `.rodata`、`argv` 在栈，均不属 [heap]）。
- 已知原串可按 ASCII 搜索；替换串与原串等长（或自行处理终止符）。
- 攻击者能读 `/proc/<pid>/maps` 并以读写方式打开 `/proc/<pid>/mem`：文中以 root 运行；内核 ptrace 访问检查需通过（同 UID 且 YAMA 允许，或 root/CAP_SYS_PTRACE）。
- `[heap]` 行权限为 `rw-p`（正常堆可读写）。

## 利用步骤

1. 运行目标程序，找到 PID（`ps aux | grep ./loop`）；程序自身打印的 `%p` 地址用于确认串是否在堆内。
2. `cat /proc/<pid>/maps`，找到 `[heap]` 行（示例 `010ff000-01120000 rw-p 00000000 00:00 0 [heap]`）；确认串地址在其中（`0x10ff010`），偏移 = 地址 - 起始地址（`0x10`）。
3. 以 `rb+` 打开 `/proc/<pid>/mem`。
4. `seek(heap_start)`；`read(heap_end - heap_start)` 读整段堆。
5. `i = heap.index(b"<原串>")` 得堆内偏移；`seek(heap_start + i)`；`write(b"<等长新串>")`；`flush`。
6. 观察目标输出：下一轮循环起打印新串、地址不变，证明覆写成功。

## PoC

```python
#!/usr/bin/env python3
# 用法: rw_heap.py <pid> <原串> <等长替换串>   （文中需 sudo 运行）
import sys

pid, old, new = int(sys.argv[1]), sys.argv[2].encode("ascii"), sys.argv[3].encode("ascii")
assert len(old) == len(new), "原地覆盖需等长（不写 NUL 终止符）"

with open(f"/proc/{pid}/maps") as maps:
    for line in maps:
        cols = line.split()
        if cols[-1] != "[heap]":                 # 只看 pathname 为 [heap] 的映射
            continue
        start, end = (int(x, 16) for x in cols[0].split("-"))
        if cols[1][0] != "r" or cols[1][1] != "w":
            sys.exit("[!] heap is not rw")
        with open(f"/proc/{pid}/mem", "rb+") as mem:
            mem.seek(start)
            heap = mem.read(end - start)         # 读出整段堆
            i = heap.index(old)                  # 串的堆内偏移
            print(f"[*] found at heap+0x{i:x} -> addr {start + i:#x}")
            mem.seek(start + i)
            mem.write(new)                       # 原地覆写等长字节
            mem.flush()
        break
```

```c
/* target.c：每秒打印 strdup 出来的串及其地址 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    char *s = strdup("secretstr");               /* malloc → 落在 [heap] */
    for (unsigned long i = 0; ; i++, sleep(1))
        printf("[%lu] %s (%p)\n", i, s, (void *)s);
}
```

```bash
gcc -Wall target.c -o loop && ./loop &
sudo python3 rw_heap.py <pid> secretstr "PATCHED!!"
# 之后每轮输出：[n] PATCHED!! (0x……)  地址不变
```

## 变体与关联

- **变体：不知道地址时按内容搜**——只有 PID 没有 `%p` 输出时，同样在 `[heap]` 段内 `index` 找 ASCII 串即可（本脚本做法）；偏移由搜索得到。
- **关联：同系列 Python bytes 版**：CPython 的 bytes 对象由 pymalloc 经匿名 mmap 分配，不在 `[heap]`/`[stack]`，只扫 `[heap]` 找不到真正被打印的那一份；需要用 `id(s)+0x20`（`ob_sval` 偏移）或遍历全部 `rw` 段（见关联卡 `code-analysis-reverse-linux-proc-pid-mem-python-bytes-string-rewrite`）。本卡是其 C 堆串基础版。
- **边界：多处堆段**——`[heap]` 只是一处映射；多线程程序的 glibc 线程 arena 是匿名 mmap 段，字符串可能不在 `[heap]` 行覆盖范围内，此时要像 Python 版那样遍历全部 `rw` 段。
- **边界：只读目标**——若串在 `.rodata`（字符串字面量）或 `.text`，映射为 `r--p`/`r-xp` 无写权限，`/proc/<pid>/mem` 写会被拒，需要其他方式解除写保护。
- **关联原语**：`/proc/<pid>/mem` 的无 ptrace 任意内存读写——同原语的其他场景包括无 ptrace GOT 劫持、覆写 `r-xp` 代码段注入 shellcode、`/proc/self/mem` 改 .rodata 字符串、任意文件读取场景按 `/proc/self/maps` 扫 `/proc/self/mem` 取 SECRET_KEY 等。

## 检测与防御

- **可观测性**：该路径不建立 ptrace 关系，`TracerPid` 不变化；主要靠对 `/proc/*/mem` 的 open/write 监控（auditd 规则、eBPF、LSM 在 `ptrace_may_access`/mem write 路径挂钩）和进程关键数据的内存完整性校验（周期性比对内存值与预期值/hash）。
- **权限收紧**：YAMA `ptrace_scope=2`（仅 CAP_SYS_PTRACE）或 3；敏感进程 `prctl(PR_SET_DUMPABLE, 0)`；不同 UID 隔离；SELinux/AppArmor 限制跨进程 `/proc/<pid>/mem` 访问；容器内去掉 CAP_SYS_PTRACE。
- **设计上**：不要长期把敏感值以可改写明文留在被测/被调试进程堆里；关键判定放到独立进程、服务端或带签名校验的路径上，内存值与磁盘/配置不一致时按失败处理。
- **排查**：发现可疑时对比进程堆内字符串与磁盘/配置中的原值，或在程序里用 `%p` 地址与 `/proc/<pid>/maps` 的 `[heap]` 范围核对是否落在堆内。
