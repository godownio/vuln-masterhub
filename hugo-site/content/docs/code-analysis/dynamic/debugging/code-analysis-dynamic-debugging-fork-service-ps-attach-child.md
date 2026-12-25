---
id: code-analysis-dynamic-debugging-fork-service-ps-attach-child
title: fork 型服务的 pwn 动态调试：ps 定位子进程 PID 后 gdb attach
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: fork-service-ps-grep-attach-child-gdb
tags:
- debugging
- gdb
- attach
- fork
- pwndbg
- pwn
- http-service
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:22:50+08:00'
  notes: 已对照原文与图核对：follow-fork-mode parent无效、ps -ax|grep attachment取PID、pwntools attach+pause保持连接、后续每个子进程重复attach均与原文脚本一致；未复现
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-fork-service-ps-attach-child/
draft: false
kb_aliases:
- 多进程调试
- 子进程 attach
- ps grep 找 PID
- follow-fork-mode 无效
- fork 服务 gdb 调试
---

## 一句话结论

当目标服务每次连接/请求都 fork 出新进程、漏洞在子进程中时，`set follow-fork-mode parent` 常常跟不住（父进程停在 accept 循环）；更稳的办法是先让父进程运行并保持连接，用 `ps -ax | grep <程序名>` 找到刚 fork 的子进程 PID，再在 gdb/pwndbg 中 `attach <pid>`，该方法对之后新开的每个子进程都适用。

## 原理

- **fork 型服务的进程模型**：主进程 `accept` 后 `fork` 子进程处理连接，子进程里才执行请求解析与漏洞逻辑。调试器若跟随父进程，断点只停在父进程的 `accept/read`；若跟随子进程，又只能跟到某个特定 child，新连接可能落到别的进程。
- **follow-fork-mode 的局限**：`set follow-fork-mode child` 只影响下一次 fork，且与 `detach-on-fork` 组合使用复杂；某些环境/版本下表现不稳定（原文实测 `follow-fork-mode parent` 无效）。
- **直接 attach 指定 PID**：fork 出来的子进程仍是普通进程，`ps` 可见其命令行与 PID；`gdb -p <pid>` 或 pwndbg 的 `attach <pid>` 直接挂到目标进程，无视 fork 关系，后续每个新连接再重新找 PID 即可。
- **让子进程停在可调试状态**：配合 exp 脚本在发送请求后暂停（pwntools `pause()`），保持连接不关闭，子进程阻塞在 `read`，此时 attach 不会因进程退出而失败。

## 触发条件

- 目标为 fork 型网络服务（每连接/每请求一个子进程），漏洞位于子进程处理逻辑。
- 分析环境有 `ps`/`pgrep` 且允许 ptrace attach（`kernel.yama.ptrace_scope` 为 0，或具有 CAP_SYS_PTRACE/root 权限）。
- exp/客户端能在触发请求后保持连接（不立即关闭），给 attach 留出时间窗口。

## 利用步骤

1. 启动服务与交互式 exp；发送一个会停在子进程漏洞前的请求（或先 `pause()`）。
2. 在另一个终端执行 `ps -ax | grep <程序名>`（或 `pgrep -af <程序名>`），找到新出现的子进程 PID。
3. 在 gdb/pwndbg 中 `attach <PID>`；必要时 `set follow-fork-mode` 不再需要。
4. 按需下断点（如 memcpy/strlen/返回地址处），`continue` 继续，再让 exp 发送后续 payload。
5. 每个新连接 fork 出的新子进程按同样方式重新 `ps` + `attach`。

## PoC

```python
# pwntools exp 中的调试辅助（原文用法）
import subprocess
from pwn import *

def debug():
    ps = subprocess.Popen(["ps", "-ax"], stdout=subprocess.PIPE)
    grep = subprocess.Popen(["grep", "attachment"], stdin=ps.stdout, stdout=subprocess.PIPE)
    ps.stdout.close()
    output = grep.communicate()[0]
    pid = int(output.decode().split()[14], 10)   # ps -ax 输出中 PID 所在列
    attach(pid)
    pause()

# 流程：p.send(first_request) -> debug() -> 在 gdb 中下断/继续 -> p.send(second_request)
```

```bash
# 等价的 shell 方式
pgrep -af attachment
gdb -p <pid>
# pwndbg: attach <pid>
```

## 变体与关联

- 变体：`grep` 不可用时用 `pgrep -f <关键字>`、`ps -ef`、`/proc/<pid>/comm` 遍历；PID 列位置随 `ps` 版本不同，建议用 `ps -o pid,cmd -ax` 或 `pgrep` 避免按空格切分。
- 变体：能接受断点抖动时可用 `set follow-fork-mode child` + `set detach-on-fork off` + `info inferiors/inferior N` 管理多 inferior。
- 变体：远程/容器环境用 gdbserver、或 `nsenter` 进入容器命名空间后 attach。
- 关联：[[code-analysis-dynamic-debugging-ptrace-multithread-attach-code-inject]]（attach 多线程进程）、[[binary-pwn-stack-fork-canary-bytewise-bruteforce]]（fork 服务 canary 逐字节爆破）、[[code-analysis-dynamic-debugging-qemu-user-system-ida-gdb-remote]]（远程 gdb 调试）。
- 边界：`ptrace_scope=1` 且非父进程时 attach 会被拒绝，需要 sudo 或调整内核参数；子进程生命周期极短（立即退出）时可能来不及 attach，需要让 exp 保持连接或在 fork 处拦截。

## 检测与防御

- 检测（调试视角）：`ps` 中出现与样本同名的多个进程；gdb 的 `attach` 事件；进程处于 `read` 阻塞时被挂接。
- 防御（运营视角）：生产环境可开启 `kernel.yama.ptrace_scope=1` 限制非父子 attach、使用 seccomp/YAMA 降低 ptrace 面；但调试方通常有同机权限，ptrace 限制只能提高门槛。
