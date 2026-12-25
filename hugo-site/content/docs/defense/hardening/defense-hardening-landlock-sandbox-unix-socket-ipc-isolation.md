---
id: defense-hardening-landlock-sandbox-unix-socket-ipc-isolation
title: Landlock 沙箱本地 UNIX 套接字 IPC 收敛：关诊断口、独立 /tmp 挂载、拆 UID、seccomp-bpf 禁 AF_UNIX，附 ABI v9 启用与 AUDIT_ARCH 校验要点
type: scenario
domain: defense
path: defense/hardening
technique: landlock-unix-socket-ipc-sandbox-hardening
tags:
- hardening
- landlock
- seccomp
- seccomp-bpf
- unix-socket
- af-unix
- mount-namespace
- uid-isolation
- dotnet-diagnostics
- linux
- sandbox
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:53:53+08:00'
  notes: 已对照原文第 5-7 节与截图核对：四种单变量防御实测结果（关诊断口 ENOENT、独立 /tmp 挂载 ENOENT、拆 UID EACCES 且抽象套接字 CONNECTED reply=PONG:PING、seccomp 禁 AF_UNIX 均 EPERM，四组无 escape_proof.txt）、seccomp 过滤器结构、AUDIT_ARCH 校验与 int 0x80/32 位兼容号绕过、Seccomp:2 不等于拦 AF_UNIX、ABI v9 需显式 include RESOLVE_UNIX、只读巡检四项发现（两项 HIGH/两项 MEDIUM）均与原文一致。
url: /docs/defense/hardening/defense-hardening-landlock-sandbox-unix-socket-ipc-isolation/
draft: false
kb_aliases:
- Landlock 沙箱 IPC 加固
- 关闭 .NET 诊断口 DOTNET_EnableDiagnostics
- 独立 /tmp 挂载命名空间 沙箱
- 拆分 UID 拦路径型套接字
- seccomp-bpf 禁 AF_UNIX
- AUDIT_ARCH 校验 seccomp
- LANDLOCK_ACCESS_FS_RESOLVE_UNIX 启用
- Seccomp 2 不代表拦了 AF_UNIX
---

## 一句话结论

在 Landlock ABI<9（Linux 7.0.x 及更早）上堵住"受限沙箱经路径型 UNIX 域套接字连到同 UID 宿主 IPC"的沙箱逃逸链，需组合而非单点：`DOTNET_EnableDiagnostics=0` 让宿主不建诊断套接字（`ENOENT`）；独立 `/tmp` 挂载命名空间把宿主套接字移出沙箱视图（`ENOENT`）；沙箱与宿主拆 UID 靠内核 DAC 属主（`srw-------`）拦成 `EACCES`（但抽象命名空间套接字仍 `CONNECTED`，须配合 ABI v6 Scope 或独立 Network Namespace）；seccomp-bpf 在 `socket(AF_UNIX, ...)` 入口返回 `EPERM`（路径型、抽象型都拦），但过滤器必须校验 `seccomp_data.arch` 并对非预期架构 `SECCOMP_RET_KILL_PROCESS`，否则 x86_64 上可用 `int 0x80` 走 32 位兼容层绕过；`/proc/self/status` 的 `Seccomp: 2` 只表示装了过滤器，不代表拦住了 `AF_UNIX`。升级到 Linux 7.1（ABI v9）后还须在 `landlock_create_ruleset` 的 `handled_access_fs` 显式加入 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`）才生效。

## 原理

- **四种单变量防御的截断位置（文中同一容器实测，每组前先删 `/tmp/job_work/escape_proof.txt`，四组均未生成 proof）**：

| 防御手段 | 核心配置 | 截断位置 | 路径型套接字 & AttachProfiler | 抽象套接字 `@name` | 备注 |
| --- | --- | --- | --- | --- | --- |
| 关闭运行时诊断口 | `DOTNET_EnableDiagnostics=0`（JVM 对应 `-XX:-UsePerfData`） | 运行时自身不建端点 | `BLOCKED (ENOENT)`，无 proof | 不涉及 | 无本地诊断需求直接关 |
| 隔离 `/tmp` 挂载 | 独立 `/tmp`（`PrivateTmp=yes` / Mount Namespace） | VFS 挂载视图 | `BLOCKED (ENOENT)`，无 proof | 不阻断（需 Net NS） | 消除共享 `/tmp` 下所有路径型套接字与共享文件 |
| 拆分独立 UID | 沙箱与主服务分属不同 UID（10002 vs 10001） | 内核 DAC inode 属主 | `BLOCKED (EACCES)`，无 proof | **不阻断**（`CONNECTED`） | 必选基线，须配合 Scope 或 Net NS |
| `seccomp-bpf` 禁 `AF_UNIX` | cBPF 在 `socket()` 入口拦截 | 系统调用入口 | `BLOCKED (EPERM)`，无 proof | `BLOCKED (EPERM)` | 纯代码执行沙箱兜底隔离 |

- **为什么各层管的范围不同**：路径型 UNIX 套接字在 `/tmp` 下是有 inode 属主的文件（`srw-------`），拆 UID 后 `connect()` 的 `inode_permission()` 直接 `EACCES`；抽象套接字 `@name` 挂在网络命名空间、无 inode 属主，拆 UID 拦不住，只能靠 ABI v6 的 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`（跨域 `EPERM`）或独立 Network Namespace；`seccomp-bpf` 在 `socket(AF_UNIX, ...)` 创建阶段统一 `EPERM`，对两种套接字都生效。Landlock 文件规则（ABI<9）对路径型 `connect()` 无效，不能作为防线。
- **seccomp-bpf 过滤器结构（文中 x86_64/aarch64 双架构适配）**：① 取 `seccomp_data.arch`（offset 4）比对 `AUDIT_ARCH_X86_64`（`0xC000003E`）或 `AUDIT_ARCH_AARCH64`（`0xC00000B7`）；② 取 `nr`（offset 0）比对 `SYS_socket`（x86_64=41，aarch64=198）；③ 取 `args[0]`（offset 16）比对 `AF_UNIX`（1）；④ 命中返回 `SECCOMP_RET_ERRNO | EPERM`，否则 `SECCOMP_RET_ALLOW`。
- **为什么必须校验 `AUDIT_ARCH` 且不能用"放行"兜底**：演示脚本在架构不匹配时返回 `ALLOW`；生产策略必须改为 `SECCOMP_RET_KILL_PROCESS`。否则 x86_64 宿主开 `CONFIG_IA32_EMULATION=y` 时，进程可经 `int 0x80` 走 32 位兼容层的 `SYS_socketcall`（102）或 32 位 `SYS_socket`（359），绕过只盯 `SYS_socket=41` 的规则。
- **装入顺序与 Landlock 参数**：非特权进程先 `set_no_new_privs()` 再 `landlock_restrict_self()`；`handled_access_fs` 按内核实际 ABI 动态生成（多传高 ABI 位 `EINVAL`，少传对应操作默认放行）；`ruleset_fd` 在 `finally` 中关闭避免泄漏进子进程；`with_seccomp` 的过滤在 `landlock_restrict_self()` 之后安装（先收紧文件系统边界再拦 `AF_UNIX`）。
- **ABI v9（Linux 7.1+）**：新增 `security_unix_find()` 钩子与 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`），跨域路径型 `connect()`/带地址 `sendmsg()` 拒绝为 `EACCES`；但 Landlock 向后兼容——只升内核不够，用户态规则集的 `handled_access_fs` 必须显式 include 该位，否则仍按旧 ABI 放行。
- **只读巡检（`landlock_ipc_audit.py` 思路）**：`syscall(444, 0, 0, 1)` 查 ABI（`< 9` 标 HIGH）；读 `/sys/kernel/security/lsm` 确认 `landlock` 已激活；读 `/proc/self/status` 的 `Uid/NoNewPrivs/Seccomp/Seccomp_filters`；`glob` + `lstat` 盘点 `/tmp/dotnet-diagnostic-*-socket`（`srw-------`、同 UID）与 `/tmp/hsperfdata_*` 文件；实际尝试 `socket(AF_UNIX, SOCK_STREAM)` 是否 `EPERM`（`Seccomp: 2` 并不等于被拦）。仅查元数据，不发起业务连接。
- **其他同类暴露面**：JVM `hsperfdata_<user>/<pid>`、`/tmp/.java_pid<pid>`（`-XX:-UsePerfData -XX:+DisableAttachMechanism`）；`/tmp` 或 `/run` 下的 D-Bus、PHP-FPM、Gunicorn、Supervisord 套接字（独立 `/run` 与 `/tmp` 挂载 + 拆 UID）。

## 触发条件

- 防守方以 Landlock 做应用级沙箱（AI Agent 代码执行器、插件运行时、在线脚本沙箱），沙箱与主服务共享 `/tmp`、同 UID；或要审计存量 Linux 主机/容器的同类暴露。
- 内核 Landlock ABI < 9（Linux 5.13–7.0.x）且无法立即升级到带 `RESOLVE_UNIX` 的 7.1+，或已升级但用户态规则集尚未 include `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`。
- 宿主运行默认开启本地诊断/管理口的运行时或守护进程（`.NET`、JVM 等）。

## 利用步骤

1. **盘点**：`syscall(444, 0, 0, 1)` 取 ABI；读 LSM 列表、`/proc/self/status`；`lstat` `/tmp` 下 `dotnet-diagnostic-*-socket` 与 `hsperfdata_*` 的属主/权限/是否同 UID；实测 `socket(AF_UNIX, SOCK_STREAM)` 是否 `EPERM`。
2. **关闭不需要的运行时诊断口**：`.NET` 设 `DOTNET_EnableDiagnostics=0`；JVM 加 `-XX:-UsePerfData -XX:+DisableAttachMechanism`。
3. **隔离 `/tmp`**：给沙箱进程独立挂载命名空间/私有 tmpfs，只暴露专用可写工作目录（不要把宿主 `/tmp` 整棵共享进去）；`/run` 同理。
4. **拆 UID**：沙箱用独立低权限账号（如 uid 10002），宿主服务 uid 10001；若要覆盖抽象套接字，补 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` 或独立 Network Namespace。
5. **seccomp-bpf 兜底**：在 `landlock_restrict_self()` 之后安装过滤器，禁 `socket(AF_UNIX, ...)` 返回 `EPERM`；开头校验 `AUDIT_ARCH`，非预期架构直接 `SECCOMP_RET_KILL_PROCESS`；回归验证 `int 0x80`/32 位兼容号无法绕过。
6. **内核 ABI v9 启用**：升级 Linux 7.1+ 后在规则集 `handled_access_fs` 加 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`），否则该修复不生效。
7. **回归**：按上表逐项跑 AttachProfiler 逃逸链，确认均为 `ENOENT`/`EACCES`/`EPERM` 且工作目录无 `escape_proof.txt`。

## PoC

```python
import ctypes, errno, socket, struct

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
abi = libc.syscall(444, 0, 0, 1)          # LANDLOCK_CREATE_RULESET_VERSION；< 9 标 HIGH
print("Landlock ABI:", abi)

# seccomp-bpf 过滤器核心（cBPF；x86_64: AUDIT_ARCH=0xC000003E, SYS_socket=41
# aarch64: AUDIT_ARCH=0xC00000B7, SYS_socket=198）
BPF_LD, BPF_W, BPF_ABS = 0x20, 0x00, 0x20
BPF_JMP, BPF_JEQ, BPF_K = 0x05, 0x10, 0x00
BPF_RET = 0x06
SECCOMP_RET_ALLOW = 0x7fff0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
prog = [
    (BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),                    # seccomp_data.arch
    (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xC000003E),          # 示例：仅匹配 x86_64
    (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS),      # 生产：非预期架构直接杀进程（演示版此处是 ALLOW）
    (BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),                    # syscall nr
    (BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 41),                  # SYS_socket
    (BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),                   # args[0] domain
    (BPF_JMP | BPF_JEQ | BPF_K, 0, 1, socket.AF_UNIX),
    (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM),
    (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
]

# 巡检：实际尝试创建 AF_UNIX 套接字；只看到 /proc/self/status 的 Seccomp: 2 不够
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.close()
    af_unix_creatable = True
except OSError as e:
    af_unix_creatable = False
    print("AF_UNIX blocked:", errno.errorcode.get(e.errno))
```

文中实测：`DOTNET_EnableDiagnostics=0` 目标与 `/tmp/isolated_tmp` 目标均 `FileNotFoundError (ENOENT)`；切到 uid 10002 后为 `PermissionError (EACCES)` 且抽象套接字仍 `CONNECTED reply=PONG:PING`；`with_seccomp` 模式抽象与路径型均 `PermissionError (EPERM)`，四组均无 `escape_proof.txt`。本机未复跑。

## 变体与关联

- [[binary-pwn-sandbox-escape-landlock-abi8-pathname-unix-socket-blindspot]]：被加固的根因——Landlock ABI<9 不管路径型 UNIX 套接字 `connect()`。
- [[binary-pwn-sandbox-escape-dotnet-diagnostic-ipc-process-environment]]：经该盲区无认证读宿主环境变量。
- [[binary-pwn-sandbox-escape-dotnet-attachprofiler-native-so-injection]]：经该盲区 AttachProfiler 加载 `.so` 的完整逃逸链。
- 组合建议：拆 UID + 独立 `/tmp` 挂载 + seccomp 禁 `AF_UNIX` 三项可覆盖路径型与抽象型；只做其中一项都有缺口（拆 UID 不拦抽象套接字；独立 `/tmp` 不拦抽象套接字；关闭诊断口只堵 `.NET`，不堵 JVM/守护进程）。
- 变体：SELinux/AppArmor 对 `unix_stream_socket connectto` 的约束、独立 Network Namespace 隔离抽象套接字；`-XX:+DisableAttachMechanism` 等运行时开关属同类最小化。

## 检测与防御

- **检测**：巡检输出 `LANDLOCK_ABI_LT_9`（HIGH）、`SAME_UID_DOTNET_DIAG_SOCKET`（HIGH，同 UID 诊断套接字）、`SAME_UID_JVM_HSPERFDATA`（MEDIUM）、`AF_UNIX_UNRESTRICTED`（MEDIUM，当前上下文可建 `AF_UNIX` 套接字）；主机/容器启动时跑一次，存量镜像批量扫。
- **防御**：上表四种手段按缺口组合；内核升级到 7.1+ 并让沙箱规则集 include `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`；seccomp 过滤器必须校验 `AUDIT_ARCH`，生产用 `SECCOMP_RET_KILL_PROCESS` 处理不匹配架构。
- **误区提醒**：`/proc/self/status` 显示 `Seccomp: 2` 仅说明挂有 seccomp filter（如仅过滤 `ptrace`/`mount`），不代表 `AF_UNIX` 已被禁；以实际 `socket(AF_UNIX)` 结果为准。Landlock ABI<9 的 `LANDLOCK_RULE_PATH_BENEATH` 也不能替代对 `connect()` 的防护。
