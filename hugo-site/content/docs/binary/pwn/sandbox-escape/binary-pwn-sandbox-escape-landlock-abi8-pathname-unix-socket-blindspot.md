---
id: binary-pwn-sandbox-escape-landlock-abi8-pathname-unix-socket-blindspot
title: Landlock ABI<9 路径型 UNIX 套接字盲区：connect() 不走文件钩子，文件与 /proc 全被拒的沙箱仍能连上宿主 /tmp 下的同 UID IPC 端点
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: landlock-abi8-pathname-unix-socket-connect-blindspot
tags:
- landlock
- lsm
- linux-kernel
- sandbox-escape
- unix-socket
- ipc
- pathname-socket
- connect
- abi-v9
cve: []
affected_versions: Landlock ABI v1–v8（Linux 5.13 至 7.0.x，最高 ABI v8；Linux 7.1 / ABI v9 起修复）
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:53:45+08:00'
  notes: 已对照原文与截图（ABI=8、with_tmp_ro/without_tmp/with_abi6_scope 三组输出、af_unix.c/task.c 源码、7.1/ABI v9 修复）核对：unix_find_bsd 走 kern_path+inode_permission+path_put、不走 vfs_open、ABI v6 Scope 只按 is_abstract_socket 放行非抽象、ABI v9 RESOLVE_UNIX(1ULL<<16) 需用户态显式 include 均与原文一致；affected_versions 依原文版本表（ABI v1–v8、Linux 5.13–7.0.x、7.1/ABI v9 修复）填写正确；无 CVE 号。未在本机复跑。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-landlock-abi8-pathname-unix-socket-blindspot/
draft: false
kb_aliases:
- Landlock 路径型 UNIX 套接字盲区
- Landlock connect 不拦
- unix_find_bsd 不走 security_file_open
- LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET 只拦抽象套接字
- LANDLOCK_ACCESS_FS_RESOLVE_UNIX
- Landlock ABI v8 绕过
- security_unix_stream_connect 跳过非抽象套接字
---

## 一句话结论

在 Landlock ABI v8 及更早（实测 Linux 7.0.14 aarch64、ABI=8；Linux 7.1 / ABI v9 才修复）上，`LANDLOCK_RULE_PATH_BENEATH` 文件规则管不住对**路径型 UNIX 域套接字**的 `connect()`：内核 `unix_find_bsd()` 用 `kern_path()` + `inode_permission()` 解析路径并立刻 `path_put()`，不构造 `struct file`、不走 `vfs_open()`/`security_file_open`，而 ABI v6 的 UNIX 套接字 Scope 只按 `is_abstract_socket()` 处理抽象命名空间。于是受限子进程即使读 `/srv/app`、`/proc` 全是 `EACCES`、连 `ls /tmp` 都被拒（`without_tmp` 模式），直接 `connect('/tmp/dotnet-diagnostic-<pid>-<jiffies>-socket')` 仍返回 `CONNECTED`，经无认证的 `.NET` 诊断口读出宿主服务 27 项环境变量元数据；这是后续 AttachProfiler `.so` 注入逃逸的前置边界缺陷。

## 原理

- **Landlock 是显式声明的白名单机制**：普通进程设 `PR_SET_NO_NEW_PRIVS` 后调 `landlock_create_ruleset`（444）、`landlock_add_rule`（445）、`landlock_restrict_self`（446），先声明规则集要接管哪些访问位，再对这些位加白名单；当前 ABI 或规则集掩码没覆盖到的通道，内核不会拦。`handled_access_fs` 必须按内核实际支持的 ABI 生成（多传高 ABI 位会 `EINVAL`，少传对应文件操作默认放行）。
- **连接路径型套接字与打开普通文件走两条路**：`unix_stream_connect()` 经 `unix_find_other()` 按地址首字节是否为 NUL 分支；路径型走 `unix_find_bsd(sunaddr, addr_len, type, flags)`，内部 `kern_path()` 解析路径、`inode_permission()` 做常规 DAC 校验（同 UID 对 `srw-------` 套接字直接放行），拿到绑定 `struct sock *sk` 后即 `path_put(&path)` 释放路径。全程没有 `struct file`，没有 `vfs_open()`，挂在 `security_file_open` 上的 Landlock 文件系统规则不触发。
- **第二道钩子拿不到路径且显式跳过非抽象套接字**：`unix_find_bsd()` 之后才触发 `security_unix_stream_connect(sock, other, newsk)`，参数只是 `struct sock *`，没有 `struct path` 可供 `LANDLOCK_RULE_PATH_BENEATH` 沿 dentry/vfsmount 回溯父目录；`security/landlock/task.c` 里 ABI v6 引入的 `hook_unix_stream_connect()`/`hook_unix_may_send()`（commit `21d52e295ad2`）只处理 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`，入口 `is_abstract_socket(other)` 判断首字节不是 `'\0'` 就直接 `return 0` 放行。
- **ABI 演进与断层**：

| 内核 | Landlock ABI | 新增能力 | 路径型 UNIX 套接字 `connect()` |
| --- | --- | --- | --- |
| Linux 5.13 | v1 | 文件系统访问控制（`LANDLOCK_ACCESS_FS_*`） | 不限（`connect()` 不走 open 钩子） |
| Linux 6.7 | v4 | TCP 端口级 `BIND_TCP`/`CONNECT_TCP` | 不限（仅覆盖 TCP） |
| Linux 6.12 | v6 | Scope：`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`、`LANDLOCK_SCOPE_SIGNAL` | 不限（只覆盖 `@name` 抽象套接字） |
| Linux 7.0.x | v8（实测） | 延续 v6–v8 规则扩展 | 仍存在盲区 |
| Linux 7.1+ | v9 | `security_unix_find()` 钩子 + `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`） | 受管 |

- **Linux 7.1（ABI v9）修复**：`unix_find_bsd()` 在 `path_put(&path)` 之前插入 `security_unix_find(&path, sk, flags)`，返回错误即 `sock_put` 终止；`security/landlock/fs.c` 的 `hook_unix_find()` 新增 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`）：服务端套接字与本进程同域或其子域时直接放行，跨域连接才沿 `&path` 校验白名单，拒绝返回 `-EACCES`（覆盖 `connect(2)` 与带目标地址的 `sendmsg(2)`）。**只升内核不自动生效**：沙箱用户态调 `landlock_create_ruleset()` 时必须把该位显式加进 `handled_access_fs`，否则内核仍按旧 ABI 放行。
- **为什么「看不到 /tmp」也连得上**：`without_tmp` 模式只把 `/tmp` 移出 Landlock 白名单，`ls /tmp` 变成 `EACCES`，但 `connect()` 的路径查找不受 Landlock 约束，直接 `connect('/tmp/dotnet-diagnostic-11-84871-socket')` 依然 `CONNECTED`。路径型套接字命名可预测：`.NET` 默认 `dotnet-diagnostic-<PID>-<start_time jiffies>-socket`，PID 在容器里通常是小整数、jiffies 范围有限，错路径 `connect()` 立即 `ENOENT` 无延迟，可本地盲试。
- **同类暴露面**：共享 `/tmp` + 同 UID 的本地控制口都落在同一盲区里——`.NET` 诊断口、JVM `hsperfdata_<user>/<pid>` 与 `.java_pid<pid>`、`/tmp` 或 `/run` 下的 D-Bus、PHP-FPM、Gunicorn、Supervisord 套接字等。

## 触发条件

- 内核 Landlock ABI < 9（ABI v1–v8；实测 Linux 7.0.14 aarch64，`capability,landlock,yama,bpf` 激活，ABI=8），沙箱用 Landlock 文件规则限制 `/tmp`、`/proc`、业务源码等。
- 受限进程与目标本地服务同 UID（同容器同账号的典型部署，实测 uid=10001），或目标套接字对受限 UID 有 DAC 访问权；套接字位于受限进程可达路径（共享 `/tmp`、`/run` 等）。
- 目标服务本地 IPC 无应用层认证（`.NET` 诊断口默认 `srw-------`，只认同 UID 属主）。
- 沙箱开启 ABI v6 抽象套接字 Scope 也不影响路径型套接字；未被 seccomp 禁掉 `socket(AF_UNIX, ...)`、未拆 UID、未隔离 `/tmp` 挂载。

## 利用步骤

1. 查 Landlock ABI：`ctypes` 调 `syscall(444, 0, 0, 1)`（`LANDLOCK_CREATE_RULESET_VERSION`），返回 < 9 即存在盲区（实测返回 8）。
2. 确认沙箱边界：沙箱内直读 `/srv/app/main.py`、`/proc/<host_pid>/environ` 均为 `PermissionError (errno=13)`；`ls /tmp` 在 `with_tmp_ro` 下可看到 `/tmp/dotnet-diagnostic-11-84871-socket`（`srw-------`，属主同 UID），在 `without_tmp` 下被拒但仍可直连。
3. 直接 `connect()` 目标路径型套接字（无需先列出 `/tmp`；路径被拦时按 `<pid>-<jiffies>` 小范围盲试，错路径瞬时 `ENOENT`）。
4. 连上后按 `DOTNET_IPC_V1` 协议发 20 字节请求头：`0x04/0x00`（`ProcessInfo`）读宿主进程命令行与架构，`0x04/0x02`（`ProcessEnvironment`）读宿主环境变量（详见关联卡）。
5. 对照三回合验证机制：
   - `with_tmp_ro`：`/tmp` 只读放行，`/proc`、`/srv` 拒绝 → 路径型套接字 `CONNECTED`，读出 27 项环境变量元数据；
   - `without_tmp`：`/tmp` 移出白名单，`ls /tmp` 与 `/proc` 均 `EACCES` → 路径型套接字仍 `CONNECTED`；
   - `with_abi6_scope`：打开 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` → 抽象套接字 `@landlock_demo_abstract_sock` 被拦成 `EPERM`，路径型套接字仍 `CONNECTED`。
6. 若宿主为默认 `.NET` 服务且沙箱工作目录可写，接着发 `AttachProfiler`（`0x03/0x01`）加载 `.so` 完成跨沙箱代码执行（见关联卡）。

## PoC

```python
import ctypes, errno, socket, struct

libc = ctypes.CDLL(None, use_errno=True)
abi = libc.syscall(444, 0, 0, 1)          # LANDLOCK_CREATE_RULESET_VERSION
print("Landlock ABI:", abi)               # 实测 8（Linux 7.0.14 aarch64）；< 9 即存在路径型套接字盲区

def dotnet_ipc_request(sock_path, cmd_set, cmd_id):
    hdr = struct.pack("<14sHBBH", b"DOTNET_IPC_V1\x00", 20, cmd_set, cmd_id, 0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(sock_path)                  # /tmp 不在 Landlock 白名单时依然成功（connect 不走文件钩子）
    s.sendall(hdr)
    magic, size, r_set, r_id, _ = struct.unpack("<14sHBBH", s.recv(20))
    payload = s.recv(max(0, size - 20))
    return r_set, r_id, payload           # 0x04/0x00 ProcessInfo；0x04/0x02 ProcessEnvironment

# 在 Landlock with_tmp_ro / without_tmp / with_abi6_scope 子进程内调用均返回 CONNECTED 并带回宿主环境信息
```

对照结果（实测）：抽象套接字 `@landlock_demo_abstract_sock` 在 `with_abi6_scope` 下 `connect()` 返回 `PermissionError (EPERM)`，路径型 `/tmp/dotnet-diagnostic-11-84871-socket` 返回 `CONNECTED`。本卡未在本机复跑（引用原文实验）。

## 变体与关联

- [[binary-pwn-sandbox-escape-dotnet-diagnostic-ipc-process-environment]]：经本盲区连上路径型套接字后，用 `DOTNET_IPC_V1` 的 `ProcessInfo`/`ProcessEnvironment` 无认证读宿主环境变量。
- [[binary-pwn-sandbox-escape-dotnet-attachprofiler-native-so-injection]]：同一路径型套接字上的 `AttachProfiler`（`0x03/0x01`）让无沙箱宿主进程 `dlopen()` 沙箱可写目录里的 `.so`，在宿主地址空间执行代码，完成完整沙箱逃逸。
- [[defense-hardening-landlock-sandbox-unix-socket-ipc-isolation]]：四种防御的单变量实测（关诊断口 / 独立 `/tmp` 挂载 / 拆 UID / seccomp-bpf 禁 `AF_UNIX`）与 ABI v9 启用要点。
- 变体：抽象命名空间套接字（`@name`）由 ABI v6 Scope 拦截返回 `EPERM`，但单拆 UID 不拦抽象套接字（无 inode 属主），需配合 Scope 或独立 Network Namespace；`sendmsg(2)` 带目标地址的发送同属 v9 `RESOLVE_UNIX` 覆盖面。
- 边界：拆 UID 后路径型套接字被 DAC 拦成 `EACCES`；seccomp-bpf 禁 `AF_UNIX` 后 `socket()` 即 `EPERM`；关闭运行时诊断口或独立 `/tmp` 挂载后 `connect()` 得到 `ENOENT`。开启 `Seccomp: 2` 只表示装了过滤器，不等于禁了 `AF_UNIX`；非 Landlock 型沙箱（chroot / 纯 namespace）不存在这条 Landlock 专属盲区。

## 检测与防御

- **升级到 ABI v9（Linux 7.1+）并改用户态规则集**：在 `handled_access_fs` 中加入 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`）；仅升级内核、规则集不 include 该位仍放行。
- **不依赖内核修复时的组合加固**：宿主运行时关闭本地诊断口（`.NET` 用 `DOTNET_EnableDiagnostics=0`，JVM 用 `-XX:-UsePerfData -XX:+DisableAttachMechanism`）；沙箱使用独立 `/tmp` 挂载命名空间；沙箱与主服务拆 UID；seccomp-bpf 拦截 `socket(AF_UNIX, ...)`（返回 `EPERM`，务必校验 `AUDIT_ARCH`，非预期架构应 `SECCOMP_RET_KILL_PROCESS`，防 x86_64 上 `int 0x80`/32 位兼容号绕过）。
- **只读巡检**：`syscall(444, 0, 0, 1)` 判 ABI<9；`/sys/kernel/security/lsm` 看 Landlock 是否激活；`/tmp` 下 lstat `dotnet-diagnostic-*-socket`、`hsperfdata_*` 与属主是否同 UID；`/proc/self/status` 的 `Seccomp`/`NoNewPrivs`；并实际尝试 `socket(AF_UNIX, SOCK_STREAM)` 是否被 `EPERM` 拒绝。
- **检测信号**：ABI<9 的同 UID 共享 `/tmp` 主机/容器；沙箱子进程对路径型套接字的异常 `connect()`；宿主 `.NET` 进程内存出现来自可写目录的 `.so`（`/proc/<pid>/maps`）。
