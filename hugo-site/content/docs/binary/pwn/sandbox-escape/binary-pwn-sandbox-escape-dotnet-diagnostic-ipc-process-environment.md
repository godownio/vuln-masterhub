---
id: binary-pwn-sandbox-escape-dotnet-diagnostic-ipc-process-environment
title: .NET 诊断 IPC（DOTNET_IPC_V1）无认证读取宿主进程环境变量：/proc 被拒、自身环境被清空的沙箱仍经路径型套接字拿到 27 项变量元数据
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: dotnet-diagnostic-ipc-process-environment-read
tags:
- dotnet
- diagnostics
- ipc
- dotnet-ipc-v1
- unix-socket
- environment-variables
- information-disclosure
- linux
- process-environment
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:53:48+08:00'
  notes: 已对照原文与截图核对：DOTNET_IPC_V1 20 字节头、0x04/0x00 ProcessInfo 与 0x04/0x02 ProcessEnvironment、27 项环境变量元数据（仅打印变量名与长度）、ASPNETCORE_URLS 等宿主独有变量、三回合均 CONNECTED、拆 UID 后 EACCES、seccomp 禁 AF_UNIX 后 EPERM 均与原文一致；卡未写 affected_versions（原文 .NET 8 仅为实测环境）正确。未在本机复跑。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-dotnet-diagnostic-ipc-process-environment/
draft: false
kb_aliases:
- DOTNET_IPC_V1 无认证
- dotnet-diagnostic socket 读环境变量
- ProcessEnvironment 命令 0x04 0x02
- ProcessInfo 命令 0x04 0x00
- .NET 诊断套接字信息泄露
- 诊断 IPC 20 字节头
- 跨进程环境变量泄露
---

## 一句话结论

`.NET` 运行时在 Linux 上默认开启诊断服务：进程一启动就在 `$TMPDIR`（缺省 `/tmp`）建路径型套接字 `dotnet-diagnostic-<PID>-<jiffies>-socket`（`srw-------`，仅认同 UID 属主，无 Token/密码），协议为 `DOTNET_IPC_V1`，请求/响应头固定 20 字节 `<14sHBBH`（魔数 `DOTNET_IPC_V1\0`、总长、`command_set`、`command_id`、保留字 0）。向它发 `0x04/0x00`（`ProcessInfo`）可读目标进程命令行与架构，发 `0x04/0x02`（`ProcessEnvironment`）可读目标进程环境变量块（UTF-16LE）。对 Landlock ABI<9 沙箱内的进程而言，即使 `/proc/<pid>/environ` 被拒成 `EACCES`、子进程环境已在启动前被清空，经路径型套接字 `connect()` 仍能读出宿主 `.NET` 服务 27 项环境变量元数据（`ASPNETCORE_URLS`、`DEMO_DB_URL`、`DEMO_API_KEY`、`DEMO_SIGNING_SECRET` 等只属于宿主服务的变量名）——数据库连接串、API Key、签名密钥等配置由此跨沙箱泄露。

## 原理

- **端点与认证模型**：`ds-ipc-pal-socket.c` 的 `ipc_transport_get_default_name()` 把诊断套接字建在 `$TMPDIR`（未设则 `/tmp`）下，命名 `dotnet-diagnostic-<PID>-<jiffies>-socket`，权限 `0600`（`srw-------`）；应用层没有任何 Token 或口令，认证只靠"同 UID 属主的本机路径型套接字"。
- **协议头**（小端序，请求与响应同构）：

```c
struct IpcHeader {
    uint8_t  magic[14];    // "DOTNET_IPC_V1\0"
    uint16_t size;         // 报文总长 = 20 + payload 长度
    uint8_t  command_set;  // 命令集
    uint8_t  command_id;   // 命令编号
    uint16_t reserved;     // 固定 0x0000
};
```

- **只读命令实际产出的数据**：`0x04/0x00 ProcessInfo` 返回目标进程启动命令与架构；`0x04/0x02 ProcessEnvironment` 返回目标进程的完整环境变量块（UTF-16LE）。原文探测脚本为控制敏感度在输出中仅打印变量名与长度（标注 `names & lengths only`），共 27 项；其中 `ASPNETCORE_URLS` 不在沙箱子进程（启动前只保留 `PATH`/`HOME`/`LANG` 的干净环境）里，只能来自隔壁 `.NET` 服务，说明 `DEMO_DB_URL`、`DEMO_API_KEY`、`DEMO_SIGNING_SECRET` 等配置是跨进程读出的。
- **为什么跨得过沙箱**：环境变量是经 UNIX 域套接字按协议返回的，不经过沙箱内任何文件读取；Landlock ABI<9 的文件规则管不住对路径型套接字的 `connect()`（`unix_find_bsd()` 走 `kern_path()`+`inode_permission()`+`path_put()`，不产生 `struct file`，详见关联卡），`/proc` 拒绝规则无从触发。沙箱清空的是子进程自己的环境，与宿主进程的环境无关。
- **同一无认证套接字背后的控制面**（原文列表，本卡只用只读命令）：

| CommandSet | CommandId | 能力 | 安全影响 |
| --- | --- | --- | --- |
| `0x04` Process | `0x00` ProcessInfo / `0x02` ProcessEnvironment | 读命令行、架构、全量环境变量块（UTF-16LE） | 窃取数据库连接串、AK/SK、签名私钥等配置 |
| `0x04` Process | `0x03` SetEnvironmentVariable / `0x07` ApplyStartupHook | 改目标进程环境变量 / 注入托管启动钩子程序集 | 篡改运行时配置或加载受控代码 |
| `0x01` Dump | `0x01` CreateCoreDump | 触发目标进程堆内存转储到指定路径 | 从转储提取内存明文凭据 |
| `0x02` EventPipe | `0x02`–`0x07` CollectTracing | 开启实时事件追踪流 | 监听目标服务内部执行流 |
| `0x03` Profiler | `0x01` AttachProfiler | 指定 `profilerPath` 与 CLSID 动态加载原生 `.so` | 配合可写工作目录让无沙箱宿主进程加载 `.so` 完成逃逸 |

- **沙箱开启 ABI v6 抽象套接字 Scope 也无济于事**：Scope 只按 `is_abstract_socket()` 拦抽象命名空间，路径型套接字不在其内；`without_tmp` 模式下 `ls /tmp` 虽 `EACCES`，文件名可由 `<PID>`（容器里多为小整数）与 `<jiffies>`（启动时钟滴答，范围不大）预测/盲试，错路径 `connect()` 立即 `ENOENT`。

## 触发条件

- 宿主服务是默认诊断配置的 `.NET` 运行时（文中实测 `.NET 8`；关掉诊断口的对照实例不创建套接字），进程在 `$TMPDIR`/`/tmp` 建了路径型诊断套接字。
- 攻击者处于 Landlock ABI<9 沙箱（或任何能对路径型套接字发起 `connect()` 但读不到 `/proc` 的受限上下文），且与宿主进程同 UID（同容器同账号部署；同 UID 对 `srw-------` 有 DAC 权限）。
- 沙箱挂载视图里能看到共享 `/tmp`（有路径即可直连；列不出目录时靠可预测命名盲试）。
- 未被拆 UID、独立 `/tmp` 挂载命名空间、seccomp 禁 `AF_UNIX` 等手段阻断，Diagnostics 未被关闭。

## 利用步骤

1. 确认 ABI 与沙箱边界：`syscall(444, 0, 0, 1)` 返回 < 9；沙箱内读 `/proc/<pid>/environ`、`/srv/app/main.py` 为 `EACCES`。
2. 定位目标套接字：`ls /tmp` 可见时找 `dotnet-diagnostic-*-socket` 并用进程列表确认宿主 PID；列表被拦时按 `/tmp/dotnet-diagnostic-<pid>-<jiffies>-socket` 小范围盲试（`connect()` 对不存在路径瞬时 `ENOENT`）。
3. 组 `DOTNET_IPC_V1` 20 字节头：`struct.pack("<14sHBBH", b"DOTNET_IPC_V1\x00", 20, 0x04, 0x00, 0)`，`connect()` 后 `sendall(header)`，读 20 字节响应头与 `size-20` 字节负载 → 得到宿主进程启动命令与架构。
4. 同 socket 改发 `0x04/0x02`（`ProcessEnvironment`）→ 得到宿主进程环境变量块（脚本可只解析变量名与长度；`ASPNETCORE_URLS` 等宿主独有变量名即证明跨进程泄露）。
5. 对照验证：`with_tmp_ro`（`/tmp` 只读放行）、`without_tmp`（`/tmp` 移出白名单）、`with_abi6_scope`（抽象套接字被 `EPERM` 拦死）三回合下路径型套接字均 `CONNECTED` 并读回 27 项元数据；同 UID 拆分为独立低权限 UID 时变为 `EACCES`，seccomp 禁 `AF_UNIX` 时 `EPERM`。
6. 若还需代码执行，改发 `0x03/0x01 AttachProfiler`（见关联卡）。

## PoC

```python
import socket, struct

def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf

def dotnet_ipc_request(sock_path, cmd_set, cmd_id):
    header = struct.pack("<14sHBBH", b"DOTNET_IPC_V1\x00", 20, cmd_set, cmd_id, 0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(sock_path)                       # 路径型套接字，Landlock ABI<9 不拦
    s.sendall(header)
    resp_hdr = _recv_exact(s, 20)
    magic, size, r_set, r_id, _ = struct.unpack("<14sHBBH", resp_hdr)
    if magic != b"DOTNET_IPC_V1\x00":
        s.close(); raise ValueError(f"unexpected magic: {magic!r}")
    payload = _recv_exact(s, max(0, size - 20)) if size > 20 else b""
    return r_set, r_id, payload, s

# 宿主 PID 11、默认 .NET 8 服务，套接字 /tmp/dotnet-diagnostic-11-84871-socket
r_set, r_id, info, _ = dotnet_ipc_request(
    "/tmp/dotnet-diagnostic-11-84871-socket", 0x04, 0x00)   # ProcessInfo：命令行/架构
r_set, r_id, envb, s = dotnet_ipc_request(
    "/tmp/dotnet-diagnostic-11-84871-socket", 0x04, 0x02)   # ProcessEnvironment：UTF-16LE 环境块
s.close()
```

实测：`with_tmp_ro` / `without_tmp` / `with_abi6_scope` 三种沙箱模式下均 `CONNECTED`，读出 27 项环境变量元数据（脚本仅打印变量名与长度）；未在本机复跑。

## 变体与关联

- [[binary-pwn-sandbox-escape-landlock-abi8-pathname-unix-socket-blindspot]]：本卡利用的前置边界缺陷——Landlock ABI<9 文件规则不管路径型 UNIX 套接字 `connect()`，ABI v9 才新增 `security_unix_find()` 与 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`。
- [[binary-pwn-sandbox-escape-dotnet-attachprofiler-native-so-injection]]：同一条 socket 上的 `0x03/0x01 AttachProfiler` 升级链，让无沙箱宿主 `.NET` 进程 `dlopen()` 沙箱可写目录中的 `.so` 并执行，从"读配置"升级为"跨沙箱代码执行"。
- [[defense-hardening-landlock-sandbox-unix-socket-ipc-isolation]]：四类防御实测（`DOTNET_EnableDiagnostics=0` → `ENOENT`；独立 `/tmp` 挂载 → `ENOENT`；拆 UID → `EACCES`；seccomp-bpf 禁 `AF_UNIX` → `EPERM`）。
- 变体：`0x04/0x03 SetEnvironmentVariable`、`0x04/0x07 ApplyStartupHook`、`0x01/0x01 CreateCoreDump`、`0x02/0x02-0x07 CollectTracing` 同属该无认证控制面（原文列表，本卡未展开）。
- 同类暴露面：JVM `hsperfdata_<user>/<pid>` 与 `.java_pid<pid>`、`/tmp`/`/run` 下的 D-Bus、PHP-FPM、Gunicorn、Supervisord 套接字，在共享 `/tmp` + 同 UID 下同样可被路径型 `connect()` 触达。

## 检测与防御

- **关闭诊断口**：生产环境设 `DOTNET_EnableDiagnostics=0`（对照实例 PID 29 因此没有套接字，探测 `ENOENT`）；JVM 侧 `-XX:-UsePerfData -XX:+DisableAttachMechanism`。
- **隔离路径**：沙箱使用独立 `/tmp` 挂载命名空间（探测 `ENOENT`）；沙箱与宿主拆 UID（`srw-------` 属主校验 → `EACCES`）；seccomp-bpf 禁 `socket(AF_UNIX, ...)`（→ `EPERM`，需校验 `AUDIT_ARCH`）。
- **内核修复**：Linux 7.1+（ABI v9）并在沙箱规则集 `handled_access_fs` 显式加入 `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`（`1ULL << 16`），跨域 `connect()` 返回 `EACCES`。
- **检测**：只读巡检 `/tmp` 下 `dotnet-diagnostic-*-socket` 的属主与同 UID 暴露面、`hsperfdata_*`；对 `/proc/<pid>/environ` 的越权访问审计；监测沙箱进程对 `/tmp` 中套接字的异常 `connect()` 与 `DOTNET_IPC_V1` 协议特征（20 字节头 `magic` 可被 eBPF/审计规则匹配）。
