---
id: ctf-forensics-memory-process-block-credential-email-field-search
title: 内存镜像按进程内存块提取客户端登录凭据：邮箱正则定位 + accountname/password 字段搜索
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-process-block-credential-email-regex-field-search
tags:
- ctf
- forensics
- memory
- volatility
- pslist
- credential
- regex
- email
- winhex
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:35:45+08:00'
  notes: 已对照原文与 31-34 图核对 pslist 定位 steam 进程、邮箱正则命中 john@uuf.me、accountname/steamusername/password 字段命中 jock_you1/jock.2021 及 USERNAME 环境变量交叉；PoC 未实跑。
url: /docs/ctf/forensics/ctf-forensics-memory-process-block-credential-email-field-search/
draft: false
kb_aliases:
- 内存镜像提取 Steam 登录凭据
- 进程内存邮箱正则搜索
- accountname password 字段
- pslist 定位客户端进程
- 内存凭据取证
---

## 一句话结论

当目标机器上运行过游戏客户端、聊天工具等应用时，其登录账号/口令往往以明文残留在进程内存中：先用 Volatility `pslist` 确认客户端进程，再用邮箱正则在全镜像或该进程内存 dump 中定位注册邮箱，最后在命中偏移附近搜索 `accountname=`、`password=`、`steamusername`、`UserName=` 等字段，即可还原完整的登录凭据。

## 原理

- **客户端必须持有明文口令**：登录时客户端在本地把用户输入的口令组成请求体（如 `accountname=<user>&password=<pass>...`），在建立 TLS 之前明文存在于进程堆/栈/缓冲区；即使之后加密传输，原缓冲区通常不会立即清零，直到进程退出或被覆盖。
- **邮箱是高信号锚点**：注册邮箱长期保存在客户端配置/界面字符串中，格式固定、正则易匹配（`本地部分@域名.TLD`）；先找邮箱可快速锁定账号归属，再以命中偏移为中心向附近搜索口令字段。
- **字段名可预测**：Steam 等客户端登录请求使用固定表单字段（`accountname`、`password`）；Windows 进程环境块还包含 `USERNAME=<当前用户>`、`SESSIONNAME=Console` 等，可用来交叉确认系统登录用户。
- **为什么强调进程范围**：全镜像字符串搜索噪声大；`pslist` 给出目标进程与创建时间，能帮助判断哪个进程块值得优先搜索（例如存在多个同名进程时），并可与内存 dump 的进程边界对照。
- **局限**：应用若用 DPAPI/密钥库加密凭据、或登录后立即清零缓冲区，则搜不到明文；32 位客户端与 64 位系统上字符串可能是 UTF-16，需同时搜宽字符。

## 触发条件

- 已获得完整或较完整的 Windows 内存镜像（vmem/raw/dmp），Volatility2/3 可解析。
- 目标用户曾在镜像采集前运行过游戏客户端、聊天工具、邮件客户端等会持有明文凭据的应用。
- 凭据以明文或可逆形式驻留内存（未被 DPAPI 等保护、未被清零）。

## 利用步骤

1. 用 `pslist`（Vol2）或 `windows.pslist`（Vol3）列出进程，确认目标客户端进程（如 `steam.exe`）及其 PID/创建时间。
2. 在内存镜像中按邮箱正则搜索：WinHex 的「查找/正则」或在命令行用 `grep -aboE`；记录命中文件偏移与上下文。
3. 以邮箱命中为锚点，在前后若干 KB 内搜索关键词：`accountname`、`password`、`steamusername`、`UserName=`、`login`；也可在全镜像执行 `strings` 后 grep。
4. 命中形如 `accountname=<用户名>&password=<口令>&count=...` 的 HTTP 请求体即得到登录凭据；结合同一进程块中的环境变量字符串 `USERNAME=<用户>` 确认系统账户。
5. 若全镜像搜索太慢或噪声大，先用 `procdump`（Vol2）/`windows.memmap --dump`（Vol3）导出目标进程内存，再在 dump 内做正则搜索。
6. 将邮箱、用户名、口令、来源偏移与进程信息一并记录，作为证据固化。

## PoC

```bash
# 1) 找出客户端进程（Vol2 示例）
vol.py -f mem_secret-963a4663.vmem --profile=Win10x64_18362 pslist | grep -i steam

# 2) 按邮箱正则定位（-a 二进制、-b 输出字节偏移）
grep -aboE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' mem_secret-963a4663.vmem | head

# 3) 按登录字段搜索请求体与环境变量
strings -a -t x mem_secret-963a4663.vmem | grep -iE 'accountname=|steamusername|password=|USERNAME='
```

示例命中结果（片段，来自题中镜像）：

```text
https://mail.td/zh/mail/john@uuf.me
accountname=jock_you1&password=jock.2021&count=7&lt=0&creation_sessionid=...
```

即注册邮箱 `john@uuf.me`、登录用户名 `jock_you1`、口令 `jock.2021`。

## 变体与关联

- 变体：浏览器保存的口令通常由 DPAPI 加密，需先取 masterkey 解密（见 [[defense-forensics-chromium-artifact-offline-decrypt]] 一类卡片）；聊天工具的口令可能在配置文件或注册表中，内存只留会话 token。
- 关联：[[ctf-forensics-memory-cross-artifact-password-chain]]（内存中口令作为压缩包/KeePass 口令）、[[ctf-forensics-memdump-notepad-edit-control-plaintext]]（从控件内存恢复明文文本）、[[ctf-forensics-process-memory-dump-gimp-raw-image]]（进程内存 dump 的格式还原）。
- 边界：凭据可能被分页到 pagefile 而不在物理内存页；若应用使用硬件密钥/一次性 token，搜到的口令可能已失效；UTF-16 字符串需用宽字符搜索或 `strings -el`。

## 检测与防御

- 取证侧：内存镜像含明文口令，按敏感证据加密留存、限制访问；搜索时记录工具、正则与偏移，便于复现。
- 防御侧：避免在不可信主机上登录重要账号；使用密码管理器与多因素认证；客户端退出时清理敏感缓冲区；对内存转储/调试接口的访问做权限控制与审计。
