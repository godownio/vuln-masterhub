---
id: web-generic-file-inclusion-proc-1-environ-env-flag-read
title: 任意文件读取时改读 /proc/1/environ：从容器 PID 1 环境变量中直接取 FLAG 与环境秘密
type: scenario
domain: web
path: web/generic/file-inclusion
technique: file-read-proc-environ-flag
tags:
- file-read
- proc
- environ
- linux
- container
- ctf
- credential-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1059
  verified_at: '2026-12-11T02:51:56+08:00'
  notes: 已对照原文与图07核对：ezzzz_pickle读取接口filename=/proc/1/environ直接回显FLAG=flag{...}、SECRET_key、SECRET_iv等环境变量；与Bottle TEMPLATE_PATH污染读environ卡sink不同，保留并列；CTF题无版本信息
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-proc-1-environ-env-flag-read/
draft: false
kb_aliases:
- /proc/1/environ 读 FLAG
- /proc/self/environ
- 环境变量 flag
- filename 任意文件读取
- 容器环境变量读取
- proc environ 泄露
---

## 一句话结论

当 Web 应用存在任意文件读取（如 filename/file 参数直接拼路径、下载或预览接口可传绝对路径）且目标运行在容器中时，不必寻找 flag 文件：请求 `/proc/1/environ` 就能读到容器 PID 1（entrypoint/init）启动时的全部环境变量，FLAG、SECRET_key、数据库口令等常以环境变量注入，会直接以 `KEY=value` 形式回显。

## 原理

- Linux 进程的环境变量在启动时由内核放在进程初始栈中，`/proc/<pid>/environ` 导出该进程启动时的环境块，条目以 NUL（`\0`）分隔；读取权限受 ptrace 访问检查约束（同用户或 root 可读）。
- 容器部署中平台常用环境变量传递配置与秘密：CTF 平台把 FLAG 作为环境变量交给容器，entrypoint 脚本再决定写文件或直接使用；因此 PID 1 的 environ 中往往就有 `FLAG=...`。
- 任意文件读取接口只要能接受绝对路径并读取 `/proc`，即可绕过“不知道 flag 文件名/路径”的问题；相比遍历目录找 flag，读 environ 一步到位，还能顺带泄露数据库、密钥等配置。
- 若 `/proc/1/environ` 不可读（PID 1 与 Web 进程用户不同），可改读 `/proc/self/environ`（Web 进程自身）或先读 `/proc/self/status` 取 PID 再读 `/proc/<pid>/environ`；environ 的 NUL 分隔在 HTTP 响应中可能显示为空格或丢失，直接在响应文本中搜索 `FLAG=`/`SECRET` 等键名即可。

## 触发条件

- 存在任意文件读取：参数直接拼进文件路径（下载、预览、读取、日志查看等），可传绝对路径或可穿越到 `/proc`，且未做 realpath 白名单限制。
- 目标为 Linux 容器或服务器，敏感值（FLAG/密钥/数据库口令）通过环境变量注入。
- Web 进程对目标 `/proc/<pid>/environ` 有读权限；容器内同用户/root 场景通常可读。

## 利用步骤

1. 确认任意读取：请求 `filename=/etc/passwd` 或 `/proc/self/cmdline`，确认绝对路径可用。
2. 请求 `filename=/proc/1/environ`，在响应中查找 `FLAG=`、`SECRET`、`PASSWORD`、`TOKEN` 等键值。
3. 若失败，依次尝试 `/proc/self/environ`、`/proc/1/cmdline`、`/proc/1/root/` 下的路径；也可读 `/proc/mounts`、`/proc/1/cwd` 辅助定位。
4. 若 environ 不可读，读容器 entrypoint 脚本（如 `/docker-entrypoint.sh`、`/entrypoint.sh`）了解 FLAG 被写入的文件名/位置，再按路径读取。
5. 用读到的凭据/FLAG 完成验证；必要时继续读取应用配置或数据库连接信息。

## PoC

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: session=<valid>

filename=/proc/1/environ
```

响应（节选，实际为 NUL 分隔的一行）：

```text
PATH=/usr/local/bin:/usr/local/sbin:... HOSTNAME=<id> FLAG=<flag> LANG=C.UTF-8 GPG_KEY=... SECRET_key=<secret> HOME=/root
```

只读 Web 进程自身时：

```text
filename=/proc/self/environ
```

## 变体与关联

- 变体：`/proc/self/environ`、`/proc/<web-pid>/environ`、`/proc/1/cmdline`（看启动参数）、`/proc/1/root/<path>`（从 PID 1 根视角读文件）。
- 变体：从 `/proc/self/fd/*` 读取已打开的文件句柄内容；从 `/proc/mounts` 找挂载的 flag 卷。
- 关联：任意文件读取下载 AWS 凭据、bash history/ssh key 等“目标选择”类卡片；PHP `/proc/self/fd` 读取卡；容器 entrypoint 脚本泄露卡。
- 边界：`/proc` 未挂载或 hidepid 限制、Web 进程与 PID 1 用户不同且无读权限、环境变量被清理时，本手法失效，需回到文件/目录搜索。

## 检测与防御

- 检测：文件读取接口的路径参数出现 `/proc/`、`environ`、`cmdline` 等；响应体出现 `KEY=value` 形式的环境变量块或异常的大量 NUL/空格分隔文本。
- 防御：文件读取按 base64/ID 映射，禁止用户直接传路径；用 `realpath` + 白名单目录校验，阻断 `/proc`、`/etc` 等系统路径。
- 加固：敏感秘密不放环境变量（或通过 secret 挂载文件并限制权限）；Web 进程以非 root 运行并与关键进程隔离；启用 hidepid。
- 响应：泄露后轮换对应密钥；审查接口日志中的 `/proc` 访问。
