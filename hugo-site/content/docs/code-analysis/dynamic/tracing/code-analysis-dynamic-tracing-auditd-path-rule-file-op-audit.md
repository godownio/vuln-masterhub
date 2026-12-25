---
id: code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit
title: 动态代码审计的文件操作观测：auditctl 配 PATH/SYSCALL 排除规则、execve key 与 pid 过滤，对 web api 发目录跳转畸形数据，从 audit.log 的 PATH 记录 name 字段看任意文件读/写/创建/删除
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: auditd-path-rule-file-op-audit
tags:
- code-analysis
- dynamic-analysis
- tracing
- auditd
- linux
- auditing
- file-operations
- path-traversal
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:40:42+08:00'
  notes: 已对照原文核对：三条 auditctl 规则（exclude msgtype!=PATH/SYSCALL、execve key、pid 过滤，img 08 auditctl -l 与原文顺序一致）、发目录跳转畸形数据、tail -f audit.log | grep PATH 看 name 字段（img 09/10 的 ../boot.ini name type=UNKNOWN 与 CREATE/DELETE）均与原文一致；未复现
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit/
draft: false
kb_aliases:
- auditctl 监控文件操作
- auditd PATH 记录
- auditd 动态代码审计
- auditctl exclude msgtype
- auditd 找任意文件读取
- hhighlighter 高亮日志
- audit.log name 字段
---

## 一句话结论

不改业务代码获取 Python Web 的文件读写行为：用 auditctl 配三条规则（`-a exclude,always -F msgtype!=PATH -F msgtype!=SYSCALL` 只留文件路径/系统调用记录、`-a always,exit -F arch=b64 -S execve -k rule01_exec_command` 记所有命令执行、`-a always,exit -S all -F pid=<pid>` 限定目标进程），再给 web api 发含目录跳转的畸形数据（`../../../../boot.ini`、`/etc/passwd` 等），`tail -f /var/log/audit/audit.log | grep PATH` 看 PATH 记录的 `name=` 字段（出现 `../` 形态、name type=UNKNOWN 即越权访问），即可快速发现任意文件上传/创建/读取/删除。

## 原理

- **auditd** 是 Linux 审计系统中用户空间组件，可记录文件、进程等操作；CentOS 默认安装，Ubuntu `apt-get install auditd`。
- **三条规则（img 08 的 `sudo auditctl -l` 输出）**：
  - `-a always,exclude -F msgtype!=PATH -F msgtype!=SYSCALL`：原文注释「记录文件操作」——用排除型规则只保留 PATH 与 SYSCALL 两类记录，压掉大量噪声；
  - `-a always,exit -F arch=b64 -S execve -F key=rule01_exec_command`：记录所有 64 位 execve（shell 命令执行）；
  - `-a always,exit -S all -F pid=<mypid>`：只盯指定进程（Web 进程）的全部系统调用。
- **从 PATH 记录判定漏洞（img 09/10）**：向 web api 发带目录跳转的畸形数据后，audit 日志 PATH 记录里出现 `name="../../../../../../../../boot.ini"`、`name="../../../../../../../../etc/...` 或 `name="../.ssh/../.ssh/hosts"` 这类含 `../` 的路径（`name type=UNKNOWN` 表示路径不存在/未解析，`name type=NORMAL` 为真实文件如 `/etc/localtime`），即说明输入进了文件操作且可越权跳转；配合日志里的 `CREATE`/`DELETE` 等事件可确认创建/删除。
- **日志查看**：auditd 日志量大，用 `grep PATH` 过滤 + 高亮工具 hhighlighter 高亮 `name` 字段来看（img 10）。
- **能发现**：任意文件上传、任意文件创建、任意文件读取、任意文件删除。
- **为什么成立**：Python 的 open/os 调用最终落到内核 syscall，auditd 在 syscall 层记录不受语言/框架限制；畸形数据里的 `../` 若原样进到文件路径，PATH 记录里就会留下带 `../` 的 name。

## 触发条件

- Linux 主机，有 root/sudo 可执行 auditctl（CAP_AUDIT_CONTROL）；
- 目标 Python Web 在本机运行（可获取其 pid 或用 pid 过滤）；
- 需要发畸形数据（目录跳转）与观察 audit 日志的权限。

## 利用步骤

1. 安装/确认 auditd（Ubuntu `apt-get install auditd`；CentOS 默认自带）。
2. 配规则：
   ```
   sudo auditctl -a exclude,always -F msgtype!=PATH -F msgtype!=SYSCALL
   sudo auditctl -a always,exit -F arch=b64 -S execve -k rule01_exec_command
   sudo auditctl -a always,exit -S all -F pid=$mypid
   ```
3. `sudo auditctl -l` 确认规则已生效（img 08）。
4. 向 web api 发含目录跳转的畸形数据（`../../../../boot.ini`、`../../../etc/passwd`、`..\..\..\boot.ini` 等）。
5. `sudo tail -f /var/log/audit/audit.log | grep PATH`（可用 hhighlighter 高亮 name）查看 name 字段：出现 `../` 或 `/etc/...` 即命中越权访问；配合 CREATE/DELETE 判断写/删。
6. 扩大 payload（见关联的 fuzz 卡）批量扫，按 name 异常筛出漏洞。

## PoC

无 PoC（原文为命令与日志截图）。原文给出的规则与查看命令：

```bash
# Ubuntu 安装
apt-get install auditd

# 规则
sudo auditctl -a exclude,always -F msgtype!=PATH -F msgtype!=SYSCALL
sudo auditctl -a always,exit -F arch=b64 -S execve -k rule01_exec_command
sudo auditctl -a always,exit -F pid=$mypid
sudo auditctl -l

# 查看
sudo tail -f /var/log/audit/audit.log | grep PATH
```

```text
# auditd PATH 记录节选（img 09）
type=PATH msg=audit(...): item=0 name="../../../../../../../../boot.ini" name type=UNKNOWN
type=PATH msg=audit(...): item=0 name="/etc/localtime" name type=NORMAL
type=PATH msg=audit(...): item=0 name="../.ssh/../.ssh/hosts" ...
```

## 变体与关联

- 同文其他动态审计观测手段：[[code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log]]、[[code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery]]、[[code-analysis-vuln-discovery-http-blind-dns-probe-ssrf-xxe-cmdi]]、[[code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit]]。
- 库内 auditd 相关卡：[[defense-detection-auditd-execve-cwd-webdir-command-execution]]（检测侧用 auditd execve 规则发现命令执行）。
- 变体：用 `-w <文件路径> -p rwxa` 盯具体文件、用 `-F key=xxx` 给规则打标签后 `ausearch -k` 过滤；也可用 strace -f -e trace=file 附加进程看 open/openat；eBPF（execsnoop/fileless）替代。
- 边界：本文只用 `grep PATH` 粗看；auditd 规则在重启后失效（需写 /etc/audit/rules.d/ 持久化）；容器/namespace 内进程需确认 audit 规则作用域。

## 检测与防御

- 检测：auditctl 规则被非授权添加/删除（audit 自身日志、sudo 日志）；web 访问日志出现 `../`、`..\` 等目录跳转特征；audit.log 中 name 含 `../` 的 PATH 记录。
- 防御：限制 sudo/auditctl 权限（仅审计管理员）；及时修复路径穿越与任意文件读；对文件操作做白名单（chroot/最小目录权限）；生产环境不随意给调试者 root。
- 备注：这是审计/防守方视角的观测手法，攻击者拿到同样权限时也能读取 audit.log 获取更多信息。
