---
id: defense-incident-response-proc-pid-fd-deleted-file-recovery
title: Linux 已删除文件恢复：从仍持有 fd 的进程经 /proc/<pid>/fd 读回内容
type: scenario
domain: defense
path: defense/incident-response
technique: proc-pid-fd-deleted-file-recovery
tags:
- linux
- incident-response
- forensics
- file-recovery
- procfs
- file-descriptor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1113
  verified_at: '2026-12-13T03:44:09+08:00'
  notes: 已对照原文与图07核对：ps aux可见tail -f /root/flag.txt /dev/null，cat原路径报No such file，cat /proc/1/fd/3读出flag，且/proc/self/fd读取失败与卡片易踩坑说明一致；卡片与原文一致
url: /docs/defense/incident-response/defense-incident-response-proc-pid-fd-deleted-file-recovery/
draft: false
kb_aliases:
- /proc/1/fd 读删除文件
- 删除文件内容恢复
- lsof +L1 找已删除打开文件
- tail -f 文件描述符恢复
- deleted inode 读取
---

## 一句话结论

Linux 上删除文件只移除目录项，只要仍有进程打开着该文件，inode 与数据块就会保留；在 `/proc/<pid>/fd/` 里找到指向 `... (deleted)` 的描述符后，直接 `cat /proc/<pid>/fd/<n>` 即可读回被删文件的完整内容——文件路径已不存在也无妨。

## 原理

- `rm`/`unlink` 只删除目录项并把 inode 链接数减一；inode 与数据块只有在链接数为 0 **且**没有任何进程持有打开描述符时才被释放。进程打开文件后 fd 持续引用 inode，删除后内容仍可读。
- `/proc/<pid>/fd/<n>` 是指向该进程打开文件描述的魔法符号链接，`readlink` 会显示原始路径并带 `(deleted)` 后缀；通过该链接读取的是同一个 inode，不经过目录路径查找。
- 常见持有者：`tail -f` 持续跟踪的文件、正在写的日志（如 Nginx/syslog 的 fd）、数据库与应用打开的文件、被 mmap 的文件（对应 `/proc/<pid>/map_files`）。本例进程列表中存在 `tail -f <目标文件>`，因此即使 `cat <路径>` 已返回 No such file or directory，目标进程 fd 目录下的对应描述符仍能读出内容。
- 易踩的坑：读自己 shell 的 `/proc/self/fd/<n>` 没用（自己的 fd 表里没有这个文件，会报 No such file or directory），必须找到真正持有它的进程 PID；若 fd 已被读到末尾，直接读可能为空或截断，通过 `/proc/<pid>/fd/<n>` 重新打开会得到新偏移，或先 `lseek` 到 0。
- 权限边界：访问他人进程的 fd 受 ptrace 权限约束——同 uid 或 root（CAP_SYS_PTRACE）才可读。

## 触发条件

- 文件被删除（rm/unlink）或轮转移除，但删除前已被某进程打开且仍未关闭。
- `/proc` 已挂载，且当前用户对目标进程有 ptrace 级访问权限（root 或同 uid）。
- 文件系统未做特殊限制（如 hidepid 挂载选项）。

## 利用步骤

1. 确认文件确已删除：`cat /path/file` 报 No such file or directory。此时不要急着重启或杀进程——进程一退出，inode 就会被释放。
2. 找持有者：`ps aux` 观察 `tail -f`、日志/服务进程；或全局列出已删除的打开文件：`lsof +L1`，或 `ls -l /proc/*/fd 2>/dev/null | grep '(deleted)'`。
3. 在目标进程的 fd 目录确认链接：`ls -l /proc/<pid>/fd/`、`readlink /proc/<pid>/fd/<n>`（显示 `/path (deleted)`）。
4. 读回内容：`cat /proc/<pid>/fd/<n>`；需要落盘取证时 `cp /proc/<pid>/fd/<n> /tmp/recovered && md5sum /tmp/recovered`。
5. 若读出为空/截断，用 `cat /proc/<pid>/fdinfo/<n>` 查看 `pos`，再按偏移 0 另开读取或借助 `dd`/脚本恢复。
6. 完成取证后按处置要求关闭进程或让服务重新打开文件，再清理残留；若进程已退出，只能转文件系统级恢复（debugfs/extundelete 等）。

## PoC

```bash
# 场景：进程仍在 tail -f，但文件已被 rm
ps aux | grep 'tail -f'
#   root  1  ...  tail -f /root/secret.txt /dev/null

cat /root/secret.txt                 # No such file or directory
ls -l /proc/1/fd/                    # 3 -> /root/secret.txt (deleted)
cat /proc/1/fd/3                     # 读出被删文件内容
cp /proc/1/fd/3 /tmp/recovered.txt   # 取证副本

# 全局排查已删除但仍被打开的文件
lsof +L1
ls -l /proc/*/fd 2>/dev/null | grep '(deleted)'
```

说明：按原文操作流程最小化整理；`cat /proc/self/fd/<n>` 读不到，必须使用实际持有文件的进程（本例 PID 1）的 fd 路径。

## 变体与关联

- 变体（文件类型）：普通文件、被 mmap 的文件（`/proc/<pid>/map_files/`）、memfd 匿名文件（`/memfd:... (deleted)`）、已删除的共享库/脚本。
- 变体（持有者）：`tail -f`、日志守护进程、数据库文件、容器内 PID 1 的启动脚本。
- 关联：[[binary-pwn-sandbox-escape-inherited-fd-read-deleted-file]]（同一 procfs 机制的权限绕过用法：低权限子进程继承 root 的 fd 读取已删除文件）；[[web-php-file-inclusion-proc-self-fd-open-handle-read]]（文件包含读取 `/proc/self/fd`）；[[defense-detection-linux-memfd-fileless-process]]（memfd 无文件进程检测）。
- 边界：进程退出/重启后 inode 被释放，procfs 路径消失，只能转文件系统取证；hidepid 或权限不足时无法访问；文件被覆盖写则内容不可恢复。

## 检测与防御

- 取证侧：发现可疑/关键进程仍持有已删除文件时，先复制 `/proc/<pid>/fd/<n>` 并计算哈希，再决定是否杀进程；同时导出 `/proc/<pid>/fd`、`fdinfo` 与 `mountinfo` 作为证据。
- 防御：敏感临时文件使用后立即关闭（可用 `O_CLOEXEC` 防止泄露给子进程）；日志轮转后通知服务重新打开文件；需要彻底删除时先停止持有进程或做安全擦除；以 hidepid 限制普通用户查看他人进程 fd。
- 检测：`lsof +L1` 中长时间存在的大文件、`/proc/*/fd` 指向 `(deleted)` 的可疑进程（恶意程序常删除自身/载荷后继续运行以规避文件扫描）。
