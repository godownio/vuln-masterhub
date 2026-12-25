---
id: ctf-pwn-kernel-nday-identify-config-diff
title: 无自定义模块的内核 pwn 题定位考点：commit 定版本、README 提示定漏洞类型、.config 与 defconfig 对比找非默认攻击面
type: scenario
domain: ctf
path: ctf/pwn
technique: kernel-ctf-nday-identify-config-diff
tags:
- ctf
- pwn
- linux-kernel
- nday
- config-diff
- sctp
- exploit-recon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:37:29+08:00'
  notes: 已对照原文核对；commit 8fe28cb=4.20.0、.config diff 出 CONFIG_IP_SCTP=y、init 启用 lo、锁定 SCTP Nday 的流程与原文一致；已修正 defconfig 对比 PoC（先备份 target.config 再 make defconfig，避免自我覆盖）；CVE-2019-8956/9213 的利用卡已存在，本卡只保留考点识别方法论
url: /docs/ctf/pwn/ctf-pwn-kernel-nday-identify-config-diff/
draft: false
kb_aliases:
- 内核题 Nday 定位
- .config diff 找攻击面
- 内核 pwn 题配置对比
- CONFIG_IP_SCTP 提示
- 无模块内核题
- kernel pwn 考点识别
---

## 一句话结论

内核 pwn 题只给 `bzImage`、`rootfs.img`、`.config`、`start.sh`、`README.txt` 且没有自定义漏洞模块时，考点通常是一个内核 Nday：用 README 里的 commit 号确定内核版本与时间窗，用 README/描述的漏洞类型关键词（如 null pointer dereference）筛选 CVE，再把题目 `.config` 与 `make defconfig` 的默认配置做 diff——被非默认打开的小众协议栈/子系统（如 `CONFIG_IP_SCTP=y`）就是最可能的攻击面，结合 init 脚本启用的接口即可锁定具体 Nday。

## 原理

- **出题人必须保留漏洞所需配置**：内核漏洞往往依赖某个编译选项（协议栈、文件系统、驱动、调试特性）。题目给 `.config` 就是让选手能看出哪些非默认功能被启用；默认 `make defconfig` 关闭、题目却打开的选项（如 `CONFIG_IP_SCTP=y`）极可能就是考点。
- **commit 决定版本与时间窗**：README 给出的 commit hash 对应具体内核版本（原文 `8fe28cb...` = 4.20.0，2018-12），由此确定“哪些修复已合入、哪些 Nday 仍可利用”的时间窗口，避免在已修复的 CVE 上浪费时间。
- **漏洞类型关键词缩小候选**：README 的 "null pointer dereference"、UAF、越界写等描述可直接用于 CVE 列表过滤；再结合子系统（SCTP）与版本窗口，候选通常只剩一两个有公开分析/PoC 的 Nday。
- **init 脚本是第二份提示**：`init` 里 `ifconfig lo up`、加载模块、创建设备节点等动作会暴露题目预期走哪条路径（本地回环上的协议 socket、特定字符设备等）。
- **为什么成立**：CTF 内核题要在有限时间内可解，出题人倾向选择有公开 PoC 的 Nday 并保留其依赖配置；配置差异与启动脚本是“非预期缩小考点”的最强信号。

## 触发条件

- 内核 pwn 题提供 `.config`（或可通过启动日志/`/proc/config.gz` 推断），且没有自定义漏洞模块。
- README/题目描述给出 commit/版本或漏洞类型关键词。
- 能访问 CVE 库（cvedetails、NVD、厂商公告）按版本+类型+子系统检索公开分析与 PoC。

## 利用步骤

1. 用 commit 号查内核版本与提交日期，确定漏洞时间窗（目标版本之前修复的 CVE 排除）。
2. 从 README/描述提取关键词（null pointer dereference、UAF、OOB 等），在 CVE 列表中按类型过滤。
3. `make defconfig` 生成默认配置，与题目 `.config` 做 `diff`，列出被启用的非默认项：小众协议栈（SCTP/DCCP/CAN/NFC）、文件系统、驱动、内核调试/信息泄露选项。
4. 对照 `start.sh`/`init`：启用了哪些网络接口、加载了哪些模块、挂载了什么，确认攻击面可达性（如本地 SCTP socket 只需回环）。
5. 在候选 Nday 中筛“有公开分析 + 有可用 PoC + 依赖配置匹配”的那个，编译/运行 PoC 验证崩溃点与配置一致。
6. 按该 Nday 的利用原语（如 NULL 解引用需先映射 0 页）准备配套原语，进入实际利用。

## PoC

```bash
# 1) commit 定版本（示例：4.20.0）
git show 8fe28cb58bcb235034b64cbbb7550a8a43fd88be --oneline

# 2) 默认配置对比，找非默认开启项（先备份题目 .config，避免被 defconfig 覆盖）
cp .config target.config
make defconfig
diff target.config .config
# 输出示例：
# < # CONFIG_IP_SCTP is not set
# ---
# > CONFIG_IP_SCTP=y

# 3) 查看 init 启用的攻击面
grep -E 'ifconfig|insmod|modprobe|mknod' init
# ifconfig lo up
```

```text
# 候选筛选：内核 4.20.0 + NULL pointer dereference + SCTP
# → CVE-2019-8956（sctp_sendmsg SENDALL 遍历 UAF/NULL deref）
# → 配套 CVE-2019-9213（映射 0 页）用于利用
```

## 变体与关联

- 本方法定位出的两个具体漏洞与利用链见 [[binary-pwn-kernel-cve-2019-8956-sctp-sendall-null-deref-state-fn-hijack]]、[[binary-pwn-kernel-cve-2019-9213-mmap-growsdown-null-page]]。
- 变体：没有 `.config` 时从 `/proc/config.gz`、启动 dmesg 或 `strings bzImage` 推断；配置差异也可能是干扰项（出题人故意打开无关协议）。
- 变体：有自定义模块的题目直接审计模块（ioctl/越界），不需要 Nday 定位；半自定义题可能“模块 + 已知内核版本”组合。
- 边界：题目考 0day/自研补丁、`.config` 被裁剪或伪造、或目标 Nday 无公开 PoC 时，本方法只能缩小范围不能直接给出答案。

## 检测与防御

- 这是 CTF 解题方法论，无直接攻击面；对防御方的启示是“配置即攻击面”：生产内核禁用不需要的协议栈/文件系统/驱动，减少可用 Nday 的数量；及时跟进内核安全更新。
- 检测：主机侧关注对 `/proc/config.gz` 的读取、低地址 mmap、对 `/proc/self/mem` 的低地址写入等利用前置行为。
