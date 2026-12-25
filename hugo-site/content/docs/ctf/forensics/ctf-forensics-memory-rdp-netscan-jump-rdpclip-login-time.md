---
id: ctf-forensics-memory-rdp-netscan-jump-rdpclip-login-time
title: Windows 内存镜像 RDP 入侵取证：netscan 定位 3389 跳板地址 + rdpclip 启动时间按时区还原登录时刻
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-rdp-netscan-jump-rdpclip-login-time
tags:
- ctf
- forensics
- memory
- volatility
- magnet
- rdp
- netscan
- timezone
- timeline
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:39:55+08:00'
  notes: 已对照原文全文与13张图片核对：netscan 192.168.60.150:3389<-192.168.60.220:34121 ESTABLISHED、pslist rdpclip 2024-12-20 16:15:34 UTC+0000 加8小时、Magnet改UTC+8后2024/12/21 0:15:34、wdigest pn8kMawy与NT Hash 5FFE97489CBEC1E08D0C6339EC39416D均一致；未复现
url: /docs/ctf/forensics/ctf-forensics-memory-rdp-netscan-jump-rdpclip-login-time/
draft: false
kb_aliases:
- RDP 跳板取证
- netscan 3389
- rdpclip.exe 启动时间
- 内存取证时区换算
- RDP 登录时间还原
---

## 一句话结论

拿到 Windows 内存镜像后，`vol.py netscan | grep 3389`（或 Magnet 的网络连接视图）能直接看到状态为 `ESTABLISHED` 的 RDP 连接，其**远端地址**就是跳板 IP；RDP 登录时刻可用 `pslist` 中 `rdpclip.exe`（RDP 剪贴板重定向进程，随会话登录启动）的创建时间近似，Volatility 输出默认 UTC，需按目标时区换算（北京 +8 小时），Magnet 则要先把显示时区切到 UTC+8 再读时间。

## 原理

- **RDP 默认端口 3389**：`netscan` 恢复内存中的 TCP 连接表（本地/远端地址、状态、PID、进程名）。服务端视角下本机地址为 `x.x.x.x:3389`，与之 `ESTABLISHED` 的对端 IP:port 即客户端来源——在跳板场景里就是跳板机地址。
- **进程归属可交叉验证**：3389 监听通常由 `svchost.exe`（TermService）持有；若同时能看到 `rdpclip.exe`、`rdpdr.exe` 等 RDP 相关进程，可确认这是活跃的远程桌面会话而非误报。
- **rdpclip.exe 与登录时刻**：`rdpclip.exe` 是 RDP 会话的剪贴板重定向组件，在会话建立/用户登录时启动，其进程创建时间与真实登录时间只差数秒，常被用作 RDP 登录时间的近似值。
- **时区陷阱**：Volatility2 的 `pslist` 时间列基于镜像内记录、默认按 UTC 展示（如 `2024-12-20 16:15:34 UTC+0000`），而题目/日志常要求本地时间（如北京 `2024-12-21 00:15:34`）；Magnet AXIOM 的界面时间同样受右下角时区设置影响，不改时会差 8 小时。
- **为什么成立**：内存镜像保存了网络连接表与进程对象的时间戳，这两类证据分别回答“谁连进来”与“何时登录”；取证工具只是解析这些结构，时间戳的时区语义需要分析者自己校正。

## 触发条件

- 有 Windows 内存镜像（如 Volatility 可识别的 raw/vmem），且攻击者通过 RDP 登录过。
- 镜像中有可解析的连接/进程对象（Volatility2 需正确 profile，如 `Win7SP1x64`；Volatility3 用符号表）。
- 登录时间要求为本地时区，需知道目标时区偏移；Magnet 场景需能修改显示时区。

## 利用步骤

1. `imageinfo` 确定 profile（Volatility2）或直接用 Volatility3 符号。
2. `vol.py -f <image> --profile=<profile> netscan | grep 3389`：找 `ESTABLISHED` 行，本机 `3389` 对应的远端 IP 即跳板地址；记录 PID 与进程名（`svchost.exe`）辅助确认。
3. `pslist` 中查找 `rdpclip.exe`（或 `rdpdr.exe`），取其创建时间；Volatility 输出按 UTC 理解。
4. 按目标时区换算：北京时间 = UTC + 8 小时；若要求本地时间需据此加偏移。
5. 用 Magnet AXIOM 复核：网络连接/进程视图找到同一 `rdpclip.exe`，先把界面右下角时区改为 `(UTC+8) 北京`，再读取“进程启动日期/时间”。
6. 交叉验证：`cmdscan`/`consoles` 中的攻击命令、浏览器记录与文件访问时间，构建完整时间线。

## PoC

```bash
# Volatility2：定位 RDP 跳板与登录时刻
python2 vol.py -f SERVER-2008-20241220-162057.raw --profile=Win7SP1x64 netscan | grep 3389
# 示例输出：TCPv4 192.168.60.150:3389 <- 192.168.60.220:34121 ESTABLISHED 1908 svchost.exe
#   -> 跳板地址为 192.168.60.220

python2 vol.py -f SERVER-2008-20241220-162057.raw --profile=Win7SP1x64 pslist | grep -i rdpclip
# 示例：rdpclip.exe  PID 3896  PPID 1908  2024-12-20 16:15:34 UTC+0000
#   -> UTC 16:15:34 + 8h = 北京 2024-12-21 00:15:34
```

```text
# Magnet AXIOM：网络连接视图按端口 3389 过滤同样可见远端地址；
# 进程视图搜 rdpclip.exe，先在右下角把时区改为 UTC+8，再读启动时间，
# 否则同一进程会显示为 UTC 时间（相差 8 小时）。
```

## 变体与关联

- 变体：登录时间也可用 Security 事件日志 4624（若镜像内有事件记录）、用户目录/注册表时间、终端服务相关进程（`termsrv`、`rdpdr`）时间交叉验证；不同证据的时间精度与含义不同。
- 变体：跳板可能是内网地址或 NAT 后的地址；若 `netscan` 中连接已 `CLOSED`，进程归属可能丢失，但 IP/端口仍有价值（参考同名伪装木马卡中的 netscan 归属限制）。
- 变体：时区不一定是 +8，按目标主机实际时区配置换算；Magnet 还可在“日期和时间格式”里选择系统时区。
- 关联：[[ctf-forensics-volatility-cmdscan-consoles-command-history]]（命令历史补全攻击链）、[[ctf-forensics-volatility-iehistory-chromehistory-browser-clues]]（浏览器缓存定位工具下载源）、[[ctf-forensics-volatility-clipboard-plugin-key-recovery]]（剪贴板口令）、[[ctf-forensics-memory-cross-artifact-password-chain]]（wdigest/hashdump 口令链）、[[ctf-forensics-memory-same-name-process-wow64-child-c2-masquerade]]（netscan 进程归属限制）。
- 边界：镜像不含对应连接/进程对象（已释放、被清理）、profile/符号不匹配导致解析失败、或要求的时间精度高于进程启动时间可提供的精度时，需要改用其它证据源。

## 检测与防御

- 检测（取证视角）：内存镜像中出现 3389 的 `ESTABLISHED` 外部连接、`rdpclip.exe` 创建时间与业务时间线不符、非运维时段的 RDP 会话；用 netscan + pslist + cmdscan 组合还原“来源 IP → 登录时刻 → 后续操作”。
- 防御：不要将 3389 暴露在公网，必须经过 VPN/堡垒机；启用强口令与 MFA、限制来源 IP；开启并集中收集 RDP 登录日志（4624 类型 10、TerminalServices 日志），以便事件后快速定位跳板与时间线。
