---
id: iot-dvr-telnetd-banner-print-passwd-md5-root-login
title: 某品牌 DVR 固件 telnetd 后门：登录提示前 printf("passwd:%s") 打印口令的 MD5 串，直接把它填入 Password 即可以 root 登录（CVE-2018-10734）
type: scenario
domain: iot
path: iot
technique: dvr-telnetd-banner-passwd-md5-credential-leak-root-login
tags:
- iot
- dvr
- telnet
- backdoor
- credential-leak
- md5
- root
- embedded
- firmware
- cve-2018-10734
cve:
- CVE-2018-10734
severity: critical
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1461
  verified_at: '2026-12-21T07:19:29+08:00'
  notes: 已对照原文与反汇编截图核对；telnetd 的 alarm(0x3C)、isatty(0/1/2) 终端检查、Print_Password 经 sub_11BE8(四个 MD5 常量)/sub_126B8/sub_1276C 计算后用 printf(passwd:...) 打印、banner 中 MD5 串即登录口令可 root 登录，均与原文及截图一致；facility 标注已更正为 LOG_AUTH。
url: /docs/iot/iot-dvr-telnetd-banner-print-passwd-md5-root-login/
draft: false
kb_aliases:
- DVR telnet 后门
- telnetd 打印密码
- passwd 冒号 md5 登录
- 监控设备 telnet 后门
- CVE-2018-10734
- DVR root 后门登录
---

# 一句话结论

某品牌 DVR（监控录像机）固件的 telnetd 在登录提示前调用 `Print_Password`，用 `printf("passwd:%s")` 把登录口令的 MD5 十六进制串打印在终端上；设备 telnet 登录又是把这个 MD5 串直接当口令比对的，所以任何人 telnet 连上设备、抄下 `passwd:<32位hex>` 填进 Password，就能以 root 登录（原文实测进入 BusyBox ash，`[root@(none) root]#`），公网上用空间测绘搜 telnet 端口即可批量命中（CVE-2018-10734）。

# 原理

- **服务入口（telnetd 主流程）**：反汇编 `telnetd` 启动后 `signal(...)` 装登录超时处理并 `alarm(0x3C)`（60 秒），`getpwnam` 类调用取用户 UID 与 shell（`/usr/bin/...`），`fork` 出连接进程、解析 Telnet 参数（`F:H:P`，加密参数处理）。
- **终端上下文检查**：随后对 fd 0/1/2 连续调用 `isatty`（`MOV R0,#0/#1/#2; BL isatty; CMP R0,#0; BEQ loc_13040`）——进程若不是跑在终端上就直接跳走退出（原文：输出 UNKNOW），打印口令的路径只在终端会话里执行。
- **提取登录数据**：读取 `/dev/...`（utmp 路径）后 `strncmp`/`getpid`/`setutent`，循环 `getutent` 取登录记录，把当前登录用户等数据留在内存；再 `openlog(ident, option=3, facility=0x20)`（facility 0x20 即 LOG_AUTH）并 `sub_12880` 创建「登录缓存」。
- **后门点 Print_Password**：登录流程走到 `BL Print_Password`（原文注释「打印登录密码」）。函数内 `sub_11BE8` 先写入 4 个 MD5 初始化常量 `0x67452301`、`0xEFCDAB89`、`0x98BADCFE`、`0x10325476`（MD5 的 A/B/C/D 初值），`sub_126B8`、`sub_1276C` 完成 MD5 的更新/收尾，最后 `LDR R0,=aPasswd`（`"passwd:"`）+ `BL printf` 输出 `passwd:<32位hex>`。
- **为什么能直接登录**：设备 telnet 登录校验接受的就是这个 MD5 串——打印出来的就是「口令」（原文字面：程序会直接返回给我们一个密码，直接输入上面给的密码就可以直接登录）。因此屏幕上泄露的 32 位 hex 是口令等价物，无需破解原口令。
- **影响面与定性**：原文用空间测绘类搜索引擎搜 telnet 设备（结果约 1,874 条，端口标签见 `23/telnet` 与 `9999/telnet`），任选一台 telnet 即拿到 `passwd:` 行；登录后为 BusyBox v1.16.1 ash，提示符 `[root@(none) root]#`，root 完全控制可用于内网渗透。作者认为不知是厂家故意留的后门还是调试代码未注释。

# 触发条件

- 目标为使用该固件的某品牌 DVR（该 telnetd 带 `Print_Password`/`"passwd:"` 打印逻辑），且 telnet 服务可达（默认端口 23，或厂商改的 9999 等端口）。
- 攻击方有到设备 telnet 端口的网络可达性（公网暴露或内网横向）。
- 设备登录校验接受 banner 中打印的 MD5 串作为口令（原文实测如此）。

# 利用步骤

1. 用空间测绘/搜索引擎按设备指纹或 telnet 端口（23/telnet、9999/telnet）找目标。
2. `telnet <target> 23` 连接，在 `(none) login: root` / `Password:` 提示前后读取 `passwd:<32位hex>` 行。
3. 用户名 `root`，Password 直接填上一步打印的 MD5 串。
4. 登录成功进入 BusyBox ash（`[root@(none) root]#`），获得 root shell。

# PoC

```text
$ telnet <target> 23
passwd:0123456789abcdef0123456789abcdef      <- 设备 banner 实际打印的口令 MD5（示意，以设备为准）
(none) login: root
Password: 0123456789abcdef0123456789abcdef   <- 原样填入刚打印的值
BusyBox v1.16.1 (2015-05-08 11:11:33 CST) built-in shell (ash)
Enter 'help' for a list of built-in commands.
[root@(none) root]#
```

原文未给出二进制补丁或模拟复现代码；复现即「连 telnet → 抄 passwd 行 → 填入登录」，无其他前置条件。

# 变体与关联

- [[iot-alcatel-lucent-i240wq-gpon-ote-http-telnet-backdoor-hardcoded-cred]]：另一种 telnet 后门形态——硬编码 root 凭据 + 未授权 HTTP 路径开关 telnet 端口；本卡是「banner 直接泄露口令（MD5 串）」而非硬编码口令。
- [[code-analysis-reverse-firmware-wayos-mqtt-ai-hardcoded-telnet-backdoor]]：固件逆向发现硬编码 telnet 后门账号。
- [[iot-belkin-surf-firmware-hardcoded-backdoor-accounts-login-cgi]]：硬编码后门账号登录 CGI 的同类固件后门。
- 同族思路：登录 banner / 提示 / 日志中泄露口令或口令等价物（明文、MD5、base64 等）的嵌入式设备后门；以及「改端口不修逻辑」的变体（非 23 端口如 9999/telnet 仍可被测绘发现）。

# 检测与防御

- 检测：公网/内网暴露的 23/tcp 及 `9999/telnet` 等非标 telnet 端口；Telnet 会话里出现 `passwd:` + 32 位十六进制；固件 telnetd 中存在 `"passwd:%s"` 字符串与 MD5 常量（0x67452301 等）交叉引用；空间测绘中识别该 DVR 设备指纹。
- 防御：关闭 telnet（只留本地/串口调试），防火墙封禁 23 等管理端口不暴露公网；升级/更换已修复固件；删除调试打印分支并改用安全的认证方式（禁止把口令或等价 hash 输出到终端）；对公网暴露的 DVR/NVR 资产做测绘盘点与告警。
