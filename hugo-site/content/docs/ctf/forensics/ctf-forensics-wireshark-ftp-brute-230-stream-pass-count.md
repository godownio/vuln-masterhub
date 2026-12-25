---
id: ctf-forensics-wireshark-ftp-brute-230-stream-pass-count
title: Wireshark 分析 FTP 爆破流量：ftp.response.code==230 定位成功登录并追踪 TCP 流读出 USER/PASS 明文；ftp.request.command=="PASS" + 捕获文件统计计数得尝试次数
type: scenario
domain: ctf
path: ctf/forensics
technique: wireshark-ftp-brute-230-stream-pass-count
tags:
- ctf
- forensics
- pcap
- wireshark
- ftp
- brute-force
- traffic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1480
  verified_at: '2026-12-21T16:48:40+08:00'
  notes: 已对照原文及截图核对：ftp.response.code==230 命中 230 OK 与 230 Logout 两条、追踪 TCP 流可见 USER ubuntu 与 PASS swings666、PASS 过滤后捕获文件属性已显示 41 次尝试，均与原文一致。已把 PoC 示意里的 pcap 文件名改为与截图一致的 brust.pcapng。dedup 仅命中自身，无同链。
url: /docs/ctf/forensics/ctf-forensics-wireshark-ftp-brute-230-stream-pass-count/
draft: false
kb_aliases:
- FTP 爆破流量分析
- ftp.response.code==230
- ftp.request.command == "PASS"
- 追踪 TCP 流 取 FTP 密码
- FTP 登录成功 230
- 暴力破解流量 统计尝试次数
- Wireshark 协议分级 FTP
---

## 一句话结论

一段 FTP 暴力破解的 pcap：在 Wireshark 用 `ftp.response.code==230` 过滤出登录成功响应（230 Login successful），对首条 230 包右键「追踪 TCP 流（Follow TCP Stream）」即可看到 `USER ubuntu` → `331` → `PASS swings666` → `230 OK` 明文口令；再用 `ftp.request.command == "PASS"` 过滤出所有密码尝试，在「统计 → 捕获文件属性 → 统计」里读「已显示」包数（原文 41）= 尝试登录次数，拼出答案（原文 41_swings666）。

## 原理

- **FTP 明文**：FTP 控制通道的 `USER`/`PASS` 命令与 220/331/230/530 响应都是明文 TCP（非 FTPS）；Wireshark 按 FTP 协议解析后可按命令/响应码过滤。
- **230 = 登录成功**：220 欢迎 → USER → 331 需要密码 → PASS → 230 Login successful；530 表示失败。`ftp.response.code==230` 可把成功登录从成百上千条失败尝试中拎出来。
- **Follow TCP Stream 还原对话**：把该连接的整段 FTP 对话拼出来，`USER <名>`、`PASS <口令>` 明文可见。
- **尝试次数 = PASS 包数**：每个候选口令对应一条 `PASS` 请求；显示过滤器只过滤显示不过滤捕获，状态栏/统计里的「已显示」包数就是 PASS 次数。

## 触发条件

- 有包含 FTP 暴力破解会话的 pcap/pcapng，且抓包覆盖控制通道（明文）。
- Wireshark 启用 FTP 解析（默认；端口 21 或手动 Decode As）。
- 考点是「成功口令 + 尝试次数」类问题（原文 flag 格式：尝试次数_正确密码）。

## 利用步骤

1. 「统计 → 协议分级」整体看协议构成（原文 FTP 占 39% 分组），确认是 FTP 流量为主。
2. 显示过滤器 `ftp.response.code==230`：原文命中 2 条 —— `Response: 230 OK. Current restricted directory is /` 与 `Response: 230 Logout`。
3. 右键成功那条 →「追踪 → TCP 流」：可见 Pure-FTPd 欢迎 banner、`USER ubuntu` → `331 User ubuntu OK. Password required`、`PASS swings666` → `230 OK`、`230 Logout` → 成功用户名 ubuntu / 口令 swings666。
4. 显示过滤器 `ftp.request.command == "PASS"`，看右下角状态栏「已显示：N 个分组」或「统计 → 捕获文件属性 → 统计 → 已显示」（原文 41 个），即尝试次数。
5. 按题面拼答案（原文：41_swings666）。

## PoC

```text
# Wireshark 显示过滤器
ftp.response.code==230          → 命中 230 OK（登录成功），右键 → 追踪 TCP 流
  USER ubuntu
  PASS swings666
ftp.request.command == "PASS"   → 统计 → 捕获文件属性 → 统计：已显示 41（尝试次数）
```

```bash
# tshark 等价示意
tshark -r brust.pcapng -Y 'ftp.response.code==230' -T fields -e ftp.request.command -e ftp.request.arg -e ftp.response.code
tshark -r brust.pcapng -Y 'ftp.request.command=="PASS"' | wc -l
```

## 变体与关联

- 变体：`ftp.response.code==530` 数失败次数；`ftp.request.command=="USER"` 数用户名枚举次数；HTTP 登录爆破则用 `http.request.method==POST` 统计请求数、挑 302/200 找成功响应，再 Follow HTTP Stream 看账号口令。
- 关联 [[ctf-forensics-pcap-wifi-router-takeover-chain]]（同法对 Web 后台爆破流量取口令）、[[ctf-forensics-tomcat-manager-pcap-scan-basic-war-reverse-shell]]（pcap 里的扫描与认证流量还原）。
- 边界：FTPS/SFTP 加密后看不到 USER/PASS；pcap 不含控制通道或只抓到数据通道时无效。

## 检测与防御

- 防守方：禁用明文 FTP，改 FTPS/SFTP；登录失败锁定；IDS/监控统计同一源短时间大量 FTP 530/PASS 失败并告警。
- 取证侧：同法可统计攻击者尝试次数、字典内容（PASS 参数序列）与最终成功口令。
