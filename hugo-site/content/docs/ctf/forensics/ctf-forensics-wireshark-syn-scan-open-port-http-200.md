---
id: ctf-forensics-wireshark-syn-scan-open-port-http-200
title: Wireshark 还原端口扫描流量：大量 SYN 后对端回 SYN/ACK 即端口开放（21/22/80），http 过滤看有无 200 判断目录扫描结果，FTP banner/SSH 版本串佐证
type: scenario
domain: ctf
path: ctf/forensics
technique: wireshark-syn-scan-synack-open-port-http-200-directory-check
tags:
- ctf
- forensics
- pcap
- wireshark
- port-scan
- syn
- nmap
- http-status
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1480
  verified_at: '2026-12-21T16:48:44+08:00'
  notes: 已对照原文及截图核对：大量 SYN 后仅 21/22/80 收到 SYN,ACK（帧 2010/2012/2014）、http 过滤请求含 robots.txt 与 .git/HEAD 与 nmaplowercheck 时间戳路径且响应均为 403/404/405、无 200、FTP banner 与 SSH 版本串佐证，均与原文一致。dedup 仅命中自身，无同链。
url: /docs/ctf/forensics/ctf-forensics-wireshark-syn-scan-open-port-http-200/
draft: false
kb_aliases:
- 端口扫描流量分析
- SYN 扫描 识别开放端口
- Wireshark 判断端口开放 SYN/ACK
- http.response.code == 200
- nmap 扫描流量识别
- nmaplowercheck
- PROPFIND 扫描流量
---

## 一句话结论

一段端口扫描 pcap：192.168.233.128 向 192.168.233.131 的多个端口连续发 SYN，只有 21、22、80 端口随后收到 SYN/ACK（建立连接）→ 这三个端口开放；再用 `http` 过滤看对 80 端口的请求（GET/OPTIONS/PROPFIND，含 `/robots.txt`、`/.git/HEAD`、`/nmaplowercheck<时间戳>` 等 nmap 特征路径），响应全部是 403/404/405、没有 200 → 未发现可访问目录（NO）；后续 FTP 220 banner（Pure-FTPd）与 `SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.1` 佐证服务识别 → 原文答案 21_22_80_NO。

## 原理

- **SYN 扫描流量特征**：扫描器对每个候选端口发 SYN；开放端口回 `SYN, ACK`，关闭端口回 RST，被过滤则无回应。在 Wireshark 里表现为同一源对大量目标端口「只有 SYN（有时跟 RST/无响应）」，少数端口出现「SYN → SYN, ACK → ACK」握手。看哪些 SYN 得到 SYN/ACK 即可还原开放端口。
- **HTTP 目录扫描判定**：批量请求一堆路径，状态码 200 表示资源存在，403/404/405 表示不存在/禁止；无 200 即没有扫出可访问目录。
- **扫描器指纹**：nmap/http-enum 会请求 `GET /nmaplowercheck<时间戳>`、`PROPFIND /`、`GET /.git/HEAD`、`GET /robots.txt` 等固定路径；SSH 服务在连接时会回 `SSH-2.0-...` 版本串；FTP 220 欢迎 banner 同理。

## 触发条件

- 有端口扫描 + 目录探测的 pcap（原文 scan.pcapng）。
- 扫描为 SYN 型/半开或全连接扫描，抓包覆盖扫描源与目标之间全部流量。

## 利用步骤

1. 打开 pcap：可见 192.168.233.128 → 192.168.233.131 大量不同端口的 SYN（Wireshark 按颜色区分）。
2. 顺着这些 SYN 往后看：21、22、80 端口收到 `SYN, ACK`（原文帧 2010、2012、2014 等），说明 21/22/80 开放；其余端口无 SYN/ACK。
3. 应用过滤器 `http`：可见 `GET / HTTP/1.0`、`OPTIONS /`、`PROPFIND /`、`GET /robots.txt`、`GET /.git/HEAD`、`GET /nmaplowercheck1480857290` 等请求，响应为 403 Forbidden / 404 Not Found / 405 Not Allowed，没有 200 → 未获得任何可访问目录。
4. 用表达式过滤器 `http.response.code == 200` 复核（原文演示用工具栏「表达式…」构建），无命中即 NO。
5. 佐证：FTP 段有 `220-... Welcome to Pure-FTPd` 与匿名/TLS 尝试；SSH 段可见 `SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.1`。
6. 按题面排序拼端口与 YES/NO（原文 21_22_80_NO）。

## PoC

```text
# Wireshark 显示过滤器
tcp.flags.syn==1 && tcp.flags.ack==0     # 扫描 SYN
tcp.flags.syn==1 && tcp.flags.ack==1     # 对端 SYN,ACK → 端口开放
http                                     # 看扫描器请求与响应
http.response.code == 200                # 无命中 → 未扫出可访问目录
```

```text
原文关键帧（scan.pcapng）：
2010  192.168.233.131 → 192.168.233.128  SYN, ACK  (回应 21 端口 SYN → 开放)
2012  同一对                              SYN, ACK  (22 端口 → 开放)
2014  同一对                              SYN, ACK  (80 端口 → 开放)
2018  192.168.233.131 → 192.168.233.128  FTP 220-... Welcome to Pure-FTPd
2032  HTTP/1.1 403 Forbidden (Server: nginx)   ← 目录扫描无 200
```

## 变体与关联

- 关联 [[ctf-forensics-tomcat-manager-pcap-scan-basic-war-reverse-shell]]：pcap 中 nmap SYN 扫描后跟 gobuster /admin 路径与认证流量（扫描→入侵完整还原）。
- 变体：关闭端口看 RST（`tcp.flags.reset==1`）区别于无回应（被过滤）；全连接扫描（-sT）会有完整三次握手；`nmap -sV` 会有服务探针特征字符串。
- 边界：扫描源位于 NAT/被代理时源 IP 可能不是真实攻击者；抓包丢包会造成 SYN/ACK 缺失误判。

## 检测与防御

- 防守方：IDS/防火墙对「单源短时多端口 SYN」告警并封禁；Web 侧对 4xx 高频探测按 IP 限速。
- 取证：以 SYN/ACK 判开放端口、以 200 判目录命中；nmap 特征路径（nmaplowercheck、PROPFIND、.git/HEAD）可确认扫描器类型。
