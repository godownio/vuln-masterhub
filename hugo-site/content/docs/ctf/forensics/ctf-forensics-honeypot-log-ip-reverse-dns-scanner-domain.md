---
id: ctf-forensics-honeypot-log-ip-reverse-dns-scanner-domain
title: 工控蜜罐日志分析：正则提取来源 IP 去重后 nslookup 反查，按非 NXDOMAIN 结果定位扫描源域名（scan-42.security.ipip.net）
type: scenario
domain: ctf
path: ctf/forensics
technique: honeypot-log-ip-reverse-dns-scanner-domain
tags:
- ctf
- forensics
- honeypot
- log-analysis
- dns
- nslookup
- ip-reverse
- ics
- threat-intel
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T04:12:00+08:00'
  notes: 已对照 content.md 与截图核对：honeypot.log 行格式（HTTP/SNMP/S7-200 OID，图15）、去重 18 个 IP 的 nslookup 输出节选（scan-72.security.ipip.net、scan018.intrinsec.com、sh-ams-us-gpl-wk113.internet-census.org、243.99.162.139→scan-42.security.ipip.net、icsresearch6.plcscan.org，图16）均一致；PoC 脚本为原文脚本的等价整理；无比赛名；未本机复现。
url: /docs/ctf/forensics/ctf-forensics-honeypot-log-ip-reverse-dns-scanner-domain/
draft: false
kb_aliases:
- 蜜罐日志分析
- honeypot.log 分析
- IP 反查域名
- nslookup 反查
- 扫描源域名
- security.ipip.net
- 工控蜜罐
- 主动测绘组织域名
---

## 一句话结论

工控蜜罐日志（honeypot.log，含 HTTP/SNMP/S7 等访问记录）里要找“扫描西门子私有协议最多的 IP”对应的组织域名：用正则从日志提取所有来源 IP → 去重 → 逐个 `nslookup <ip>` 反向解析 → 取有 PTR（非 NXDOMAIN）的域名，其中 `243.99.162.139 → scan-42.security.ipip.net` 这类带 `scan-NN` 的域名即扫描/测绘组织的节点。

## 原理

- **蜜罐日志格式**：每行带时间戳和描述，如 `New http session from 120.132.3.65 (…)`、`HTTP/1.1 GET request from ('120.132.3.65', …) ('http://www.qq.com/404/search_children.js', …)`、`New snmp session from 3.91.221.132…`、`SNMPv2 Get request from ('3.91.221.132', …) '1.3.6.1.2.1.1.5.0 Siemens, SIMATIC, S7-200'`（西门子 S7/OID）等。
- **提取 + 去重**：用 `re.findall('[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', line)` 抓 IP 写入文件；`set()/字典去重` 得到去重后的 IP 列表（原文 18 个）。
- **反查域名**：对每个 IP 执行 `nslookup`（或 `dig -x`/socket.gethostbyaddr）；PTR 存在（输出不含 `NXDOMAIN`）即拿到 hostname。原文结果里大量是云主机/扫描组织：ec2-x.compute-1.amazonaws.com、scan-72.security.ipip.net、scan018.intrinsec.com、sh-ams-us-gpl-wk113.internet-census.org、no-reverse-dns-configured.com、icsresearch6.plcscan.org 等 —— 其中 `scan-42.security.ipip.net` 就是答案（IPTargets/IPIP 的扫描节点命名 `scan-NN.security.ipip.net`）。
- 题目要求“针对西门子私有通信协议扫描最多的 IP”，可以在日志里按 S7/SNMP OID（Siemens, SIMATIC, S7-200）筛 IP 再反查，或用全量 IP 反查后用 `scan-`/`ics`/`census` 等特征域名人工判断。

## 触发条件

- 拿到蜜罐/流量日志文件（含来源 IP 的文本行）。
- 题目 flag 为该 IP 的域名（反查可得）。
- 环境可做 DNS 反向解析（nslookup/dig）。

## 利用步骤

1. 看日志格式，确定 IP 所在位置（`from ('IP', 端口)` 等）。
2. 正则提取所有 IP，去重到 newip.txt。
3. 对每个 IP `nslookup`（或 `dig -x`/`host`）反查，打印非 NXDOMAIN 的结果。
4. 按题目找“针对西门子/私有协议最多”的 IP（可在日志里 grep `Siemens`/S7/OID 统计来源 IP 频次）→ 对应域名。
5. 原文答案 `scan-42.security.ipip.net`（243.99.162.139 的反查结果）。

## PoC

```python
# -*- coding: utf-8 -*-
import re, os

def readIp():
    with open(r'/root/python/honeypot.log', 'r') as f:
        for line in f.readlines():
            result2 = re.findall('[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', line)
            if result2:
                with open('/root/python/ip.txt', 'a+') as w:
                    w.write(result2[0] + '\n')

def setIp():  # 去重
    lines_seen = set()
    out = open('/root/python/newip.txt', 'w')
    for line in open('/root/python/ip.txt', 'r'):
        if line not in lines_seen:
            out.write(line); lines_seen.add(line)
    out.close()

def readDns():
    for i in open('/root/python/newip.txt', 'r').readlines():
        comm = os.popen('nslookup %s' % i).read()
        if comm.find('NXDOMAIN') == -1:
            print(comm)
```

```text
# 原文 nslookup 输出节选（去重后 18 个 IP）：
132.221.91.3.in-addr.arpa   name = ec2-3-91-221-132.compute-1.amazonaws.com.
197.119.162.139.in-addr.arpa name = scan-72.security.ipip.net.
113.59.254.51.in-addr.arpa   name = scan018.intrinsec.com.
162.183.6.107.in-addr.arpa   name = sh-ams-us-gpl-wk113.internet-census.org.
...
243.99.162.139.in-addr.arpa  name = scan-42.security.ipip.net.   <-- flag
155.125.138.188.in-addr.arpa name = icsresearch6.plcscan.org.
```

原文以 `scan-42.security.ipip.net` 提交成功；未在本机复现。

## 变体与关联

- 变体：`dig -x`/`host`/`socket.gethostbyaddr`；IP 信息库（ipinfo/shodan 等）查 ASN/org；用 whois 反查组织。
- 相关：攻击面测绘/扫描器资产相关卡（如 [[defense-detection-honeytoken-breadcrumb-deception-deployment]]）；工控协议指纹（S7/SNMP）见 iot/industrial。
- 关联记录：蜜罐中对 S7/SNMP OID 的探测文本（如 `Siemens, SIMATIC, S7-200`）可用于识别扫描器类型。

## 检测与防御

- 防御方：把已知扫描组织域名/网段加入黑名单（原文题意）；蜜罐告警接入威胁情报。
- 分析方：日志中提取 IP → 反查 → 归因扫描组织；注意 NAT/云主机共享 IP 的误判。
