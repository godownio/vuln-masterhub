---
id: ctf-forensics-pcap-http-malformed-payload-reverse-connection-compromise
title: 从 pcap 判断服务器已被入侵：回放大 HTTP 响应页面识别某文件共享 Web 服务 7.2，乱码超长 GET（4 段重组 4503 字节）即溢出 payload，随后服务器主动反连攻击机 8888 端口并接收大量 1514 字节数据
type: scenario
domain: ctf
path: ctf/forensics
technique: pcap-http-fingerprint-malformed-payload-reverse-connection
tags:
- ctf
- forensics
- pcap
- wireshark
- http
- reverse-connection
- buffer-overflow
- intrusion
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1480
  verified_at: '2026-12-21T16:48:47+08:00'
  notes: 已对照原文及截图核对：大 HTTP 响应页面指纹识别出某文件共享 Web 服务 7.2、乱码超长 GET 跨 4 段重组 4503 字节（帧 66/67/69/70）、.133 主动反连 .128 的 8888 端口（帧 74 起）后接收 1514 字节数据，均与原文一致。已去掉正文中既有溢出卡链接里的产品名并改为通用描述，补全重组帧号。dedup 仅命中自身，无同链。
url: /docs/ctf/forensics/ctf-forensics-pcap-http-malformed-payload-reverse-connection-compromise/
draft: false
kb_aliases:
- 流量判断服务器被控制
- 服务器反向连接 8888
- 畸形 HTTP 请求 payload
- 溢出流量分析
- 文件共享 Web 服务 缓冲区溢出 流量
- 提取 HTTP 页面 指纹识别服务
---

## 一句话结论

一段入侵 pcap：先 `http` 过滤看到 192.168.233.128 访问 192.168.233.133 的 80 端口并拿到大页面，把响应正文提取出来用浏览器打开识别出这是某文件共享 Web 服务（原文识别为 7.2，公开存在缓冲区溢出）；随后 HTTP 里出现异常的乱码超长 `GET HMGYBOKJ...` 请求（跨 4 个 TCP 段重组共 4503 字节）——即溢出 payload；再往后 192.168.233.133 主动向 192.168.233.128 的 8888 端口发起 TCP 连接，128 随即向 133 连发大量 1514 字节数据 → 服务器已被控制。

## 原理

- **响应页面指纹**：HTTP 响应正文本身就是服务指纹——把大响应提取出来用浏览器渲染，页面标题/内容直接暴露 Web 服务产品与版本（原文由此确认某文件共享 Web 服务 7.2）。
- **畸形请求 = 溢出 payload**：缓冲区溢出利用常把超长/二进制乱码塞进 HTTP 请求行或路径；正常浏览器不会发出乱码 GET。原文的异常 `GET HMGYBOKJWDKIRVIQEETQHIIJRLVGQTKV...` 被拆成 4 个 TCP 段、重组 4503 字节，明显是溢出载荷。
- **反连 = 已被控的直接证据**：溢出 shellcode 执行后，被入侵主机（.133）主动向攻击机（.128）的监听端口 8888 发起 TCP 连接（连接由 server 侧发起），随后攻击机向它连发大量 1514 字节全尺寸数据（交互式会话/后续载荷）。攻击方向反转（内→外 发起 + 外→内 大量数据）是主机已执行攻击者代码的标志。
- 结论：入侵者利用该 Web 服务 7.2 的缓冲区溢出漏洞拿到服务器权限（原文未给出具体 CVE/偏移，属流量场景判断）。

## 触发条件

- 有包含入侵过程的 pcap，抓包涵盖 HTTP 会话及之后的 TCP 会话。
- 目标 Web 服务存在公开的溢出类漏洞（原文：某文件共享 Web 服务 7.2 缓冲区溢出）。

## 利用步骤

1. 应用 `http` 过滤：可见 192.168.233.128 访问 192.168.233.133:80 并成功获取页面。
2. 响应页面较大：提取 HTTP 响应正文（追踪流/导出对象）用浏览器打开 → 识别 Web 服务与版本（原文识别出某文件共享 Web 服务；查资料知其 7.2 存在缓冲区溢出）。
3. 回看 HTTP 异常：乱码超长 `GET HMGYBOKJ...`（原文 4 段重组 4503 字节）→ 即溢出 payload。
4. 继续看后续流量：133 主动向 128 的 8888 端口建立 TCP 连接（SYN 由 133 发起），三次握手后 128 向 133 连发多条 1514 字节（PSH, ACK）数据 → 服务器已回连并被控制。
5. 综合判定：攻击者用该服务 7.2 的缓冲区溢出取得服务器权限。

## PoC

```text
# Wireshark
http                 # 找 HTTP 会话；导出大响应正文到浏览器打开 → 指纹识别服务与版本
tcp.port==8888       # 反连会话：.133 主动 SYN → .128:8888，随后 .128 → .133 连发 1514 字节数据
```

```text
原文样本关键帧（示意）：
69-70（重组段 #66/#67/#69/#70）   192.168.233.128 → 192.168.233.133  HTTP  GET HMGYBOKJ...（4 段重组 4503 字节，溢出 payload）
74 起   192.168.233.133 → 192.168.233.128  TCP   8888 反连握手
78-86   192.168.233.128 → 192.168.233.133  TCP   1514 字节 × 多条 PSH,ACK（攻击机甲大量下发数据）
```

## 变体与关联

- 关联：binary/pwn/stack 目录下该文件共享 Web 服务 7.2 的 SEH 栈溢出利用卡（payload 构造与 nSEH/pop-pop-ret 布局，本卡只做流量侧的入侵判定，不含 payload 构造）。
- 关联 [[ctf-forensics-tomcat-manager-pcap-scan-basic-war-reverse-shell]]：pcap 还原入侵与反弹 shell 的同类取证卡；[[ctf-forensics-iot-pcap-rce-evidence-elf-sandbox-c2]]：HTTP 载荷 + 回连地址定位。
- 变体：其他被入侵流量特征——异常请求（超长/畸形/webshell 参数）+ 主机主动外连高端口 + 外网大量下发数据；反弹 shell 命令（`bash -i >& /dev/tcp/...`）可在回连流里直接看到。

## 检测与防御

- 应急/取证：设备/主机出现「内网服务主动外连某端口 + 对端回传大量数据」时，沿 pcap 回查入侵入口请求（畸形 HTTP/异常 GET、溢出 payload），再对该 Web 服务查公开漏洞并升级。
- 防守：升级修补该文件共享 Web 服务；WAF/IDS 拦截超长或乱码请求行；NDR 监测内网主机的反连行为。
