---
id: ctf-forensics-pcap-post-2xx-upload-webshell-attacker-ip
title: PCAP HTTP 上传攻击溯源：用 POST 并集 2xx 过滤定位 webshell 落地与使用，锁定攻击者 IP
type: scenario
domain: ctf
path: ctf/forensics
technique: pcap-post-2xx-upload-webshell-source-ip-trace
tags:
- ctf
- forensics
- pcap
- http
- wireshark
- webshell
- traceback
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1137
  verified_at: '2026-12-13T08:57:34+08:00'
  notes: 已对照原文全文与14/14图核对：fig09 Wireshark中39.168.5.60先POST /upload.php(image/jpeg)2xx后反复POST /uploads/hacker.php，锁定攻击者IP与原文一致；2xx过滤为原文code==20笔误的合理修正；无比赛名与source字段
url: /docs/ctf/forensics/ctf-forensics-pcap-post-2xx-upload-webshell-attacker-ip/
draft: false
kb_aliases:
- 流量溯源攻击者 IP
- pcap 找攻击 IP
- POST 过滤定位上传
- webshell 上传流量分析
- HTTP 攻击链溯源
---

## 一句话结论

明文 HTTP 的 pcap 溯源题里，用 `http.request.method=="POST" || http.response.code>=200 && http.response.code<300` 过滤出"有提交、且成功"的请求，按时间排列即可看到攻击链：先 `POST /upload.php`（伪装成 `image/jpeg` 的文件上传），随后反复 `POST /uploads/hacker.php`（上传落地的 webshell 被使用）；这条会话的客户端源 IP 就是攻击者，而只碰过上传接口、从未使用落地脚本的 IP 是扫描噪声。

## 原理

- **过滤策略**：GET 静态资源占绝大多数，直接看全量流量会被淹没；POST 代表"有提交动作"，2xx 代表"服务器接受了这次提交"（上传成功、登录成功、命令执行返回 200）。两者的并集既保留攻击动作又保留成功痕迹，扫描/爆破失败（4xx）被自然排除。
- **上传型 webshell 的流量特征**：先有一个文件上传请求（`POST /upload.php`，`Content-Type` 常被伪装成 `image/jpeg`/`multipart/form-data`），返回 2xx 表示落地成功；紧接着出现对上传目录下脚本文件（如 `/uploads/hacker.php`）的 POST/GET——这个"上传接口成功 + 立即访问新脚本"的组合就是 webshell 利用的签名。
- **锁定源 IP**：在 Wireshark 中按会话/时间线把请求行与源地址对齐，webshell 使用请求的客户端地址即攻击者；若中间有 NAT/代理，以请求的源地址与响应包目的地址互相印证。同一 IP 在上传成功后持续与落地脚本交互，是区分真实攻击者与"也尝试过上传接口"的扫描器/其他队伍的关键。
- **为什么可行**：HTTP 明文未加密，URI、方法、响应码、源/目的地址全部可见；攻击链是顺序事件，上传成功是必要前提，webshell 使用是确认落地的强证据。

## 触发条件

- 题目提供明文 HTTP 的 pcap/pcapng（或可用已知方法解密），并要求溯源攻击者 IP/攻击方式。
- 流量中存在文件上传接口与上传目录下脚本的后续访问。
- 需要区分多个同样访问过上传接口的 IP（扫描噪声 vs 实际利用者）。

## 利用步骤

1. 用显示过滤器筛出提交与成功请求：`http.request.method=="POST" || http.response.code>=200 && http.response.code<300`。
2. 按时间排序查看请求行，记录每个 POST 的源 IP、URI、Content-Type 与响应码。
3. 找"上传接口 2xx"之后紧跟的"访问上传目录脚本"（如 `/uploads/xxx.php`）的请求，确认 webshell 落地与使用。
4. 把该请求序列的客户端源 IP 与响应包目的 IP 交叉核对，确定攻击者 IP；检查同一 IP 是否还有探测/爆破等前序行为。
5. 需要更多证据时右键 Follow HTTP/TCP Stream 查看上传内容与命令参数，或提取上传文件名、UA 等特征。

## PoC

```bash
# 命令行快速列出时间、源/目的 IP、方法、URI 与响应码
tshark -r attack.pcap -Y 'http.request.method=="POST" || (http.response.code>=200 && http.response.code<300)' \
  -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.response.code
```

Wireshark 显示过滤等价写法：

```text
http.request.method=="POST" || (http.response.code>=200 && http.response.code<300)
```

## 变体与关联

- HTTPS 流量需先获取 keylog/私钥解密，或改为基于连接五元组与包长/时序的侧信道分析。
- 除 IP 外，题目还可能要求提交 webshell 路径、上传文件名、UA 或后续命令；用 `tcp.stream eq N` 跟流即可提取。
- 与 Tomcat 面板入侵类 pcap 题的区别：本场景聚焦"上传点 + 落地脚本使用"这一最短攻击链，不涉及扫描器指纹或认证爆破。
- 若攻击链经过多层代理，需要结合 X-Forwarded-For 头与 NAT 映射确定真实客户端地址。

## 检测与防御

- 服务器侧：上传目录禁止脚本解析（`php_flag engine off`、独立存储域），上传接口校验类型与内容并记录来源 IP。
- 流量侧：对"上传接口 2xx 后立即访问同目录脚本"的序列告警；WAF/日志保留完整请求行与响应码，便于事后溯源。
