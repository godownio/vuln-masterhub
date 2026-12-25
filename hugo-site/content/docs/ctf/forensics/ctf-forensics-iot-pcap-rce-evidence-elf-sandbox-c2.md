---
id: ctf-forensics-iot-pcap-rce-evidence-elf-sandbox-c2
title: IoT 入侵流量取证：从 HTTP 对象定位命令注入的 RCE 接口，抽取 TCP 流中的 ELF 载荷经沙箱定位回连地址
type: scenario
domain: ctf
path: ctf/forensics
technique: iot-pcap-rce-evidence-elf-sandbox-c2
tags:
- forensics
- pcap
- iot
- command-injection
- elf
- mips
- sandbox
- c2
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T22:04:22+08:00'
  notes: 已对照原文与截图30-35核对：setSystemAdmin的AdminID反引号注入telnetd、setConfigUpload上传日志暴露历史交互、TCP流190导出MIPS ELF、安恒云沙箱报回连115.195.88.161；未复跑
url: /docs/ctf/forensics/ctf-forensics-iot-pcap-rce-evidence-elf-sandbox-c2/
draft: false
kb_aliases:
- 流量包找 RCE 接口
- AdminID 反引号注入
- TCP 流导出 ELF
- MIPS shellcode 沙箱
- pcap 回连地址定位
- setSystemAdmin 命令注入
---

## 一句话结论

IoT 设备被入侵后的 pcap 里，先用「导出 HTTP 对象」浏览接口：上传日志类请求可暴露攻击者上一轮操作的会话记录，`setSystemAdmin` 一类接口的 `AdminID` 参数出现反引号包裹的命令（如 `` a`telnetd` ``）即命令注入 RCE 证据；再在 Wireshark 中追踪可疑 TCP 流，把原始载荷按 ELF 头导出为二进制，经 IDA 确认是 MIPS shellcode 后丢进沙箱，即可得到硬编码的回连/C2 地址，拼出完整入侵链。

## 原理

- **HTTP 对象即攻击面清单**：Wireshark 的「导出 HTTP 对象」列出 pcap 中所有 HTTP 响应对象（含 multipart 上传）。上传 `*.log` 的 `setConfigUpload` 往往是设备自身的审计/调试日志，里面可能记录了攻击者上一轮的 exploit 交互（如 `give your data`/`give your payload`、执行 `id` 的 uid 输出）；而 `setSystemAdmin` 这类管理接口的请求体（`AdminID=`）出现反引号/分号包裹的命令名，说明设备把参数拼进 shell 执行，是 RCE 的直接证据。
- **ELF 藏在 TCP 流里**：攻击载荷可能通过单独的 TCP 连接传输（非 HTTP 体）。Wireshark「追踪 TCP 流」可看到裸二进制；以 `\x7fELF` 开头即为 ELF 文件，选择「显示数据和保存为原始数据」即可导出。
- **架构与载荷性质**：IoT 固件常为 MIPS（大/小端），导出的 ELF 在 IDA 中呈现 MIPS 指令与 syscall 调用（如 `li $v0, 0xFA2; syscall`），属于 shellcode/精简载荷而非完整程序。
- **沙箱提取 IOC**：把 ELF 交给在线沙箱（如安恒云沙箱、VirusTotal/CAPE）动态分析，报告会给出外联 IP/域名、DNS 查询、进程行为等 IOC；本例沙箱标出与未执行 DNS 查询的主机通信，回连地址即 C2。
- **为什么成立**：流量是被入侵设备的真实通信记录，HTTP 请求体与 TCP 载荷都是原始字节；ELF 沙箱执行会复现其网络行为，因此接口名与 C2 地址能作为入侵链的完整答案。

## 触发条件

- 提供包含设备管理接口流量的 pcap/pcapng，其中至少有一个可执行命令的参数未过滤（反引号/分号/管道）。
- 攻击载荷（ELF/shellcode）在 pcap 中以完整或可重组的 TCP 载荷存在。
- 载荷架构与沙箱支持的分析环境匹配；沙箱可联网/可动态执行。
- 需要还原「入侵点 + 外联地址」作为结论。

## 利用步骤

1. Wireshark 打开 pcap，统计/导出 HTTP 对象，列出接口与上传文件（本例：`setConfigUpload`、`setFirmwareUpgrade`、`setSystemAdmin`、octet-stream）。
2. 查看可疑请求体：`setConfigUpload` 上传的日志揭示历史会话；`setSystemAdmin` 的 `AdminID` 值出现反引号包裹的 `telnetd` 等命令，记录为 RCE 证据。
3. 对可疑 TCP 流右键「追踪 TCP 流」，查看载荷是否以 `7F 45 4C 46`（ELF）开头；若是，显示为原始数据并保存为文件。
4. 用 `file`/IDA 确认架构（本例 MIPS）与行为（shellcode、syscall、硬编码地址）。
5. 将 ELF 提交在线沙箱，读取「网络行为/IOC」栏，获得回连 IP/域名；与接口名一起构成入侵链结论。

## PoC

```text
# 1) Wireshark: File -> Export Objects -> HTTP，浏览对象列表与大小
# 2) 打开 setSystemAdmin 请求体：
POST /setSystemAdmin HTTP/1.1
...&AdminID=a`telnetd`&UserID1=&...&ConfigSystemAdmin=Apply
#    反引号包裹 telnetd -> 命令注入 RCE 证据

# 3) Follow TCP Stream（本例 stream 190），载荷以 \x7fELF 开头
#    Show data as: Raw -> Save as: payload.elf

# 4) file payload.elf / IDA：MIPS shellcode
# 5) 沙箱分析报告：外联 115.195.88.161
```

原文结论将该回连地址与发生注入的接口名组合为最终答案；卡内不复述具体 flag 值。

## 变体与关联

- pcap 中从 TCP 流提取文件（JPEG 等）的同类手法见 [[ctf-forensics-hexlines-wrpcap-tcpstream-jpeg]]、[[ctf-forensics-pcap-shell-history-base64-nc-image-exfil]]。
- 固件/二进制中提取 C2 与其配置见 [[code-analysis-reverse-firmware-backdoor-binary-upx-c2-extraction]]。
- 设备命令注入类漏洞（参数拼 shell）见 [[iot-protocol-mqtt-vin-hash-auth-set-vin-command-injection]]。
- 边界：载荷被分片/加密、TCP 流不完整、沙箱无法执行对应架构时，需要先重组/反编译静态分析。

## 检测与防御

- 防御：管理接口对参数做严格白名单（如仅允许数字/固定枚举），禁止 shell 拼接；上传接口与配置接口分离权限并记录审计。
- 检测：pcap/IDS 规则匹配 HTTP 请求体中的反引号、`$(`、`;`、`|` 与命令名组合；监控设备对外异常连接与上传大文件行为。
- 取证规范：保存原始 pcap 与导出的 ELF 哈希，记录沙箱报告时间与网络环境，避免动态分析引入新外联污染结论。
