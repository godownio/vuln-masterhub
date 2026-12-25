---
id: iot-belkin-surf-upnp-addportmapping-newremotehost-strcpy-stack-overflow
title: Belkin SURF 路由器 UPnP AddPortMapping 的 NewRemoteHost 未校验 strcpy 进 0x20 栈缓冲区，覆写 $ra 执行 shellcode（未认证 RCE）
type: scenario
domain: iot
path: iot/protocol
technique: upnp-addportmapping-newremotehost-strcpy-stack-overflow
tags:
- iot
- router
- belkin
- upnp
- soap
- mips
- stack-overflow
- strcpy
- rce
cve: []
affected_versions: Belkin N150 (F9K1001)、Belkin N300 (F9K1002)；验证于 Belkin N300 (F7D2301v1)
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:38:34+08:00'
  notes: 已对照原文及 12 张截图逐张核对：AddPortMapping/NewRemoteHost strcpy 进 0x20 栈缓冲区、0x80178C90 附近反汇编、EPC/RA=0x41414141 崩溃日志、13 处 strcpy 同根因、无 ASLR/canary 均与原文一致；原文未给完整 RCE 利用脚本（仅 PC 控制验证），未独立复现；dedup 与同固件 DNS 代理/后门卡及 Huawei HG532 UPnP 卡均不同链，dup-scan 无涉及 pair。
url: /docs/iot/protocol/iot-belkin-surf-upnp-addportmapping-newremotehost-strcpy-stack-overflow/
draft: false
kb_aliases:
- Belkin SURF UPnP 栈溢出
- NewRemoteHost 栈溢出
- WANPPPConnection SOAP 溢出
- AddPortMapping 缓冲区溢出
- Belkin N300 RCE
---

## 一句话结论

Belkin SURF 路由器（Belkin SuperTask! RTOS）的 UPnP `WANPPPConnection:1` 服务在处理 `AddPortMapping` 等 SOAP 操作时，把攻击者可控的 `NewRemoteHost` 参数用 `strcpy()` 盲目复制进固定 0x20 字节的栈缓冲区，可覆写函数返回地址；固件未启用 ASLR 与栈 canary，攻击者用 shellcode 地址覆盖 `$ra` 即可在 LAN 侧未认证执行任意代码。

## 原理

UPnP 服务（`/upnp/control?WANPPPConnection`）解析 SOAP XML 后，把 `<NewRemoteHost>` 节点内容当作 C 字符串交给 `strcpy()` 写入栈上固定大小的缓冲区（原文称 0x20 字节），全程不校验参数长度。

- 反汇编中可见诸如 `addiu $a0, $sp, ...` 把栈缓冲区地址放进 `$a0`、`$a1` 指向 `NewRemoteHost` 源串，随后 `jal strcpy`；MIPS 分支延迟槽里紧跟的 `move $a1, $s1` 在跳转后才执行，所以看起来在 `jal` 之后的装参指令实际属于本次调用。
- 超长 `NewRemoteHost` 覆盖保存的寄存器与返回地址。原文用 0x41（'A'）填充做验证，崩溃日志显示 `EPC -> 0x41414141`、`RA -> 0x41414141`（TLB refill exception），证明返回地址受攻击者控制。
- 同一 UPnP 服务处理流程中存在 13 处同根因的 `strcpy` 调用（对应 `AddPortMapping`、`GetSpecificPortMappingEntry`、`DeletePortMapping` 等 SOAP 操作，通过级联 if-else 分支可达），属于一类漏洞而非单点。
- 固件未观察到 ASLR、栈 canary 等利用缓解，因此无需信息泄露/绕过，直接把返回地址换成 shellcode 地址即可执行任意代码（可用性取决于 shellcode 放置位置是否可控，原文未给出完整 shellcode 布局）。

## 触发条件

- 目标为 Belkin SURF 系列路由器（原文研究并验证 Belkin N150 F9K1001 / N300 F9K1002 / N300 F7D2301v1 上的 Belkin SuperTask! RTOS 固件）；
- 目标开启了 UPnP 服务，攻击者位于可访问 UPnP 控制接口的本地网段（UPnP 面向 LAN 客户端）；
- 无需认证。

## 利用步骤

1. 确认目标 UPnP 控制端点可达（样例为 `POST /upnp/control?WANPPPConnection`，SOAPAction 为 `urn:schemas-upnp-org:service:WANPPPConnection:1#AddPortMapping`）。
2. 构造 SOAP 请求，把 `<NewRemoteHost>` 填成超长填充（先用 0x41 探边界并定位返回地址偏移）。
3. 观察串口/崩溃日志：`EPC`/`RA` 变成 0x41414141 即确认溢出与偏移。
4. 计算 shellcode 地址，将返回地址改为该地址，重新发送恶意 SOAP 请求触发代码执行。
5. 同处理器内的 `GetSpecificPortMappingEntry`、`DeletePortMapping` 等操作为同根因变体，可换 SOAP 动作重试。

## PoC

最小验证请求（触发崩溃、观察返回地址被控制为 0x41414141）：

```http
POST /upnp/control?WANPPPConnection HTTP/1.1
Host: 192.168.2.1
Accept-Encoding: identity
Content-Length: 1070
SOAPAction: "urn:schemas-upnp-org:service:WANPPPConnection:1#AddPortMapping"
Content-Type: text/xml

<?xml version="1.0" ?>
<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"
 xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
 <s:Body>
  <u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANPPPConnection:1">
   <NewRemoteHost>AAAAAAAAAA...(超长 'A' 填充)...</NewRemoteHost>
  </u:AddPortMapping>
 </s:Body>
</s:Envelope>
```

完整 RCE PoC：无公开完整利用；原文描述为把返回地址覆写为 shellcode 地址（原文未提供 shellcode 布局）。

## 变体与关联

- 变体：同一 UPnP 服务处理器中共 13 个 `strcpy` 溢出点（`AddPortMapping` / `GetSpecificPortMappingEntry` / `DeletePortMapping` 等 SOAP 操作），根因与利用方式相同。
- 关联卡片：[[iot-protocol-huawei-hg532-upnp-deviceupgrade-command-injection]]（另一款路由器的 UPnP SOAP 处理缺陷，但为命令注入而非栈溢出）。
- 关联手法：同固件的 `dnsproxy` 处理特制 DNS 报文 `memcpy` 栈溢出、`upgrade.exe` 的 multipart boundary 溢出，说明该产品缺乏安全开发生命周期实践。

## 检测与防御

- 检测：LAN 内出现 `Content-Type: text/xml` 且 `SOAPAction` 指向 `WANPPPConnection` 服务的异常长（数百字节以上）`NewRemoteHost` 字段；路由器串口/日志出现 `EPC 0x41414141` 类异常。
- 缓解：禁用 UPnP（FBI 等机构亦建议禁用 UPnP）；在固件中对 `NewRemoteHost` 等 SOAP 字段做长度上限校验并改用 `strncpy`/边界检查的拷贝；启用栈 canary 与 ASLR；该产品已停产无补丁，建议更换设备。
