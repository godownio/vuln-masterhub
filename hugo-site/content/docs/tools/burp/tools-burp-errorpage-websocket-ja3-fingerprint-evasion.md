---
id: tools-burp-errorpage-websocket-ja3-fingerprint-evasion
title: Burp 特征对抗：报错页、Sec-WebSocket-Extensions 缺失与 JA3 TLS 指纹的消除/伪装
type: scenario
domain: tools
path: tools/burp
technique: burp-errorpage-websocket-ja3-evasion
tags:
- burp
- proxy-detection
- anti-detection
- ja3
- tls-fingerprint
- websocket
- evasion
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1050
  verified_at: '2026-12-10T18:53:54+08:00'
  notes: 已对照原文全文与图01-15逐张核对：报错页Suppress Burp error messages、WS头Strip Sec-WebSocket-Extensions取消勾选后permessage-deflate恢复、JA3默认49套件与burp-awesome-tls前后哈希8bd06f43到cd08e314均与原文及截图一致；http端点探测节已merge至既有tools-burp-favicon-proxy-detection-removal核实覆盖；dedup仅new非同链；未复跑
url: /docs/tools/burp/tools-burp-errorpage-websocket-ja3-fingerprint-evasion/
draft: false
kb_aliases:
- Burp 报错页指纹
- Suppress Burp error messages in browser
- Sec-WebSocket-Extensions 剥离
- Strip Sec-WebSocket-Extensions headers in incoming requests
- Burp JA3 指纹
- burp-awesome-tls
- Use custom protocols and ciphers
---

## 一句话结论

除探测 `http://burp` 外，目标/安全设备还可通过三条旁路识别 Burp：请求失败时浏览器显示 Burp 自带错误页（"Burp Suite Professional / Error / An unknown error occurred."）、WebSocket 握手缺少 `Sec-WebSocket-Extensions` 头（Burp 默认剥离）、TLS Client Hello 用 Java 全量协议与套件（49 个 cipher，JA3 哈希固定且与浏览器差异明显）。对应在 Burp 设置中勾选 `Suppress Burp error messages in browser`、取消 `Strip Sec-WebSocket-Extensions headers in incoming requests`、改用自定义协议套件或 burp-awesome-tls 扩展伪装浏览器 JA3，并用 `ja3.py` 对 pcap 对比前后哈希验证。

## 原理

- 报错页指纹：上游连接失败、域名解析失败等场景下，Burp 会向浏览器返回自带错误页，页面标题/正文含 "Burp Suite Professional" 与 "An unknown error occurred"，是流量经过 Burp 的直观标识；在 Burp `Settings > Tools > Proxy > Miscellaneous` 勾选 `Suppress Burp error messages in browser` 后不再向浏览器返回该页面。
- WebSocket 头指纹：浏览器发起 WebSocket 握手时通常携带 `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits`；Burp 默认勾选 `Strip Sec-WebSocket-Extensions headers in incoming requests`，经代理的握手会被删除该头。服务端对比同一客户端直连与经代理握手的头差异，即可判定代理存在、甚至识别为 Burp。取消该勾选后头被保留，指纹消失。
- TLS/JA3 指纹：JA3 把 Client Hello 中的 TLS Version、Cipher Suites、Extensions 等字段拼接后取 MD5，作为客户端实现指纹。Burp 默认 `Use all supported protocols and ciphers of your Java installation`，会发送 49 个 cipher 的 Client Hello（含 TLS 1.2 与 Java 全量套件），与常见浏览器差异明显，JA3 固定（原文测得 `8bd06f4341a65d44a68bd2cef7cbedc6`）；在 `Settings > Network > TLS` 选 `Use custom protocols and ciphers` 勾选与浏览器一致的少量套件，或安装 burp-awesome-tls 扩展劫持 Burp 的 HTTP/TLS 栈伪装浏览器 JA3（原文使用后哈希变为 `cd08e31494f9531f560d64c695473da9`），均可改变指纹。
- 为什么成立：检测方观察的是流量元数据与协议头（缺失的扩展头、Client Hello 参数、错误页内容），与应用层加密无关；只要 Burp 的默认行为偏离真实浏览器，就可被稳定指纹化，关闭对应选项或伪装后特征消失。
- 边界：服务端若同时比对 HTTP/2 帧指纹、UA、请求头顺序、TCP 特征，仅处理上述三项仍可能被识别；burp-awesome-tls 只伪装 TLS，HTTP 层行为仍需另行处理。

## 触发条件

- 目标站点/安全设备部署了代理/Burp 特征检测（页面探测 `http://burp`、服务端验 WS 头、TLS 指纹比对等），影响正常抓包测试。
- 检测点涉及报错页回显、WebSocket 握手头、TLS Client Hello 中至少一项。
- 测试者能修改 Burp 设置或安装扩展。

## 利用步骤

1. 确认检测面：用 `http://burp/favicon.ico` 等页面探测确认站点在识别 Burp；对使用 WebSocket 的业务分别抓取浏览器直连与经 Burp 的握手包，对比 `Sec-WebSocket-Extensions` 是否存在。
2. 关闭报错页回显：`Settings > Tools > Proxy > Miscellaneous` 勾选 `Suppress Burp error messages in browser`。
3. 保留 WebSocket 扩展头：同一设置页取消 `Strip Sec-WebSocket-Extensions headers in incoming requests`，重新握手确认请求包含 `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits`。
4. 处理 TLS 指纹：`Settings > Network > TLS` 选择 `Use custom protocols and ciphers`，仅勾选与目标浏览器一致的协议/套件；或安装 burp-awesome-tls 扩展伪装浏览器 JA3。
5. 验证：抓取经 Burp 的 pcap，用 `python ja3.py burp.pcapng` 比对前后 JA3 哈希；重访目标确认不再被跳转/阻断。
6. 若仍被识别，继续排查 HTTP/2 帧指纹、UA 与头顺序、`http://burp` 端点等其他特征。

## PoC

```text
# 1) 报错页指纹（经 Burp 的失败请求在浏览器显示）
#    "Burp Suite Professional  Error  An unknown error occurred."
# 规避: Settings > Tools > Proxy > Miscellaneous
#       [x] Suppress Burp error messages in browser

# 2) WebSocket 握手头指纹
# 浏览器直连: Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits
# 经 Burp 默认: 该头缺失
# 规避: 取消勾选 [ ] Strip Sec-WebSocket-Extensions headers in incoming requests

# 3) JA3 TLS 指纹
# 默认: Use all supported protocols and ciphers of your Java installation -> 49 cipher 套件
# 规避: [x] Use custom protocols and ciphers，或 burp-awesome-tls 扩展伪装浏览器 JA3
python ja3.py burp.pcapng
# 原文实测: 使用前 8bd06f4341a65d44a68bd2cef7cbedc6 -> 使用后 cd08e31494f9531f560d64c695473da9
```

说明：以上为原文在 Burp 设置界面与 Wireshark/ja3.py 截图中验证的流程，本库未复跑；JA3 哈希随 Burp/Java 版本与所选套件变化，仅作对比示例。

## 变体与关联

- `http://burp`/`http://burpsuite` 端点探测（favicon onload、证书页）及其删除 favicon、代理例外、关闭 Web 接口等规避见 [[tools-burp-favicon-proxy-detection-removal]]，与本卡属同一场景的不同检测通道。
- 变体：TLS 指纹还可叠加 HTTP/2 SETTINGS/伪头顺序指纹（见 [[pentest-recon-http2-client-fingerprint]]）与 TCP/IP 栈特征，形成多层一致性检测。
- C2 场景的 JA3 伪装思路可参考 [[pentest-c2-behinder-ja3-tls-fingerprint-evasion]]；其他抓包工具（mitmproxy/Charles/Fiddler）同样有各自端点与 TLS 指纹。
- 边界：站点采用服务端多信号综合判定（UA+TLS+行为）时，单一通道消除不足以完全免检。

## 检测与防御

- 防守方检测：服务端将 TLS JA3/JA4 与 UA/客户端类型比对，识别"UA 声称浏览器但 JA3 为 Java/Burp 默认"；校验 WebSocket 握手头完整性与分布；页面侧可用 `http://burp` 资源探测（但仅作辅助信号）。
- 防御边界：客户端指纹只应作为风控辅助信号，不能替代服务端鉴权与业务防护；对自动化/代理测试的真正防线是权限、风控与异常行为检测。
- 测试方自检：改动后重新抓包验证特征是否消失；注意 JA3 哈希随版本漂移，需按目标浏览器实际套件核对。
