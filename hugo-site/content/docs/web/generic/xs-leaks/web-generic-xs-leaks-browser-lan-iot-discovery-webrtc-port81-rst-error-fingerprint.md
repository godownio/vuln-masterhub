---
id: web-generic-xs-leaks-browser-lan-iot-discovery-webrtc-port81-rst-error-fingerprint
title: 浏览器端局域网 IoT 设备发现：WebRTC 取内网 IP + 81 端口 RST/超时探活 + HTML5 端点错误消息指纹
type: scenario
domain: web
path: web/generic/xs-leaks
technique: browser-lan-iot-discovery-webrtc-rst-timing-error-fingerprint
tags:
- xs-leaks
- browser
- webrtc
- lan
- iot
- port-scan
- timing
- fingerprint
- same-origin-policy
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:22:46+08:00'
  notes: 已对照原文核对：WebRTC 取本地 IP、81 端口活跃设备 TCP RST/非活跃超时、35 个 GET 端点（另有 8 个 POST）按 HTML5 错误消息指纹识别 7 类设备、Safari fetch 全超时/Edge 不暴露详细错误/Chrome 缓存 DNS、DNS 重绑定 /hello.php 响应变化判定及 6 条防御建议均与原文一致；无 PoC 已注明；无比赛名泄漏，domain 与 path 一致，原文无组件受影响版本。
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-browser-lan-iot-discovery-webrtc-port81-rst-error-fingerprint/
draft: false
kb_aliases:
- 浏览器发现局域网设备
- WebRTC 取本地 IP 扫内网
- 81 端口 RST 探活
- HTML5 错误消息设备指纹
- 基于 Web 的 IoT 设备发现
---

## 一句话结论

恶意网页无需装任何东西，就能在受害者浏览器里发现其局域网 IoT 设备：先用 WebRTC 拿到本机内网 IP 推断网段，再向网段内所有 IP 的 81 端口发请求——活跃设备会立即回 TCP RST（请求快速失败）、不活跃 IP 则超时，用"快速失败 vs 超时"做端口探活；对活跃 IP 逐个套用 HTML5 预收集的 35 个 GET 端点，靠浏览器暴露的 HTML5 错误消息差异判定是哪款设备（Chromecast、Google Home、智能电视、智能开关、摄像头之一）。

## 原理

- **WebRTC 取内网 IP**：页面 JS 通过 RTCPeerConnection 的 ICE candidate 拿到受害者本机内网 IP → 推断本地网段。
- **81 端口 RST/超时探活**：81 端口很少使用；对网段内每个 IP 的 81 端口发请求，活跃设备的 TCP 栈会立刻回 RST（浏览器请求快速失败），不活跃 IP 的请求会等到超时 → 用耗时/失败快慢做存活判定（浏览器侧时序 oracle，不依赖读响应）。
- **错误消息指纹**：研究团队用 Raspberry Pi AP 抓设备流量，收集了 35 个 GET 端点（另有 8 个 POST 端点）；对活跃 IP 用 HTML5 请求逐个访问这些端点，根据浏览器暴露的错误消息差异（HTML5 错误文案/类型），把 IP 映射到 7 款被测设备之一。
- **浏览器差异**：Safari 的 fetch 全部超时（所有 IP 判为不活跃）；Edge 不暴露详细 HTML5 错误消息（识别不了设备）；Chrome 缓存 DNS 并忽略低于阈值的 TTL。
- **后续控制**：取得设备 IP 后用 DNS 重绑定绕过同源策略（把短 TTL 域名从攻击者 IP 重解析到设备 IP）→ 页面 JS 与设备 HTTP 应用同源，可重启 Chromecast/Google Home/智能电视/智能开关、录制音视频。
- 该发现阶段假设受害者会访问攻击者页面；攻击面在于"用户认为 DMZ/内网设备安全"的前提被打破：攻击者已通过受害者浏览器进入其内网。

## 触发条件

- 受害者用支持 WebRTC 且能拿到本地 IP 的浏览器（研究验证 Chrome、Firefox 可用；Safari/Edge 不行）。
- 局域网中有开本地 HTTP 服务的 IoT 设备（研究 15 台里 7 台有本地 HTTP 服务器）。
- 能诱使受害者访问攻击者控制的页面，且页面允许向本地网段发请求（混合内容/Private Network Access 策略未拦）。
- 能推断局域网网段（来自 WebRTC 的本地 IP）。

## 利用步骤

1. 页面 JS 用 WebRTC（RTCPeerConnection + ICE）取得本地 IP，得到候选网段。
2. 对网段内所有 IP 的 81 端口发请求，按"立即失败（RST） vs 超时"筛出活跃 IP。
3. 对活跃 IP 逐个用 35 个 GET 端点发 HTML5 请求，按错误消息判定设备型号。
4. 接入 DNS 重绑定（短 TTL 域名、轮询仅存于攻击者服务器的资源如 /hello.php，响应从 "hello" 变为 404 即重绑定成功）获得同源访问，进而控制设备。

## PoC

无 PoC（原文为研究成果综述，未给出可运行的扫描脚本/载荷代码）。

## 变体与关联

- 通用 DNS 重绑定（短 TTL/多 A 记录/交互式重绑定）见 `web-generic-dns-rebinding-sop-bypass-interactive-cache-flood-websocket`；产品类（Ethereum geth、MLflow 等）DNS 重绑定卡在 web/generic/cors。
- WebRTC 泄露 IP 的另一面（攻击者溯源/蜜罐）见 `pentest-recon-webrtc-ice-candidate-proxy-real-ip-leak`。
- 同类浏览器侧跨站探测 oracle 见本目录（xs-leaks）其他卡（iframe onload 错误 oracle、timing oracle 等）。

## 检测与防御

- 原文对策：用户可禁用 WebRTC；路由器 DHCP 把地址分到另一子网（如 /16）减少被枚举；DNSMASQ 过滤 DNS 应答中的 RFC1918 地址；IoT 厂商校验 Host 头（非 RFC1918 私有地址的 Host 拒绝访问本地接口）；DNS 提供商 DNSWall 之类过滤私有 IP 应答；浏览器厂商限制公网页面访问私有 IP 范围。
- 另外：本地设备接口加认证/CSRF 保护、启用 PNA 相关策略、避免设备暴露无鉴权 HTTP 接口。
