---
id: iot-protocol-mdns-bonjour-service-forgery-mitm
title: mDNS/Bonjour 服务伪造中间人：注册同名 _ipp/_ipp-tls/_http 服务、应答 A 记录把服务解析到攻击机，诱导 mac 客户端连接并截获打印/协议数据
type: scenario
domain: iot
path: iot/protocol
technique: mdns-bonjour-service-forgery-name-conflict-mitm
tags:
- iot
- protocol
- mdns
- bonjour
- zeroconf
- mitm
- service-forgery
- printer
- dns-sd
- lan
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V946
  verified_at: '2026-11-18T02:57:48+08:00'
  notes: 已对照原文与全部17张图核对：PTR/SRV/TXT+A/AAAA 记录模型、三种欺骗手段(同名竞争约2秒一包、大量同名包使 mac 改注册'名称 (2)'、伪造 TTL=0 结束包)均与原文一致；实测截获证据(图11/12 raw 9100 收到 PostScript/CUPS filter、图15/17 IPP POST Content-Length 717/CUPS UA、图13 TLS Client Hello)核对无误。核验修正：PoC 注册命令原文实为 fucktrump _ipp-tls._tcp 280 与 testno1pp _ipp._tcp 1111(原文误混合)，_ipp-tls 证书校验表述已按原文'踩坑'改正。原文无 CVE、无受影响版本，未填。反射泛洪属 DoS 已排除未入卡。
url: /docs/iot/protocol/iot-protocol-mdns-bonjour-service-forgery-mitm/
draft: false
kb_aliases:
- mDNS 欺骗
- Bonjour 服务伪造
- dns-sd 注册服务
- 打印机中间人
- 同名服务竞争
- TTL=0 服务干扰
- _ipp-tls._tcp 伪造
---

## 一句话结论

mDNS/Bonjour 在局域网内用 UDP 5353 组播到 224.0.0.251 做零配置服务发现，服务由 PTR/SRV/TXT 记录加 A/AAAA 地址记录描述且无任何认证——任何同网段主机都能用 `dns-sd -R`（或自构数据包）注册一个与真实设备同名的服务（如 `_ipp._tcp`、`_ipp-tls._tcp`、`_http._tcp`），并以普通 DNS A 记录把实例名解析到攻击机 IP；受害者（典型为 macOS 的"打印机与扫描仪"等 Bonjour 客户端）在界面选中该服务后就会把数据发往攻击机端口，攻击机用 `nc` 即可截获打印文档（PostScript 原文 / IPP 请求）。实测中伪造同名打印机服务后，mac 的打印作业被完整发到攻击机 9100 端口。三种增强手段：同名包持续竞争、大量同名包顶掉原服务、伪造 TTL=0 结束包干扰原服务。

## 原理

- **mDNS 协议**：与 DNS 同构，运行在 UDP 5353，IPv4 组播 224.0.0.251、IPv6 组播 ff02::fb；无中心服务器、无认证，先应答者被信任。设备入网时广播自己的服务名、IP 与服务类型，主机名解析使用 `主机名.local` 域。无 DNS 的 Windows 环境中，名称解析依次尝试 mDNS、LLMNR（224.0.0.252）、NBT-NS（137 广播），均会暴露主机名。
- **服务记录模型**：注册一个服务生成三条记录——PTR（服务类型 → 实例名，如 `_ipp._tcp.local. PTR testno1pp._ipp._tcp.local`）、SRV（实例名 → 主机名:端口，如 `testno1pp._ipp._tcp.local SRV ... port 1111 target DESKTOP-XXXX.local`）、TXT（附加属性，可为空）；客户端的 A/AAAA 查询再按普通 DNS 方式把主机名解析成 IP。SRV 的 priority/weight 实际未参与解析，修改不生效。
- **TTL 与存活**：注册的服务带约 2 分钟 TTL，服务端每 1~2 分钟重发一次维持存活；退出时发 TTL=0 的包表示服务结束。
- **攻击为何成立**：客户端解析服务时无法分辨响应来自真实设备还是攻击者；PTR/SRV 把实例指向哪台主机、A 记录把主机解析到哪个 IP，完全由广播的包决定。攻击者只需伪造 PTR/SRV/TXT 并在 A 查询时回复自己的 IP，即可把服务"搬"到自己机器上。协议选择由服务类型决定：`xxx._ipp._tcp.local` 使用 IPP（HTTP 明文，端口任意），`xxx._ipp-tls._tcp.local` 会在握手后进入 TLS（自签证书），而大量网络打印机直接用 raw TCP 9100 发送 PostScript。主流打印协议为 LPD（Unix）、IPP（CUPS/Windows 互联网打印）与 raw TCP PostScript。
- **三种欺骗手段（均可实测）**：
  1. **同名服务竞争**：约每 2 秒发送一个同名服务广播（不要过快，过快会让 mac 重新注册改名），不顶掉原服务也能让客户端下一次解析拿到攻击机的记录——实测 mac 的打印地址被解析到攻击机，数据发到攻击机端口。
  2. **顶掉原服务**：大量同名服务包会使 mac 放弃原名、改注册 `名称 (2)._ipp._tcp.local`；攻击者用原名注册后，按原名查找的客户端自然解析到攻击机。Windows 的 Bonjour 行为不同：对同名冲突不回应、不改名（仍每 2 分钟例行广播），且其服务解析结果会被 mac 的同名回应覆盖——伪造 Windows 同名服务门槛更低，或利用 mac 覆盖 Windows 注册结果。
  3. **TTL=0 干扰**：伪造原服务的 TTL=0 结束包让解析者认为服务停止；对 mac 无法真正停掉（原服务会重新广播），只能造成服务不可用，用户可能重新搜索，此时伪造服务引导其连接。
- **影响面**：不只是打印机——Safari 旧版及第三方 zeroconf 扩展支持用 Bonjour 发现局域网 Web 服务（伪造 `_http._tcp` 可得 Web 中间人/钓鱼）；`_ssh._tcp` 可做 SSH 中间人；`_smb._tcp` 可与 NTLM relay 类攻击衔接。只要应用使用 Bonjour 发现服务，即可被同样思路伪造。

## 触发条件

- 攻击者与受害者处于同一局域网/广播域，能收发 mDNS 组播（UDP 5353），并可在攻击机监听实际服务端口。
- 受害者系统或应用使用 Bonjour/mDNS 发现服务并会主动连接选中的服务（macOS 的"打印机与扫描仪"、支持 zeroconf 的浏览器扩展、Bonjour SDK 应用等）。
- 攻击者知道（或可观察）受害者要查找的服务类型（如 `_ipp._tcp`、`_ipp-tls._tcp`）；可在受害者发起 PTR 质询时抢先应答。
- 若使用 `_ipp-tls._tcp`，客户端会发起 TLS 握手（实测 mac 发出 Client Hello）；原文将证书校验视作"踩坑"——不持有受信任证书时 TLS 无法完成、截获不到明文；raw 9100/`_ipp` 明文协议无此要求。

## 利用步骤

1. **观察查询**：在局域网用 Wireshark 过滤 `mdns`，或用 `dns-sd -B _ipp._tcp`（mac）/`avahi-browse`（Linux）观察受害者正在查询的服务类型与实例名（例：`_ipp_tls._tcp.local` 表示打印机发现）。
2. **注册伪造服务**：`dns-sd -R testno1pp _ipp._tcp . 1111` 或 `dns-sd -R fucktrump _ipp-tls._tcp . 280`（亦可用 `_http._tcp`，端口任选），得到 `Name now registered and active`；需要完全控制报文时用脚本直接构造并广播 PTR/SRV/TXT 三条记录。
3. **应答地址解析**：监听到受害者的 A/AAAA 查询后，回复 A 记录把实例名/主机名解析到攻击机 IP（脚本实现；dns-sd 注册在部分系统也会自动响应 A）。
4. **监听端口**：在注册时指定的端口上用 `nc -l -p <port>` 或自制 socket 监听（需要 TCP 握手成功；端口未开放时系统会回 RST 导致交互失败，因此必须真实监听）。
5. **等待连接并截获**：受害者在 UI 中选择该服务（如把 `testno1pp` 添加为打印机并打印 `hello.pdf`）后，TCP/协议数据发到攻击机；raw 9100 直接看到 PostScript 原文（含 PDF 标题、CUPS filter 等元数据），IPP 服务可看到完整 HTTP POST 与 `application/ipp` 属性（`printer-uri`、请求方 CUPS/UA 版本等）。
6. **增强命中率**：命中不了时叠加三种手段——持续同名广播（约 2 秒一个）、大量同名包迫使真实服务改名、伪造 TTL=0 结束包制造服务故障；注意客户端解析到的可能是真实服务的包，需要反复竞争。

## PoC

mac 侧注册/浏览命令：

```bash
# 注册伪造 HTTP 服务（同名竞争实验）
dns-sd -R fucktrump _http._tcp . 280
# 浏览服务
dns-sd -B _http._tcp
# 注册伪造 ipp-tls 打印机服务（原文实测）
dns-sd -R fucktrump _ipp-tls._tcp . 280
# 注册伪造 _ipp 打印机服务（原文实测，配合下方 IPP 截获）
dns-sd -R testno1pp _ipp._tcp . 1111
```

攻击机截获（raw 9100 PostScript）：

```bash
nc -l -p 9100
# mac 打印 hello.pdf 后收到：
# %!PS-Adobe-3.0
# %%Title: (hello.pdf)
# %%Creator: (351\204\350\247\210: cgpdftops CUPS filter)
# %%CreationDate: (Wednesday, October 21 2020 09:56:06 PDT)
# ...（PDF 经 CUPS 转成的 PostScript 全文）
```

IPP 服务截获（`_ipp._tcp` 或 `_ipp-tls._tcp`）：

```http
POST / HTTP/1.1
Content-Length: 717
Content-Type: application/ipp
Host: DESKTOP-LGQQ5JH.local:9100
User-Agent: CUPS/2.2.5 (Darwin 17.0.0; x86_64) IPP/2.0
Expect: 100-continue

<二进制 IPP 属性：attributes-charset=utf-8、printer-uri、requested-attributes 等>
```

脚本方式需自行生成三条记录并响应 A 查询；原文只演示了 dns-sd 与 nc 的完整实测流程（伪造服务被 mac 解析、添加、打印，数据到达攻击机端口）。

## 变体与关联

- **变体（其他服务）**：`_http._tcp` 伪造 Web 服务（旧版 Safari/第三方 zeroconf 浏览器）；`_ssh._tcp` 做 SSH 中间人；`_smb._tcp` 结合 NTLM relay；`_airplay`/`_raop` 等 Apple 服务同理。
- **变体（顶替策略）**：利用 Windows Bonjour 不响应同名冲突的特性，先伪造 Windows 服务的同名广播，再结束该服务，可在一段时间内让该服务"消失"，为伪造服务让路。
- **关联**：[[pentest-ad-responder-llmnr-nbtns-poison-netntlmv2-capture]]（LLMNR/NBT-NS 投毒同一广播域思想，本卡是服务发现层伪造）、[[pentest-recon-mdns-broadcast-service-enumeration]]（前置侦察）、[[iot-protocol-dlink-dir645-ssdpcgi-command-injection]]（SSDP/UPnP 同为局域网发现协议的攻防）。
- **边界**：受害者不主动使用服务则无数据可截；`_ipp-tls` 在强制校验证书的客户端上会被 TLS 拒绝；大量同名包触发的反射流量（发送 1 份收到多份）属于放大/DoS 效果，不在本卡利用范围。

## 检测与防御

- **检测**：局域网出现同一服务实例名的多个 PTR/SRV 响应、TTL=0 结束包风暴、非设备厂商 IP 响应 A 记录；Bonjour 调试日志中服务 IP 与既往不一致。
- **防御**：非必要不启用 Bonjour 服务发现（macOS 可在隐私设置限制本地网络访问、禁用打印共享发现）；打印统一走 IPPS 并校验证书、打印机 IP 固定并在客户端手动配置；网络侧做端口隔离/私有 VLAN 限制组播域；交换机开启 mDNS 代理与前缀管控。
