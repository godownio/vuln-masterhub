---
id: tools-burp-non-http-extension-proxifier-tcp-intercept
title: Burp Non-HTTP Extension + Proxifier HTTP 隧道：把 App 的非 HTTP TCP 流量接进 Burp 拦截、改包与重放
type: scenario
domain: tools
path: tools/burp
technique: burp-non-http-extension-proxifier-http-tunnel-tcp-intercept
tags:
- burp
- non-http-extension
- proxifier
- squid
- http-tunnel
- tcp
- traffic-interception
- app-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V964
  verified_at: '2026-11-18T08:18:35+08:00'
  notes: 已对照原文与6张图（01 插件 Server 127.0.0.1:3128/Listen 8080、02 Proxifier 规则 nc→Proxy HTTPS 127.0.0.1:8080 且 java/Localhost Direct、03 DNS Detect automatically、04 Burp v2020.9.1 TCP Intercept/History/Repeater 的 c2s/s2c、05 Android Wi-Fi 手动代理、06 代理设置界面）核对：Squid 3128→插件 8080→Proxifier HTTP tunnel 链路、DNS 坑、夜神/VirtualBox 代理、NoPE 对比均与原文一致；dedup 候选均为 related/new 非同链；工具类无组件受影响版本，affected_versions 为空正确；frontmatter 未混入 sources/source_url。未验证点：未实际搭建链路，插件在新版 Burp 的兼容性原文未涉及。
url: /docs/tools/burp/tools-burp-non-http-extension-proxifier-tcp-intercept/
draft: false
kb_aliases:
- Burp-Non-HTTP-Extension
- Non-HTTP Proxy Settings
- Proxifier HTTP 隧道转发 TCP
- TCP Intercept
- TCP History
- TCP Repeater
- 非 HTTP 流量抓包
---

## 一句话结论

Burp 只解析 HTTP，拦截不了硬编码 IP 的自定义 TCP 协议；用 Proxifier 的进程规则把目标 App 的 TCP 连接以 HTTP tunnel（CONNECT）方式转发到 Burp 的 Non-HTTP Extension 监听端口，该插件再经本地 HTTP 代理（如 Squid）把原始字节转发到真实服务器，即可在 Burp 新增的 TCP Intercept / TCP History / TCP Repeater 面板里查看、修改、重放非 HTTP 的 TCP 数据包；自建 DNS 方式的 NoPE 方案对特定应用/硬编码 IP 不便时，这条 HTTP 隧道链路更顺手。

## 原理

- **为什么需要插件**：Burp 原生只处理 HTTP/HTTPS，自定义二进制协议（原文示例是 netcat 起的原始 TCP 服务）不会进入 Proxy 的 HTTP History。Burp-Non-HTTP-Extension 在 Burp 里额外开一个 TCP 监听（Listen Port），把收到的字节按连接转发到配置的 Server Address:Server Port，从而把裸 TCP 流也纳入 Burp 的拦截与历史记录。
- **为什么中间要有 HTTP 代理**：Proxifier 只能经 HTTP/HTTPS/SOCKS 代理转发流量。所谓 HTTP tunnel，就是 Proxifier 先向代理发 HTTP CONNECT 指明目标 host:port，之后把原始 TCP 数据包在隧道里透传。插件本身监听的是这类带隧道语义的连接，所以它需要再指定一个上游 HTTP 代理来完成最终建连：链路为 `App TCP → Proxifier → HTTP tunnel → Non-HTTP Extension(8080) → HTTP tunnel → HTTP proxy(Squid 3128) → TCP → 真实服务器`。
- **DNS 的坑**：Proxifier 的 DNS 设置必须为 “Detect DNS settings automatically”，不要选 “Resolve hostnames through proxy”。因为部分 HTTP 代理不支持由代理做域名解析，选错会导致连接失败；Proxifier 直连自己解析时会分配只在运行期有效的 fake IP（0.*.*），这正是它能对硬编码 IP 之外的目标也建立 tunnel 的原因。
- **TLS 能力**：插件支持给隧道加 SSL（原文提示可用 Burp 的 CACert 生成 burp.p12，默认口令 changeit），即非 HTTP 的 TLS 协议也能在解密后进入 TCP 面板。

## 触发条件

- 目标 App/程序使用非 HTTP 的自定义 TCP 协议，且目标地址可能是硬编码 IP，NoPE 这类基于 DNS 的方案不适用。
- 分析机可运行 Burp Suite 并加载 Burp-Non-HTTP-Extension；可运行 Proxifier（Windows/macOS）；本地可起 HTTP 代理（Squid、mitmproxy 等）。
- 对目标 App 有授权测试/分析许可；能接受 TCP 会话超时重连带来的重放限制。

## 利用步骤

1. 在 Burp 的 Extender 中加载 Burp-Non-HTTP-Extension（summitt/Burp-Non-HTTP-Extension 的 release 包）。
2. 本地起 HTTP 代理：Squid 监听 `127.0.0.1:3128`，配置 `http_access allow all`（或使用 mitmproxy 等任意 HTTP 代理）。
3. 在插件的 Non-HTTP Proxy Settings 新增一条：Certificate HostName 填 `www.example.com`（证书用），Server Address `127.0.0.1`，Server Port `3128`（指向 Squid），Listen Port `8080`，并在列表中勾选启用。
4. Proxifier 新建代理：类型 `HTTPS`（即 HTTP CONNECT 隧道），地址 `127.0.0.1`，端口 `8080`。
5. Proxifier 新建规则：Applications 填目标程序（原文为 `nc`），Target Hosts/Ports 为 `Any`，Action 选刚才的代理 `Proxy HTTPS 127.0.0.1:8080`，放在 `Default` 规则之上。同时把 `java`/`javaw`（Burp 自身）设为 `Direct`、`Localhost` 设为 `Direct`，避免 Burp 出站流量被再次代理形成环路。
6. Proxifier 的 DNS 选项卡勾选 `Detect DNS settings automatically`。
7. 运行目标程序，Burp 出现 `TCP Intercept`、`TCP History`、`TCP Repeater` 选项卡；历史列表按 c2s/s2c 方向展示会话，可拦截修改后转发，也可送入 Repeater 重放（注意原会话可能已超时）。
8. 手机 App 场景：用夜神模拟器运行 App，在 Proxifier 里代理 VirtualBox 相关进程（VirtualBox、VBoxAutostart、VBoxBalloonCtrl、VBoxHeadless 等）的流量走同一代理；对代理不敏感的应用也可在 Android Wi-Fi 高级设置里手动填 HTTP 代理主机/端口，或用 Proxydroid、iOS 小火箭（Shadowrocket）强制走代理。

## PoC

无漏洞 PoC。最小可用配置如下：

```ini
# squid.conf 关键项
http_port 3128
http_access allow all
```

Burp Non-HTTP Extension 监听条目：

```text
Enable: true
Listen Port: 8080
Server Address: 127.0.0.1
Server Port: 3128
Certificate HostName: www.example.com
```

Proxifier 规则（自上而下）：

```text
java/javaw        Any  Any  Direct
Localhost         Any  localhost; 127.0.0.1; ::1; %ComputerName%  Direct
nc                Any  Any  Proxy HTTPS 127.0.0.1:8080
Default           Any  Any  Direct
```

## 变体与关联

- **NoPE 插件**：基于 DNS 让目标域名解析到本地、再在本地接管 TCP 连接，适合域名可解析的目标；对硬编码 IP 或只想代理单个应用的场景不如本链路方便，两者可互为替代。
- **上游代理可替换**：Squid 可换成 mitmproxy 等其他 HTTP 代理；插件到上游这一段仍是 HTTP tunnel。
- **移动端 HTTPS 抓包链路**：`Proxifier 进程规则抓 PC 微信小程序` 用 Proxifier 把 HTTPS 进程流量直接送到 Burp 的 HTTP 监听；本卡则是借 HTTP tunnel 把非 HTTP 的裸 TCP 送进 Burp 的 TCP 监听，Burp 侧看的协议层不同，属于并列手段而非同一条链。
- **代理检测绕过**：Android 应用做 VPN/系统代理检测时，需先绕过检测（透明代理、VPN 模式代理等）才能谈抓到 TCP 流量，可参考移动端相关卡片。

## 检测与防御

- 本卡是流量分析工具链，不是攻击载荷本身；在授权评估中主要用于二进制协议逆向与改包测试。
- 防守视角：App 若担心被中间人分析，可对自定义 TCP 协议叠加 TLS 并对服务端证书做固定（pinning），使 Burp 的 CACert 不被信任；同时对出站连接做代理特征与异常端口检测，可提高通过 HTTP 隧道抓取原始 TCP 流量的门槛。

## 备注

- 原文基于 Burp Suite Professional v2020.9.1 与旧版 Burp-Non-HTTP-Extension 演示；插件在较新 Burp 上的兼容性需现场确认。
- 原文为工具配置文章，无漏洞利用链，severity 按工具/分析类场景记为 low。
