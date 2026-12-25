---
id: mobile-android-app-stale-api-domain-hosts-rebind-capture
title: App 内置接口域名失效：Burp Hostname Resolution/本机 hosts 绑定目标 IP 恢复通信抓包
type: scenario
domain: mobile
path: mobile/android
technique: stale-api-domain-hosts-rebind
tags:
- mobile
- android
- burp
- proxy
- hosts
- mitm
- traffic-capture
- domain
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V965
  verified_at: '2026-11-20T07:15:28+08:00'
  notes: 已对照原文与图13核对：App请求域名:20000、Burp改目标后恢复访问、本机hosts绑定。修正原理与PoC：单独替换Host头不改变Burp出站连接目标，应使用Proxy→Options→Hostname Resolution或运行Burp的宿主机hosts；Android模拟器不读取宿主机hosts，直连流量需改模拟器内/system/etc/hosts或透明代理。未验证点：原文未给出具体域名/IP，HTTPS/SNI未涉及。
url: /docs/mobile/android/mobile-android-app-stale-api-domain-hosts-rebind-capture/
draft: false
kb_aliases:
- App域名失效抓包
- hosts绑定目标IP
- 改Host指向新服务器
- 模拟器hosts
- 客户端接口域名迁移
---

## 一句话结论

当 App 内置的接口域名已经解析不到可用服务（域名过期、客户换了服务器 IP、旧环境下线）时，不必修改 APK：在 Burp 的 Hostname Resolution（或在运行 Burp 的本机 hosts 中）把旧域名指向客户给的真实 IP，App 经代理发出的请求就会落到新服务器，即可继续正常抓包与测试。

## 原理

- App 的服务端地址通常硬编码在代码或配置中，不会随客户更换服务器而更新；旧域名可能仍能解析，但解析结果已不是当前业务服务器（常见于靶标更换 IP、域名未迁移）。
- HTTP 代理模式下，客户端把“域名:端口”写进请求行/`Host` 头，由代理侧完成 DNS 解析与转发：在 Burp 的 Proxy → Options → Hostname Resolution 把旧域名映射到目标 IP（或在拦截/重放时把请求行目标改成 IP），Burp 就会连到新服务器，客户端无需改配置。仅替换 `Host` 头只影响服务端虚拟主机路由，不会改变 Burp 出站 TCP 连接的目标。
- 另一种等效做法是在运行 Burp 的宿主机 `hosts` 中加 `目标IP 旧域名`：Burp 默认使用系统 DNS 解析，绑定后经代理的流量自然落到目标 IP。注意 Android 模拟器不读取宿主机 hosts：若 App 存在绕过代理的直连流量，需要改模拟器内 `/system/etc/hosts`（root）或用透明代理/iptables 强制接管，否则只有走代理的流量被恢复。
- 需要注意：`Host` 头决定服务端虚拟主机路由；若为 HTTPS，还会涉及 SNI 与证书校验——`Host` 改写可能触发证书告警或证书绑定（pinning），HTTPS 场景需确认 App 信任用户证书或改用透明代理方案。
- 该手法本质是“客户端寻址层劫持”，不修改应用即可恢复通信，属于移动端测试通路搭建技巧而非漏洞本身。

## 触发条件

- 能从手册、二维码或公开渠道获得 App 安装包，且 App 可正常安装运行。
- 能配置模拟器/真机代理到 Burp，且 App 的网络请求经过该代理（或可用透明代理/iptables 强制转发）。
- App 内置的域名当前不可用或指向错误服务器，而客户提供了新的真实 IP/域名。
- 目标为 HTTP，或 HTTPS 场景下 App 信任用户 CA、无证书绑定。

## 利用步骤

1. 在模拟器中安装 App，配置 Wi-Fi 代理指向 Burp，启动 App 观察请求；确认请求目标是某个域名与非标端口（如 `xxx.example.com:20000`）。
2. 解析该域名：若返回的 IP 上没有 Web 服务，询问/推断客户已更换服务器，拿到目标真实 IP。
3. 在 Burp 的 Proxy → Options → Hostname Resolution 增加“旧域名 → 目标 IP”映射（或在拦截/Repeater 中把请求行目标改为 IP），让 Burp 连到新服务器，确认响应正常。
4. 或在运行 Burp 的宿主机 `hosts` 文件增加 `目标IP 旧域名`（Burp 使用系统解析）；若 App 有绕过代理的直连流量，再改模拟器内 `/system/etc/hosts` 或用透明代理强制接管。
5. 用 `curl --resolve 旧域名:端口:目标IP http://旧域名:端口/接口` 先在命令行验证链路，再回到 App 操作，继续抓包、重放与漏洞测试。
6. 若为 HTTPS 且出现证书错误：安装 Burp CA 到系统证书目录，或确认 App 是否启用证书绑定；必要时用 Frida/Objection 绕过 pinning（另行评估授权范围）。

## PoC

```text
# Windows: C:\Windows\System32\drivers\etc\hosts
# Linux/macOS: /etc/hosts
203.0.113.10  old-api.example.com

# 命令行验证（不污染系统 DNS）
curl -v --resolve old-api.example.com:20000:203.0.113.10 \
  http://old-api.example.com:20000/api/MobileServiceAPI/Login
```

```text
# Burp Proxy → Options → Hostname Resolution（示意）
Hostname: old-api.example.com
IP:       203.0.113.10
# 或在拦截/Repeater 中把请求行目标改为 http://203.0.113.10:20000/...
# 仅替换 Host 头不会改变 Burp 的出站连接目标
```

## 变体与关联

- 变体：旧域名仍可注册/解析时，也可在 DNS 层把域名指到攻击者或目标服务器；或直接在 App 请求中用 `--resolve` 方式做批量验证。
- 变体：App 使用非 HTTP 协议（私有 TCP）时，需 Proxifier/Burp Non-HTTP Extension 等方案接管，见关联卡。
- 变体：HTTPS + 证书绑定场景可先用 `objection`/Frida 关闭 pinning，再走同样的域名/IP 重定向。
- 关联：[[tools-burp-non-http-extension-proxifier-tcp-intercept]]（非 HTTP 流量接入 Burp）、[[mobile-android-system-cacerts-openssl-subject-hash-push]]（系统证书注入）、[[mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy]]（代理被检测时的透明代理）。
- 边界：App 强制证书绑定且无法绕过、或接口使用 QUIC/私有加密协议时，单纯改域名解析/重定向不能恢复通信。

## 检测与防御

- 检测：服务端出现大量 `Host` 头为内网 IP/新 IP 但 SNI/域名仍旧的异常请求；同一账号请求来源与客户端指纹不一致；旧域名 DNS 查询异常。
- 防御：客户端配置远程下发服务端地址并做签名校验，避免硬编码过期域名；启用证书绑定与完整性校验；服务端对 `Host`/SNI 一致性做校验并监控异常改写。
- 运营：更换服务器时保留旧域名解析与跳转公告，避免客户端静默失败；下线旧环境时同步更新所有客户端配置。
