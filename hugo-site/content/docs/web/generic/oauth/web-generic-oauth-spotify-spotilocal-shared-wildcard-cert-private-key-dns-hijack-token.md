---
id: web-generic-oauth-spotify-spotilocal-shared-wildcard-cert-private-key-dns-hijack-token
title: Spotify 客户端内置 *.spotilocal.com 通配符证书私钥（所有用户同一份）：任意用户可冒充该域 TLS 身份，再经 DNS 劫持把 spotilocal.com 指到攻击者，即可解密读走带 OAuth token 的本地控制请求 → 账号接管
type: scenario
domain: web
path: web/generic/oauth
technique: spotilocal-shared-wildcard-private-key-dns-hijack-oauth-token
tags:
- web
- oauth
- token-theft
- dns-hijack
- mitm
- tls
- wildcard-certificate
- spotify
- local-service
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T21:42:34+08:00'
  notes: 已对照原文及图06核对：*.spotilocal.com 通配符证书（DigiCert SHA2 Secure Server CA，2014-11-28 至 2017-12-06）私钥内置且各用户共享、作者公开私钥推文、DNS 不可信→劫持完成 TLS MITM 截 OAuth token、拿 token 可用户账户完整权限、证书已移除/域名不存在等均与原文一致；原文未给版本号，PoC 为截图材料非脚本。
url: /docs/web/generic/oauth/web-generic-oauth-spotify-spotilocal-shared-wildcard-cert-private-key-dns-hijack-token/
draft: false
kb_aliases:
- '*.spotilocal.com 私钥'
- spotilocal 通配符证书 私钥 泄露
- 客户端内置共享证书私钥
- DNS 劫持 本地服务 域名 OAuth token
- Spotify OAuth token 截获
- 本地域名 HTTPS 中间人
---

## 一句话结论

Spotify 客户端把 `*.spotilocal.com` 的通配符 TLS 证书私钥内置在每个用户的客户端里（所有人共享同一份私钥），因此任何用户都能在自己的机器上出示该域的合法证书；攻击者再配合同一网络下的 DNS 劫持（伪造 Wi-Fi 热点 / Captive Portal 等）把 `spotilocal.com` 的解析指向自己，就能完成 TLS 中间人、解密并读取 Spotify 发往该本地域且携带 OAuth token 的请求，拿 token 接管账号。

## 原理

- **背景信任模型**：Spotify 桌面客户端在本机提供 web 控制服务，`spotilocal.com` 正常解析到 `127.0.0.1`；带用户认证 token 的请求经 HTTPS 发往该域（文章称请求里带认证 token 可控制播放）。浏览器/客户端之所以信任这段“自己到自己”的 HTTPS，靠的是 `*.spotilocal.com` 的证书。
- **共享私钥**：文章称逆向 Spotify 客户端发现，Spotify 给每个用户都分发了同一份证书私钥（“Spotify 实际上给每一个单独的用户都分配了所有的密钥，这些密钥允许他们证明自己是 spotilocal.com”）。作者把该通配符证书私钥公开到了推特（附图证书：Issued to `*.spotilocal.com`，Issued by DigiCert SHA2 Secure Server CA，Valid from 28/11/2014 to 06/12/2017）。
- **DNS 不可信 → 劫持才能凑成 MITM**：`spotilocal.com` 只在 DNS 回答里是 127.0.0.1；DNS 无认证。攻击者在同网段（开放 Wi-Fi、伪造热点、WiFi Pineapple、Captive Portal）冒充 DNS 应答，把 `spotilocal.com` 指到自己的 IP；因为手里有通配符私钥，TLS 握手也能通过，于是能解密请求内容 → 得到受害者的 Spotify OAuth token。
- **拿到 token 之后**：作者说该 token 能拿到用户账户的完整权限（他用它在他人设备上放歌等）。作者也强调没有 DNS 劫持时，单靠网页嵌入官方播放器即可向本地控制服务发指令（见关联卡），但那条路拿不到别人的 token。
- **边界**：要在受害者同一网络做 DNS 劫持；且文章时点后该证书/域名已被处理（“现在这个证书已经被移除了”）；`spotilocal.com` 现在也不存在。文中未给完整 PoC 代码，也承认“不知道 OAuth token 具体还能访问什么”。

## 触发条件

- 目标使用带本地控制服务的 Spotify 客户端版本（`*.spotilocal.com` 证书 + 共享私钥内置在客户端）。
- 攻击者与受害者处于可控网络（开放 Wi-Fi / 可伪造 DNS 应答 / 能 DNS 劫持的环境）。
- 受害者客户端向 `spotilocal.com` 发起带 OAuth token 的 HTTPS 请求。
- 攻击者已提取该通配符证书私钥（从客户端逆向可得，或被公开后人人可得）。

## 利用步骤

1. 从 Spotify 客户端逆向提取 `*.spotilocal.com` 的通配符证书 + 私钥（文章作者已公开；证书有效期 2014-11-28 → 2017-12-06）。
2. 在受害者所在网络做 DNS 劫持（伪造同名开放热点 / WiFi Pineapple / 劫持 Captive Portal 的 DNS 应答）。
3. 对 `spotilocal.com` 的 DNS 查询回复攻击者 IP；用窃取的证书 + 私钥与客户端完成 TLS 握手。
4. 解密并记录客户端/浏览器发往 spotilocal.com 的请求，提取其中携带的 OAuth token。
5. 用该 token 访问用户账户（作者示例：在用户设备上播放音乐）。

## PoC

原文未给脚本/抓包 PoC，只给了证书信息与公开私钥的截图。关键材料（来自原文截图，作为记录）：

```text
Certificate Information
  Issued to:   *.spotilocal.com
  Issued by:   DigiCert SHA2 Secure Server CA
  Valid from:  28/11/2014 to 06/12/2017
推特原文（2017-01-24 截图）：
  "a late christmas present: private key, wildcard certificate for Spotify's *.spotilocal.com. enjoy"
```

原文亦引用 2014 年的旧文说明 `spotilocal.com` 指向 127.0.0.1、请求控制本地播放。

## 变体与关联

- 同一 Spotify 本地服务的另一条路（不需要 DNS 劫持）：嵌入官方 embed 播放器 iframe 跨站调用本地控制服务，见 [[web-generic-csrf-spotify-spotilocal-local-control-embed-iframe-csrf]]。
- 同类 DNS 劫持 / 伪造热点 MITM：[[pentest-initial-access-wifi-evil-twin-captive-portal-psk-phishing]]、[[mobile-android-deeplink-http-cookie-sync-dns-hijack-cookie-theft]]、[[pentest-lateral-movement-arp-dns-hijack-mitmproxy-transparent-intercept]]、[[iot-vehicle-wifi-evil-twin-auto-reconnect-mitm]]。
- 通用 OAuth token 泄露卡：[[web-generic-oauth-token-theft-postmessage-proxy-page]] 等。
- 变体：凡是在客户端里硬编码“服务端域名”的 TLS 私钥（或共享客户端证书）的场景，都等于把该域的 TLS 身份发给所有人；再叠加 DNS 劫持即可 MITM。此思路与“本地服务域名→127.0.0.1 的 HTTPS”架构绑定。

## 检测与防御

- 不要把服务端域名的 TLS 私钥打进客户端；如必须客户端侧证书，用每装机独立证书/密钥。
- 本地服务域名不要走公网 DNS 信任：不做 DNS 依赖，用 `127.0.0.1` 直连/Unix socket 或先验证明（pinning/本地随机 token）。
- 浏览器/客户端侧：HSTS/证书固定；网络侧警惕伪造热点与 Captive Portal 的 DNS 应答（DoH/DoT 只能缓解）。
- 检测：异常 DNS 应答（spotilocal.com 解析到非 127.0.0.1）、证书指纹与预期不一致、同一网络出现与合法证书一致的伪造端点。
