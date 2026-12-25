---
id: web-generic-csrf-router-dns-setting-csrf-default-credentials-hijack
title: 老款家用路由器 DNS 设置页 CSRF + 默认口令：恶意页面重放改 DNS 请求，猜中 192.168.1.1 与 admin/admin（或受害者已登录后台）即把 DNS 改成攻击者地址
type: scenario
domain: web
path: web/generic/csrf
technique: router-dns-config-csrf-default-creds-hijack
tags:
- csrf
- router
- dns-hijack
- default-password
- mitm
- intranet
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1502
  verified_at: '2026-12-22T03:38:30+08:00'
  notes: '已对照原文全文核对：老款路由器改 DNS 的 CSRF 思路（原文直接称利用 CSRF 漏洞）、按路由器实际修改 DNS 数据包构造 payload、假设默认账号 admin/admin 与默认网关 192.168.1.1、把 DNS 改为 16.16.16.16、受害者当时已登录可省略猜口令、多份 payload 枚举不同口令/IP、当时成功率高、新款路由器取消默认密码等均与原文一致；原文未展开认证细节，卡片已按“CSRF 典型前提+原文引文”表述而非断言实现。小修正：原理段原句“靠 HTTP Basic 认证…浏览器自动带已保存 Basic 凭据”按原文改为 payload 带猜的口令或借已登录会话两种方式；检测段按原文改为“返回 IP 为当前 DNS 的 IP 或多个站点返回同一个 IP”。10 张配图均为同一 4659 字节域名停放 HTML（md5 全同，原图失效），卡片 PoC 标“无 PoC（配图未提供、不臆造）”合理，confidence=medium。domain=web 与 path 首段一致；cve: []；原文无版本，未设 affected_versions 正确。dedup 其余候选（AP 弱口令改 DHCP DNS、通用 CSRF 缺 token、登录 CSRF 等）非同链，new 成立；dup-scan 无涉及本卡 pair。未实测。'
url: /docs/web/generic/csrf/web-generic-csrf-router-dns-setting-csrf-default-credentials-hijack/
draft: false
kb_aliases:
- 路由器 DNS CSRF 劫持
- 网页改路由器 DNS
- 家用路由器 CSRF 改 DNS
- 192.168.1.1 DNS CSRF
- admin/admin 路由器 DNS 篡改
- CSRF DNS hijack router
---

## 一句话结论

老款家用路由器管理界面的“修改 DNS”请求缺少 CSRF 防护，攻击者在自己的网页里嵌入该请求的 payload（常配合默认账号 admin/admin 与默认网关 192.168.1.1，并可放多份 payload 猜不同口令/IP），受害者一访问，浏览器就向自家路由器发出改 DNS 请求；猜中或受害者当时已登录管理后台即把 DNS 改成攻击者地址（原文示例 16.16.16.16），实现流量劫持与篡改。

## 原理

- 原文直接称这类思路为“利用 CSRF 漏洞”：路由器管理后台的改 DNS 请求可被第三方网页跨站触发（无 CSRF token、不校验 Origin/Referer 是其典型前提，原文未展开具体认证方式）。凭据有两种带法：payload 里附上猜的账号口令（原文“用你猜测的密码和路由器 IP 去尝试修改 DNS”；对应老款基础的 HTTP Basic 认证方式，原文未展开），或受害者当时已登录路由器后台时直接借其会话（原文“payload 就可以省略猜测用户名密码的部分”）。
- 攻击者在公网可控页面中嵌入 payload——payload 按路由器实际“修改 DNS”请求构造（原文：“这个 payload 也是我根据路由器实际修改 DNS 的数据包构造的”，把 DNS 改成 16.16.16.16）。
- 命中前提是猜中账号口令与路由器 IP：老款设备普遍是默认 admin/admin、默认网关 192.168.1.1（原文称当时这类 CSRF 攻击成功率很高）。
- 若受害者恰好处于已登录自家路由器后台的状态，payload 可省略猜测用户名口令的部分，直接借其会话发请求。
- 页面可嵌入多份 payload，枚举不同密码与路由器 IP 以提高成功率。
- 成功后路由器下发的 DNS 被改成攻击者 DNS，后续域名解析可被重定向：原文列出的危害包括在网页返回包中植入广告、监控下载并替换为木马、监控某软件升级并替换升级包以植入远控。
- 演化：原文提到新款路由器已取消默认密码，首次使用时强制用户自设初始密码。

## 触发条件

- 目标是管理界面存在 CSRF 缺陷的老款家用路由器（修改 DNS 等设置请求无 CSRF 防护）。
- 路由器用默认凭据（如 admin/admin）、默认网关地址（如 192.168.1.1），或受害者当时已登录路由器管理后台。
- 受害者与路由器同网段、能访问 192.168.1.1，并被诱导打开攻击者托管的网页 URL。
- 攻击者控制恶意 DNS 服务器/流量转发服务器用于后续劫持。

## 利用步骤

1. 针对老款路由器盲猜管理地址 192.168.1.1 与默认凭据 admin/admin（可准备多组猜测）。
2. 抓取一台同款路由器“修改 DNS”的真实请求，按该请求把 DNS 值改为攻击者的 DNS 地址（原文示例 16.16.16.16），构造页面中的 payload。
3. 把 payload 嵌入攻击者托管在公网的网页，可同时嵌入多组（不同密码 × 不同路由器 IP）。
4. 若判断受害者已登录路由器后台，则 payload 可省去凭据猜测部分。
5. 将页面 URL 发给目标用户诱导点击；其浏览器向 `http://192.168.1.1/...` 发出 payload 请求（携带猜中的口令或受害者已登录的会话），DNS 设置被改。
6. 受害者之后域名解析经攻击者 DNS，可被引向钓鱼页或篡改流量。

## PoC

无 PoC（原文以配图给出 payload，配图未随文提供；正文只说明 payload 按路由器实际修改 DNS 的数据包构造、把 DNS 改为 16.16.16.16，未给出具体请求路径与参数，不臆造）。

## 变体与关联

- 与既有卡《内网 AP/路由器管理后台弱口令接管：改 DHCP 下发恶意 DNS 做钓鱼劫持》不同：那张是攻击者进内网后用弱口令直接登录后台改 DHCP/DNS；本卡是借受害者浏览器以 CSRF 远程改 DNS，触发与过程不同。
- 通用 CSRF 家族：无 token、无 Origin/Referer 校验的状态变更接口；受害者浏览器已登录路由器后台时，跨站请求会带上其登录态。
- 同类 DNS 劫持路径：路由器固件漏洞/弱口令被远程接管后改 DNS、ARP 欺骗、伪造 DHCP 服务器（原文 0x02/0x04 提及）。
- 检测侧对照：定期读本地 DNS 与可信白名单比对、ping 多个知名站点看是否解析到同一 IP（原文 DNS 劫持检测思路）。

## 检测与防御

- 路由器固件：修改 DNS 等设置接口加 CSRF token / 校验 Origin、Referer；取消默认口令并强制首次设初始密码；限制管理界面的跨站请求。
- 用户侧：改掉路由器默认口令与管理地址；不点来源不明链接；定期检查路由器 DNS 配置。
- 检测：用 `ipconfig -all`/`ifconfig` 读取本地 DNS 并与可信 DNS 白名单比对；ping 若干知名站点，若返回 IP 为当前 DNS 的 IP 或多个站点返回同一个 IP，可疑为 DNS 被劫持；监控 DNS 查询异常集中指向同一外部 DNS。
