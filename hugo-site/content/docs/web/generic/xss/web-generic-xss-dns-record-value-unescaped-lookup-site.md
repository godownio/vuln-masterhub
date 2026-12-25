---
id: web-generic-xss-dns-record-value-unescaped-lookup-site
title: DNS 记录值 XSS：把 <script> 载荷写进自己域名的 CNAME/MX 记录值，第三方 DNS 查询网站未转义渲染查询结果，就在查询站域名下执行脚本
type: scenario
domain: web
path: web/generic/xss
technique: dns-record-value-unescaped-lookup-site-xss
tags:
- xss
- dns
- cname
- mx
- record-value
- lookup-site
- non-http-input
- unescaped-output
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1515
  verified_at: '2026-12-22T08:11:55+08:00'
  notes: 已对照原文全文与本地图 01.png 核对：DNS 记录值写 <script>alert(/xss/)</script>（-p ... -y CNAME，dig 显示 CNAME 记录值含载荷），第三方 DNS 查询站未转义渲染记录值，在查询站源弹出 /xss/ alert（图中可见），且有多个来源 IP 持续查询该记录；构成可复用场景→手法；已清除截图涉及查询站品牌与工具/仓库名，grep 无残留；原文无版本号；dedup 仅自身与 related（PowerDNS QNAME WebUI 卡、DNS 缓存投毒等），非重复，--force 理由成立。
url: /docs/web/generic/xss/web-generic-xss-dns-record-value-unescaped-lookup-site/
draft: false
kb_aliases:
- DNS 记录值 XSS
- CNAME 记录值 XSS
- 记录值注入 XSS
- DNS 查询站 XSS
- DNS record value XSS
- 记录污染 XSS
- 非 HTTP 输入 XSS DNS 记录
---

## 一句话结论

自控域名的 DNS 记录值可以写成任意字符串：把 `<script>alert(/xss/)</script>` 作为某子域的 CNAME（或 MX）记录值，当第三方「DNS 查询」网站把查询结果（记录类型 + 记录值）原样拼进结果页 HTML 且未做转义时，该载荷就在查询站自己的域名下执行（原文以某第三方 DNS 查询站页面为例，截图显示查询 `test.<域名>` 时页面弹出 `/xss/` 告警）。

## 原理

- **记录值完全可控**：DNS 的 CNAME 记录「目标主机名」/ MX 记录「邮件服务器」等字段本质是任意字符串，攻击者拥有域名即可以在管理面板或自建 DNS 中把记录值设成 HTML/JS 载荷（原文用工具 `-p "<script>alert(/xss/)</script>" -y CNAME` 返回带载荷的 CNAME 记录）。
- **输入源不是 HTTP 参数**：载荷经 DNS 协议进入第三方网站的数据流（站方程序去查询该域名 → ANSWER SECTION 里的记录值），并非来自 URL 参数或表单；只针对 HTTP 输入做过滤/转义的站点容易漏掉。
- **输出点未转义 → XSS**：DNS 查询类工具站（DNS 查询/Whois/域名信息页）通常把 `dig` 输出解析成表格或纯文本展示；若直接把记录值拼进 HTML（`innerHTML`、拼串模板），`<script>` / 属性闭合载荷即被浏览器执行，执行上下文是**查询站的源**（其 Cookie/会话/同源接口）。
- **为什么有杀伤力**：DNS 查询站是公共高流量站点，任何人（或站方批量任务）查询攻击者域名都会触发；脚本可窃取查询站 cookie、以查询站身份发请求、或重定向/弹窗钓鱼。
- **原文证据**：`dig test.<域名>` 的 ANSWER SECTION 显示 `CNAME <script>alert\(/xss/\)</script>test.<域名>.`；截图（文章标示为 0day 示例）中某 DNS 查询页面弹出 `/xss/` alert，后台 DNS 日志显示多个不同来源 IP 在查询该记录值（原文称「dns 记录污染」）。

## 触发条件

- 攻击者拥有可修改 DNS 记录的域名（自建权威 DNS 或面板）。
- 存在把 DNS 记录值未转义渲染到 HTML 的第三方 DNS 查询站点/工具（原文案例为某第三方 DNS 查询站页面）。
- 有人（受害者或站方抓取程序）在该站查询攻击者的域名，且页面在浏览器中执行。
- 记录类型选择：CNAME/MX 等记录值为纯文本/主机名字段；部分站点对记录类型有白名单展示。

## 利用步骤

1. 用自己的域名/自建 DNS 为某子域（如 `test.<域名>`）设置 CNAME（或 MX）记录，记录值填 XSS 载荷：`<script>alert(/xss/)</script>`。
   - 若用自建 DNS 工具：`sudo ./main.py -p "<script>alert(/xss/)</script>" -y CNAME`，对 `test.<域名>` 的查询返回该 CNAME 值。
2. `dig test.<域名>` 自测：ANSWER SECTION 应显示 `CNAME <script>alert(/xss/)</script>test.<域名>.`。
3. 打开第三方 DNS 查询网站，查询 `test.<域名>`（原文截图：查询该域名的 DNS 查询页）。
4. 观察页面渲染：若记录值未转义，alert 弹出（截图证据）。
5. 换利用载荷（cookie 外带、同源接口请求等）进行进一步利用。

## PoC

```text
# 让 test.<域名> 返回含 XSS 载荷的 CNAME 记录值（原文工具用法；也可直接在 DNS 面板配置）
sudo ./main.py -p "<script>alert(/xss/)</script>" -y CNAME

dig test.example.com
;; ANSWER SECTION:
test.example.com.  0  IN  CNAME  <script>alert(/xss/)</script>test.example.com.
```

```text
# 在第三方 DNS 查询站点查询该域名 → 记录值被未转义渲染 → 在查询站源弹窗：
  { alert('/xss/') }   （原文截图）
```

## 变体与关联

- 同族「非 HTTP 输入 → Web 页面未转义 → XSS」：[[web-generic-xss-powerdns-recursor-query-name-webui]]（把 `<script>` 写进 DNS 查询名 QNAME 打 PowerDNS Recursor 自带 Web 管理界面）；本卡输入是 DNS **记录值**（CNAME/MX），受害页面是第三方 DNS 查询站，输入源/受害方均不同。
- 同类思路可套到其他「第三方查询/展示外部数据」的站点（whois 字段、域名注册信息、站点信息查询等）——凡把外部可控文本拼进 HTML 的查询工具站都是候选。
- 关联同文章另一功能：[[web-generic-ssrf-authoritative-dns-encoded-subdomain-internal-ip-fuzz]]。
- 反向关联（防御视角）：DNS 记录扫描/情报平台渲染记录值时的 XSS 修复即 HTML 实体编码 + textContent。

## 检测与防御

- 站点侧（查询平台）：对 DNS 记录值等一切外部数据在输出前做 HTML 实体转义（用 `textContent`/框架自动转义），不要信任任何记录字段；加 CSP 限制内联脚本。
- 检测：对查询结果为 DNS 记录值的页面做 XSS 扫描（把 `<script>`/`"` 写进测试域名记录值）；页面输出中出现 `CNAME`/`MX` 等行附近的 `<`、`<script`、`onerror=` 等告警。
- 攻击面提醒：DNS 查询/Whois 类第三方工具站点应把记录值当纯文本展示，不要用 innerHTML 拼接外部查询结果。
