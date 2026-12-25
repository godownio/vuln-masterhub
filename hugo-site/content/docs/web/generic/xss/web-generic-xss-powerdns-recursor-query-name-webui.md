---
id: web-generic-xss-powerdns-recursor-query-name-webui
title: PowerDNS Recursor 内建 Web 管理界面 XSS：把 <script> 作为 DNS 查询名（QNAME）发往递归服务器，Web 页展示查询记录时未转义即执行脚本
type: scenario
domain: web
path: web/generic/xss
technique: powerdns-recursor-query-name-webui-xss
tags:
- xss
- dns
- powerdns
- recursor
- web-ui
- qname
- non-http-input
- stored-xss
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:44:27+08:00'
  notes: 已对照原文全文与截图核对：图01 dig -t A "<script>alert(1)</script>" @192.168.0.151 返回 NXDOMAIN，QUESTION SECTION 回显 QNAME、SERVER 192.168.0.151#53、WHEN Sat Nov 18 13:25:04 PST 2017 均与卡片一致；图02 PowerDNS Recursor 4.0.4 状态页 192.168.0.151:8082 弹出 1；原文未给出受影响版本区间（4.0.4 仅演示实例），未设 affected_versions；卡片标注 QNAME 63/255 字节限制属通用 DNS 常识补充
url: /docs/web/generic/xss/web-generic-xss-powerdns-recursor-query-name-webui/
draft: false
kb_aliases:
- PowerDNS Recursor XSS
- DNS 查询名 XSS
- QNAME XSS
- DNS 日志 XSS
- 非 HTTP 输入 XSS
- dig 注入脚本
---

## 一句话结论

PowerDNS Recursor 的内建 Web 服务（状态/管理页）把客户端发来的 DNS 查询名（QNAME）等数据未做 HTML 转义就展示出来：攻击者向目标递归服务器发一条 QNAME 为 `<script>alert(1)</script>` 的查询（如 `dig -t A "<script>alert(1)</script>" @<recursor>`），管理员打开 Web 界面时该查询名被当作 HTML 解析，脚本在 PowerDNS Web 页面源（截图为 `192.168.0.151:8082`）下执行并弹窗 `1`。

## 原理

- **数据输入不来自 HTTP**：DNS 递归服务器处理任意域名的解析请求，查询名（QNAME）是攻击者完全可控的字符串。PowerDNS Recursor 会把解析活动记录/统计并展示在其内建 Web 界面（webserver，默认 8082 端口）上。
- **非域名字符也能进入 Recursor**：`dig -t A "<script>alert(1)</script>" @192.168.0.151` 能正常发出；截图显示 Recursor 在 QUESTION SECTION 原样回显该名字（`;<script>alert(1)</script>. IN A`，返回 NXDOMAIN，`SERVER: 192.168.0.151#53`、`WHEN: Sat Nov 18 13:25:04 PST 2017`），说明恶意 QNAME 已进入 Recursor 内部状态。
- **Web 界面未转义输出**：管理页把查询名（默认认为它只能是合法域名）直接渲染进 HTML，未做 HTML 编码 → 管理员刷新/打开状态页即触发 `<script>alert(1)</script>`（截图：PowerDNS 页面 Version: PowerDNS Recursor 4.0.4，页面弹出 `192.168.0.151:8082 says: 1`）。
- **与普通反射/存储型 XSS 的区别**：不需要诱导管理员点击特制链接，只要把恶意查询名"发进" DNS 解析器就完成了投递（存进 Recursor 的状态/日志），等查看 Web 控制台的人在浏览器中打开即触发——输入通道是 DNS 协议而非 HTTP 参数。
- **危害**：脚本在管理控制台同源执行，可读取/窃取该 Web 服务的会话与页面数据，或以管理员身份调用 Web 服务暴露的统计/管理功能（具体能力取决于该 Web 界面的接口与权限设置）。

## 触发条件

- 目标启用了 PowerDNS Recursor 的内建 Web 服务（webserver 监听 8082 或其它端口），且无访问限制/弱鉴权。
- 攻击者能向该 Recursor 发 DNS 查询（UDP/TCP 53 可达，内网递归服务器或对外解析服务均可）。
- Web 界面版本存在查询名未转义的问题（原文演示环境为 4.0.4 时期版本，原文未给出具体受影响版本区间）。
- 管理员/运维会在浏览器中查看该 Web 管理界面。

## 利用步骤

1. 找到目标 Recursor 的 Web 界面地址（如 `http://192.168.0.151:8082/`）。
2. 用 dig 发送恶意 QNAME 的查询：`dig -t A "<script>alert(1)</script>" @192.168.0.151`。
3. Recursor 记录并回显该 QNAME（返回 NXDOMAIN，QUESTION SECTION 含 `<script>alert(1)</script>`）。
4. 管理员刷新/打开 PowerDNS Web 页，`<script>alert(1)</script>` 被浏览器当 HTML 解析，弹窗 `1`。
5. 实战把 alert 换成窃取 cookie/向同源接口发请求的脚本；QNAME 单标签上限 63 字节、总长 255 字节，可用短 payload 或拆多个标签/多条查询。

## PoC

```bash
# Kali：把脚本放进 DNS 查询名（25 字节，未超单标签 63 字节限制）
dig -t A "<script>alert(1)</script>" @192.168.0.151
```

```text
;; QUESTION SECTION:
;<script>alert(1)</script>.      IN      A
;; SERVER: 192.168.0.151#53(192.168.0.151)
;; WHEN: Sat Nov 18 13:25:04 PST 2017
```

```text
# 浏览器打开 http://192.168.0.151:8082/（PowerDNS Recursor 4.0.4 状态页）
# → 弹出 alert: 192.168.0.151:8082 says: 1
```

## 变体与关联

- **同文章其它非 HTTP 输入 XSS**：X.509 证书字段 → SSL 检测服务（`web-generic-xss-x509-certificate-field-ssl-checker`）；源码文件名 → 静态分析 HTML 报告（`web-generic-xss-static-analysis-html-report-filename`）。
- **非典型输入 XSS 卡**：`web-generic-xss-upload-filename-stored`（文件名展示）、`web-generic-xss-wordpress-upload-error-filename-reflected-text-html`、`web-generic-xss-safari-certificate-error-page-hostname-injection-cve-2018-4133`。
- **同类面**：任何把外部协议数据（QNAME、PTR、RDATA、日志、主机名、User-Agent）渲染到 HTML 管理台的服务（DNS/防火墙/邮件网关/日志查看器）。
- **修复思路**：对输出做 HTML 转义而非试图过滤输入；Web 服务限制为 127.0.0.1/鉴权/ACL 访问；升级 PowerDNS Recursor。

## 检测与防御

- **防御**：对 Web 界面所有外部来源字段（QNAME、RDATA、统计项、日志行）做 HTML 实体编码；Web 管理界面只监听 127.0.0.1 或走 SSH 隧道，加认证与来源 ACL；及时升级 Recursor。
- **检测**：DNS 请求中出现 `<`、`>`、引号等非域名字符的 QNAME（抓包/DNS 日志/Recursor 日志）；8082 等管理 Web 端口暴露面扫描。
- **响应**：排查 Recursor 日志中的异常 QNAME、Web 访问日志与管理员浏览器 cookie 是否被窃取。
