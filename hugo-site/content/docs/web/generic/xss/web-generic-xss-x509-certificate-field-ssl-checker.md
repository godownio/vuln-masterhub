---
id: web-generic-xss-x509-certificate-field-ssl-checker
title: SSL 证书检测站点 XSS：给自签 X.509 证书的 CN/O/OU 等字段填入 <script>，在线证书检查工具（Symantec SSL Toolbox）原样渲染字段值即在检测站源执行 JS
type: scenario
domain: web
path: web/generic/xss
technique: x509-certificate-field-html-injection-ssl-checker-xss
tags:
- xss
- x509
- ssl-certificate
- certificate-fields
- web-ui
- non-http-input
- injection
- third-party-render
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:44:29+08:00'
  notes: 已对照原文全文与截图核对：图03 Windows 证书查看器 Issued To/Issued By 的 CN/O/OU 六项均为 <script>alert(document.cookie);</script>、序列号 00:9B:62:20:1A:83:1C:04:33、有效期 19/01/2015–18/01/2017 与卡片一致；图04 ssltools.websecurity.symantec.com/checker/views/certCheck.jsp 的 Symantec SSL Toolbox 页面弹出 cookie 字符串（已按放大截图修正卡片引用的 cookie 名：s_pers=%20event69...、s_sv_112_p1=1@65@d/11964...、s_sess=%20s_cc%3Dtrue...，原稿误写为 s_sv_i[1]/s_cc）；原文未给出受影响版本（服务已修复），未设 affected_versions；Python 自签证书代码为示意性补充（卡片未声称出自原文）
url: /docs/web/generic/xss/web-generic-xss-x509-certificate-field-ssl-checker/
draft: false
kb_aliases:
- 证书字段 XSS
- X.509 字段 XSS
- SSL Certificate Tester XSS
- Symantec SSL Toolbox XSS
- 证书 CN XSS
- 证书字段未转义
- SSL 检查站 XSS
---

## 一句话结论

在线 SSL 证书检查服务会从给定 URL 拉取 x509 证书并展示其字段；若它完全信任证书内容、把字段值原样拼进 HTML（未转义），攻击者可自制一张 CN/O/OU 等字段全为 `<script>alert(document.cookie);</script>` 的证书并部署在自己 Web 服务器前端，再把该 URL 提交给检查服务（原文为 Symantec SSL Certificate Tester / SSL Toolbox）：服务解析证书时脚本在检测站源下执行，弹窗即检测站的 cookie 内容。

## 原理

- **证书字段是攻击者可控的非 HTTP 输入**：X.509 证书的 Subject/Issuer 字段（CN、O、OU 等）由证书申请/签发时任意填写（自签即可），SSL 检测服务通过 TLS 握手从攻击者服务器取回证书，再把各字段值显示在结果页上。
- **原漏洞形态**：Symantec 的免费在线服务 SSL Certificate Tester（SSL Toolbox，`ssltools.websecurity.symantec.com/checker/views/certCheck.jsp`）从给定 URL 的 x509 证书中提取并显示相应值，完全信任这些内容，没有对各个字段做安全过滤（作者三年前提交，文章发布时已修复）。
- **构造**：作者创建了一张各字段值均为 `<script>alert(document.cookie);</script>` 的 SSL 证书并装到 Web 服务器前端。Windows 证书查看器截图可见 Issued To 与 Issued By 的 Common Name (CN)、Organization (O)、Organizational Unit (OU) 六项全为该脚本（有效期 19/01/2015 – 18/01/2017，序列号 00:9B:62:20:1A:83:1C:04:33）。
- **触发**：该免费服务解析此证书时在结果页执行 JavaScript（截图：Symantec SSL Toolbox 页面弹出 cookie 字符串，含 `s_pers=%20event69...`、`s_sv_112_p1=1@65@d/11964...`、`s_sess=%20s_cc%3Dtrue...` 等）。
- **危害**：JS 在检测站（第三方可信站点）源下执行 → 可读取该站 cookie/会话、以受害者身份发起操作，或借该站信任与页面内容进一步利用；目标通常是来检测别人的证书安全/运维人员。

## 触发条件

- 存在在线证书检查/SSL 测评类 Web 服务，展示证书 Subject/Issuer 等字段却未做 HTML 转义（原文所述 Symantec 服务已修复；其它同类服务可能仍存在同型问题）。
- 攻击者可签发/自制任意字段值的证书（自签即可，字段内容不受 CA 限制）并部署在检查服务可访问的 Web 服务器前端。
- 检查站用户（受害者，例如要检测某 URL 证书的管理员）访问该 URL 的检测结果页；检测结果以浏览器 HTML 渲染。

## 利用步骤

1. 生成一张 Subject 与 Issuer 的 CN、O、OU 等字段值均为 `<script>alert(document.cookie);</script>` 的证书（自签即可）。
2. 把证书/私钥配置到自己的 Web 服务器前端（TLS 站点）。
3. 让在线 SSL 证书检查服务去检测该 URL（原文把 URL 填进 Symantec SSL Certificate Tester；攻击场景中诱导检查站用户/管理员提交该 URL）。
4. 检测服务拉取证书并在结果页列出 Issued To / Issued By 等字段，未转义的值被浏览器当 HTML 解析 → 脚本在检测站源下执行（截图弹窗显示 document.cookie）。
5. 实战将 `alert(document.cookie)` 换成窃取 cookie/发起同源请求的脚本。

## PoC

```python
# 示意：自签一张各字段均为脚本的证书（python cryptography）
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime

payload = '<script>alert(document.cookie);</script>'
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, payload),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, payload),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, payload),
])
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256()))
open("mal.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
```

```text
# 把 mal.pem 配到 Web 服务器前端；将站点 URL 提交给 SSL Certificate Tester / SSL Toolbox
# → 结果页渲染证书字段时弹窗显示检测站 cookie
```

## 变体与关联

- **同文章其它非 HTTP 输入 XSS**：PowerDNS Recursor QNAME（`web-generic-xss-powerdns-recursor-query-name-webui`）；源码文件名 → 静态分析 HTML 报告（`web-generic-xss-static-analysis-html-report-filename`）。
- **证书相关但不同层**：`web-generic-xss-safari-certificate-error-page-hostname-injection-cve-2018-4133`（浏览器证书错误页 hostname 注入）——本卡是第三方检测服务把证书字段渲染进网页。
- **同类面**：在线端口扫描、WHOIS、HTTP 头/网页快照检查、证书透明度查询、邮件头分析等"第三方查看器"把外部可控数据渲染进 Web 页的服务。
- **防御**：证书字段输出前 HTML 编码或仅用 textContent 插入；CSP 限制内联脚本；会话 cookie 设 HttpOnly。

## 检测与防御

- **防御**：展示证书字段（CN/O/OU、SAN 等）前做 HTML 实体编码，或纯文本展示；CSP 禁止内联脚本；设置 HttpOnly/SameSite cookie。
- **检测**：对证书字段中出现 `<`、`>`、`onerror`、`script` 等 HTML/JS 特征做告警/过滤；检查服务日志里带非常规字符的证书字段。
- **响应**：若使用同类在线检测服务，可用上述自签证书自测其字段渲染是否转义；确认存在即报给服务方，并避免在带敏感会话的浏览器中打开不可信证书的检测结果。
