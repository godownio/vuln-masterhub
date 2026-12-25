---
id: web-generic-xss-email-filter-validate-quoted-localpart-svg-xss
title: 邮箱字段只做 FILTER_VALIDATE_EMAIL 校验并原样回显：用 RFC 822 引号包裹 local part 的合法邮箱 "<svg/onload=alert(1)>"@x.y 通过校验触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: email-validator-quoted-localpart-svg-onload-xss
tags:
- php
- xss
- filter-var
- email-validation
- rfc822
- input-format
- svg-onload
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1347
  verified_at: '2026-12-17T05:43:04+08:00'
  notes: 已对照原文全文与图 01-03 核对：邮箱字段仅做 FILTER_VALIDATE_EMAIL 格式校验、未加引号的 <svg/onload=alert(1)>@x.y 返回 INVALID、RFC 822 双引号包裹 local part 的 "<svg/onload=alert(1)>"@x.y 通过校验并弹窗，payload 与原文一致；原文未涉及具体软件版本，未设 versions；PoC 为按原文 payload 整理的 URL/期望响应，未实测。
url: /docs/web/generic/xss/web-generic-xss-email-filter-validate-quoted-localpart-svg-xss/
draft: false
kb_aliases:
- FILTER_VALIDATE_EMAIL XSS 绕过
- 邮箱格式校验 XSS
- RFC822 quoted local part XSS
- email 输入受限 XSS
- quoted-string local part @domain XSS
---

## 一句话结论

当应用用 PHP `filter_var($email, FILTER_VALIDATE_EMAIL)`（或等价 RFC 邮件地址校验）只做"格式是否合法"的判断、随后把 email 原样拼进 HTML 回显时，可用 RFC 822 允许的双引号包裹 local part 写一个合法邮箱：`"<svg/onload=alert(1)>"@x.y`。它通过邮箱校验，浏览器却把 `<svg onload=alert(1)>` 当标签执行，形成 XSS。

## 原理

- `FILTER_VALIDATE_EMAIL` 校验的是 RFC 邮件地址语法，不是安全过滤：校验失败返回 `INVALID`，通过则原样保留输入。
- RFC 822/5322 允许 addr-spec 的 local part 写成 `quoted-string`（双引号包裹）；quoted-string 内可以是几乎任意可打印 ASCII 字符（含 `<`、`>`、`/`、`=`、`(`、`)` 等），因此 `"<svg/onload=alert(1)>"@x.y` 是完全合法的邮箱地址。
- 未加引号的 local part 不允许这些字符，所以直传 `<svg/onload=alert(1)>@x.y` 会返回 INVALID（原文图 02）；加双引号后校验通过（图 03）。
- 成立的关键仍是输出侧：应用把通过校验的 email 直接拼入 HTML（如 `Your email is ...`），未做 HTML 实体编码；浏览器解析出 `<svg onload=...>` 标签并执行事件。

## 触发条件

- 输入字段为 email，服务端仅做 `filter_var(..., FILTER_VALIDATE_EMAIL)`/RFC 格式校验，非法输入被拒。
- 校验通过的内容被原样输出到 HTML 上下文（无 `htmlspecialchars` 等编码），且该 email 在页面/邮件/后台列表中被渲染。
- 受害者打开含该值的页面（反射或存储均可）。

## 利用步骤

1. 找到只接受 email 格式的输入点（表单、查询串参数），确认非法格式返回 INVALID。
2. 尝试未加引号的 `<svg/onload=alert(1)>@x.y` 被拒（说明校验基于 RFC 语法）。
3. 用双引号包裹 local part：`"<svg/onload=alert(1)>"@x.y`，通过校验。
4. 页面回显该 email 时，`<svg onload=...>` 被浏览器当作标签执行。

## PoC

```text
https://target/input-formats.php?email="<svg/onload=alert(1)>"@x.y
```

```text
期望响应片段：Your email is "<svg/onload=alert(1)>"@x.y
浏览器弹出 alert(1)
```

## 变体与关联

- 载荷可换成任意不含双引号的 HTML/事件片段，如 `"<img src=x onerror=alert(1)>"@a.b`、`"<svg/onload=confirm(1)>"@x.y`；域名部分需满足校验（如 `x.y`），字符数充盈即可。
- 同一 RFC quoted local part 特性在其它 sink 的复用：SSTI（`web-generic-ssti-email-localpart-quoted-filter-validate-bypass-twig`）、PHP `mail()` 第五参数注入（`web-php-rce-mail-additional-parameters-sendmail-x-log-webshell`）。
- 关联：其它仅做格式校验不转义的输入域绕过（长度固定 key、URL 校验放行 javascript: 伪协议，见同目录相关卡）。

## 检测与防御

- 输出侧：任何上下文都按 HTML 实体编码（`htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`）、模板默认转义；email 只放在文本节点，属性里要双引号包裹并编码。
- 不要把格式校验函数当净化；校验通过 ≠ 安全。
- 检测：请求参数含 `"<` 开头或 `"@` 结尾的 email 形式；回显页面出现未编码的 `<svg`/`<img` 等标签。
