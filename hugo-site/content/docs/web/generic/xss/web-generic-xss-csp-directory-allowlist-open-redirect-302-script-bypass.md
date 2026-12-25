---
id: web-generic-xss-csp-directory-allowlist-open-redirect-302-script-bypass
title: CSP script-src 目录级白名单被同目录开放重定向绕过：借 static/302.php?url= 跳到上传的 JS 文件执行，绕开仅允许 /static/ 的脚本源限制
type: scenario
domain: web
path: web/generic/xss
technique: csp-script-src-directory-whitelist-open-redirect-script-bypass
tags:
- xss
- csp
- script-src
- open-redirect
- allowlist
- 302
- same-origin
- csp-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1500
  verified_at: '2026-12-22T02:32:39+08:00'
  notes: 已对照原文核对：script-src 目录级白名单 http://127.0.0.1/static/、static/302.php?url= 开放重定向、上传内容为 JS 的 test.jpg（alert(1);//）302 跳转加载执行，机制与原文一致。dedup 与 script-src 'self' 下的上传 JS/JSONP 卡区分成立。
url: /docs/web/generic/xss/web-generic-xss-csp-directory-allowlist-open-redirect-302-script-bypass/
draft: false
kb_aliases:
- CSP 目录白名单 重定向绕过
- script-src 路径白名单 302
- CSP 白名单 开放重定向 加载 JS
- static 302.php CSP bypass
- CSP 目录白名单 绕过
- script-src 白名单目录 开放重定向
---

## 一句话结论

当 CSP 把脚本来源从 `'self'` 收紧到某个目录级白名单（如 `script-src http://127.0.0.1/static/`）时，只要该白名单目录内存在任意跳转（原文为 `static/302.php?url=` 开放重定向），就能让浏览器向白名单内的 `static/302.php` 发起脚本请求，再 302 到同域的可控 JS 文件（先在站内上传一个内容为 JS 的图片 `upload/test.jpg`，内容 `alert(1);//`），按白名单放行并执行重定向目标，目录级白名单 CSP 被绕过。

## 原理

- **CSP 的目录级脚本白名单**：原文示例 `Content-Security-Policy: default-src 'self'; script-src http://127.0.0.1/static/`——把脚本限制到指定源下的 `static/` 目录（比 `'self'` 更严，后者放行整站同源）。
- **白名单目录内的开放重定向**：`static/` 下有 `302.php`（`<?php Header("location: ".$_GET['url'])?>`），任何 `url` 参数都会被 302 跳转。
- **借重定向跳到可控 JS**：站内有上传入口时，先把 JS 内容当图片上传（`test.jpg`，内容 `alert(1);//`，落在 `upload/test.jpg`）；注入 `<script src="static/302.php?url=upload/test.jpg">`。浏览器按 CSP 校验初始 URL（`.../static/…` 在目录白名单内）→ 请求 `302.php` → 302 → 加载 `upload/test.jpg` 并按脚本执行。
- **绕过本质**：CSP 只对脚本请求的初始 URL 做白名单判断，位于白名单目录内的重定向端点把「白名单 URL」变成了跳板；只有目录内存在跳转、且站内有可控 JS 内容文件时成立。

## 触发条件

- 目标 CSP 的 `script-src` 是目录/路径级白名单（如 `script-src http://host/static/`），不是 nonce/strict-dynamic。
- 该白名单目录内存在可被利用的跳转（开放重定向/302/可控 URL）。
- 站内存在文件上传或内容可控的静态文件（用于放 JS 内容，如 `test.jpg`）。
- 浏览器会执行该内容为 JS 的响应（原文示例中直接可执行）。

## 利用步骤

1. 观察响应头：`Content-Security-Policy: default-src 'self'; script-src http://127.0.0.1/static/`（脚本仅限 `/static/` 目录）。
2. 在站内找一个可控文件上传，把 JS 写入图片文件并上传，得到 `upload/test.jpg`（内容 `alert(1);//`）。
3. 找白名单目录内的跳转，例如 `static/302.php?url=<任意>`，验证 `url` 可控。
4. 注入 `<script src="static/302.php?url=upload/test.jpg"></script>`：初始 URL 是白名单内的 `static/`，通过 CSP；`302.php` 返回 302 到 `upload/test.jpg`，浏览器按 JS 执行。
5. 利用执行后的 JS 外带数据（如 document.cookie）。

## PoC

`static/302.php`：

```php
<?php Header("location: ".$_GET['url'])?>
```

上传的 `test.jpg`（内容就是 JS）：

```
alert(1);//
```

注入点：

```html
<script src="static/302.php?url=upload/test.jpg"></script>
```

## 变体与关联

- `web-generic-xss-csp-self-uploaded-js-same-origin-script`：`script-src 'self'`（全站同源）时直接把上传的头像 JS 当同源脚本加载；本卡是目录级白名单 + 目录内 302 的绕法。
- `web-generic-xss-csp-self-jsonp-callback-bypass`：同源 JSONP 回调绕过 script-src 'self'。
- `web-generic-xss-csp-allowlist-*` 系列（白名单 CDN 上的 AngularJS/JSONP/GTM 等）：白名单域被第三方可控端点绕过。
- `web-generic-open-redirect-upload-html-whitelisted-domain-chain`、`web-generic-open-redirect-trusted-chain-terminal-js-injection-phishing`：开放重定向 + 上传/可信域链路的其它利用方式（本卡是把白名单目录内的重定向端点当作 script-src 白名单跳板）。
- `web-generic-xss-csp-whitelist-hijacked-subdomain-script`、`web-generic-xss-csp-wildcard-subdomain-hex-ip-host-bypass`：wildcard 子域白名单绕过。
- 边界：如果浏览器/服务端对 302 响应做 nosniff、禁止跨 MIME 执行脚本，或目录内没有跳转、站内无可控文件时，该链失效；原文示例为 2017 年前后环境。
- 同类思路也可把目录内任意「输出可控内容」的端点当成脚本源（如反射参数、CSRF 到同源等）。

## 检测与防御

- **脚本白名单尽量用 nonce/strict-dynamic**，而不是目录级 path allowlist；path allowlist 只对初始 URL 校验。
- 清掉白名单目录内的开放重定向/跳转端点；重定向参数只允许白名单目标或编码处理。
- 文件上传只放独立静态域（无 CSP 同源脚本能力）、强制 `Content-Type`/`X-Content-Type-Options: nosniff`/`Content-Disposition: attachment`；不要允许上传内容被当脚本解析。
- 检测：CSP 报告中 `script-src-elem` 对 `static/302.php` 的加载；`static/*.php?url=` 的 302 响应；同源 `upload/*.jpg` 被 `script` 标签引用。
