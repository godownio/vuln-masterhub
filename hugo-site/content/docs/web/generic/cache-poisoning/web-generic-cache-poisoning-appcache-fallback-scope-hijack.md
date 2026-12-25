---
id: web-generic-cache-poisoning-appcache-fallback-scope-hijack
title: AppCache FALLBACK 未限制清单作用域：用户内容路径下的 manifest 把站点根路由劫持到攻击者页，Cookie Bomb 触发 500 落地
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: appcache-fallback-scope-hijack
tags:
- appcache
- chrome
- cache-poisoning
- cookie-bomb
- content-hijack
- browser
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T14:05:35+08:00'
  notes: 已对照原文#1 AppCache Poisoning核对：FALLBACK源URI不受清单路径限制(/1337/a/b/c清单可指定/回退)、Cookie Bomb循环document.cookie超长path=/致500、Chrome80限制作用域/93移除时间线与原文一致；PoC代码逐字对应；与HTTP缓存投毒/XS-Leaks卡不同层；未验证点：原文为引用案例无本机复现截图
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-appcache-fallback-scope-hijack/
draft: false
kb_aliases:
- AppCache Poisioning
- AppCache FALLBACK 劫持
- HTML5 AppCache 投毒
- Cookie Bomb FALLBACK
- manifest.txt FALLBACK
---

## 一句话结论

Chrome 旧版 AppCache 的 `FALLBACK` 字段不限制源 URI 的作用域：在站点任意可上传 HTML/清单的子路径（如 `/1337/a/b/c/`）放置 `<html manifest="manifest.txt">` 与清单，清单可写 `FALLBACK: / /1337/a/b/c/poison.html`，把整站根路由 `/` 的失败回退劫持到攻击者页面；配合 Cookie Bomb 让根路由返回 500，即可让受害者访问站点首页时看到攻击者内容。

## 原理

- AppCache 通过 `<html manifest="...">` 声明清单并缓存页面。清单的 `FALLBACK:` 段声明「某 URI 请求失败时用哪个资源代替」，格式为 `<源 URI> <回退资源>`。
- 漏洞点是 FALLBACK 的源 URI 不受清单所在路径限制：位于 `/1337/a/b/c/manifest.txt` 的清单也能声明 `/` 的 fallback（Chrome 80 才限制 AppCache 作用域）。
- 攻击者在可上传 HTML 与 manifest 的来源（如用户文件托管、对象存储 bucket、Dropbox 之类；或存在 HTML 注入可插入 manifest 标签）放置 attack.html，其中 JS 循环写入大量超长 Cookie（Cookie Bomb，`document.cookie = i+'='+Array(4e3).join(0)+'; path=/'`）。
- 受害者先访问 attack.html，浏览器安装该 AppCache，`/` 到攻击者 poison.html 的 fallback 规则写入本地缓存。
- 之后受害者访问根路由 `/` 时，超长 Cookie 导致请求头超限，服务端返回 500 等错误；浏览器按 FALLBACK 规则用 poison.html 内容代替根页面，攻击者在站点主域名下渲染任意页面（钓鱼、诱导操作、配合进一步 XSS/插件滥用）。
- 技术边界：AppCache 是已废弃技术（Chrome 50 起在非安全环境废弃、Chrome 80 限制作用域、Chrome 93 完全移除），漏洞主要影响旧版 Chrome/Chromium 内核环境。

## 触发条件

- 目标站点允许攻击者在同源路径上传/托管 HTML 与 manifest 文件，或存在可注入 `<html manifest>` 标签的 HTML 注入点。
- 受害者使用支持 AppCache 且存在 FALLBACK 作用域问题的旧版 Chrome（未限制作用域）。
- 攻击者能让根路由请求失败（Cookie Bomb 导致请求头过大返回 500，或利用其他错误触发）。
- 受害者先访问攻击页完成缓存安装，再访问被劫持路由。

## 利用步骤

1. 在可控同源路径 `/1337/a/b/c/` 上传 attack.html 与 manifest.txt。
2. attack.html：`<html manifest="manifest.txt">` 并用 JS 写入大量超长 Cookie（path=/），造成 Cookie Bomb。
3. manifest.txt：`CACHE MANIFEST` + `manifest.txt` + `FALLBACK:` 行 `/ /1337/a/b/c/poison.html`。
4. 诱导受害者访问 attack.html，等待缓存安装完成。
5. 受害者访问 `/` 时因 Cookie Bomb 返回 500，浏览器回退到 poison.html，攻击者页面在站点根路径渲染。

## PoC

```html
<!-- /1337/a/b/c/attack.html -->
<html manifest="manifest.txt">
  <script>
    for (var i = 1e2; ; i--)
      document.cookie = i + '=' + Array(4e3).join(0) + '; path=/';
  </script>
</html>
```

```text
# /1337/a/b/c/manifest.txt
CACHE MANIFEST

manifest.txt

FALLBACK:
/ /1337/a/b/c/poison.html
```

## 变体与关联

- 变体：HTML 注入点直接注入 `<html manifest="...">` 与清单内容；或利用其他可控错误（500/重定向循环）触发 FALLBACK。
- 关联：与 Web 缓存投毒（HTTP 缓存键混淆）不同层——本卡污染的是浏览器 AppCache；与 XS-Leaks 中 AppCache CACHE/NETWORK 字段 oracle 同属 AppCache 行为滥用。
- 边界：新版本 Chrome（80+ 限制作用域、93 移除）失效；站点禁止上传 HTML/manifest、路由不可失败、用户未先访问攻击页时不成立。

## 检测与防御

- 检测：同源用户内容目录出现 manifest/HTML；用户浏览器出现异常 AppCache 条目；Cookie 数量/长度异常。
- 防御：升级移除 AppCache 支持；上传目录禁止 HTML 渲染与 manifest MIME；对用户内容使用独立域/沙箱域；限制 Cookie 数量与大小；CSP 限制内联脚本。
