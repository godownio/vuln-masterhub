---
id: web-generic-ssrf-internal-static-server-query-truncation-traversal
title: 内部图片代理 URL 拼用户名 + ? 截断强制 .jpg 后缀：../ 穿越本地静态服务器读应用源码
type: scenario
domain: web
path: web/generic/ssrf
technique: internal-url-query-truncation-static-server-traversal
tags:
- web
- ssrf
- nodejs
- path-traversal
- query-truncation
- source-disclosure
- static-server
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1249
  verified_at: '2026-12-14T12:49:48+08:00'
  notes: 已对照原文核对：img src 拼接 /uri?src=http://127.0.0.1:9000/upload/<用户名>.jpg、服务端 src.slice(29).slice(0,-4) 切片校验、用户名 ../package.json? 的 ? 截断强制 .jpg、../ 穿越 SimpleHTTPServer 读 package.json（main=mainapp.js）、同法读 routers/index.js 发现备份 zip 路由，均与截图一致；已修复别名 ? 截断 .jpg 的 YAML 序列化损坏（原被解析为 mapping）。原文未标注组件受影响版本，affected_versions 留空。
url: /docs/web/generic/ssrf/web-generic-ssrf-internal-static-server-query-truncation-traversal/
draft: false
kb_aliases:
- 用户名拼进内部URL
- 问号截断强制后缀
- '? 截断 .jpg'
- 静态服务器路径穿越读源码
- package.json 定位 Node 入口
- 图片代理 SSRF 读文件
---

## 一句话结论

应用把用户名拼进内部图片地址 `http://127.0.0.1:<port>/upload/{username}.jpg` 后由服务端代发请求并把响应回显，而校验只是截取固定前缀之后、去掉 `.jpg` 的片段与用户名比较；注册用户名 `../package.json?` 即可让 `?` 把强制 `.jpg` 变成查询串、`../` 穿越静态服务器根目录，读回应用任意文件（先读 `package.json` 定位入口文件，再逐步读源码）。

## 原理

- **URL 拼接与校验不一致**：页面返回 `<img src="/uri?src=http://127.0.0.1:9000/upload/用户名.jpg">`，服务端代码为 `if (src.slice(29).slice(0,-4) !== username) return 500; axios.get(src, {responseType:'arraybuffer'})`。它只验证“固定 29 字符前缀之后、去掉末尾 4 字符 `.jpg`”的片段等于用户名，没有过滤 `..` 与 `?`。
- **`?` 截断后缀**：用户名取 `../package.json?` 时拼出的 URL 是 `http://127.0.0.1:9000/upload/../package.json?.jpg`。HTTP 协议里 `?` 之后是查询串，静态服务器只按路径 `/upload/../package.json` 处理，`.jpg` 被当作 query 丢弃；而服务端的切片校验看到的仍是 `../package.json?`，与用户名相等，校验通过。
- **`../` 穿越静态根**：本地静态服务器（如 `python -m SimpleHTTPServer`，根目录与应用目录重合）对 `/upload/../package.json` 做路径规范化得到 `/package.json`，返回应用根下的 package.json；express 路由本身不暴露源码文件，但静态服务器会。
- **源码信息链**：`package.json` 的 `main` 字段给出真实入口文件名（不一定是常见的 app.js/main.js），按同样方式读取入口与 routers 目录下的路由文件，可继续发现备份路由或源码压缩包，最终拿到完整源码。
- **为什么成立**：校验字符串与实际请求路径在两个层面被解析——`?` 在校验侧是普通字符、在 HTTP 侧是查询分隔符；`..` 在静态服务器侧被规范化。两处“看到的路径”不一致。

## 触发条件

- 服务端用用户可控字段（用户名、文件名、昵称等）拼进内部 URL 并代发请求，响应（或其中一部分）回显给攻击者。
- 校验只做子串/切片/前缀比较，未过滤 `..`、`?` 等 URL 语义字符。
- 内部端口存在以应用根/Web 根为根的静态文件服务器，且允许 `..` 规范化穿越（SimpleHTTPServer、静态目录服务等）。
- 上传目录与源码目录同级或位于同一静态根下。

## 利用步骤

1. 查看首页 HTML，确认 `img src` 指向 `/uri?src=http://127.0.0.1:<port>/upload/<用户名>.jpg` 之类内部地址；改动 `src` 观察 “Evil request!” 判断校验方式。
2. 注册用户名为 `../package.json?`（`?` 使切片校验仍然通过，同时把 `.jpg` 推入 query）。
3. 登录后图片内容变为 package.json；下载图片文本，读取 `main` 字段定位入口文件。
4. 按同样方式读取入口与路由源码（如 `../routers/index.js?`），从源码中发现备份/源码包路由并下载完整源码。

## PoC

```text
注册用户名: ../package.json?
服务端拼出: http://127.0.0.1:9000/upload/../package.json?.jpg
切片校验:   src.slice(29).slice(0,-4) = "../package.json?" = 用户名  -> 通过
静态服务器: GET /upload/../package.json   (query ".jpg" 被忽略)
路径规范化: GET /package.json            -> 返回应用根 package.json
```

后续同理：`../mainapp.js?`、`../routers/index.js?`。

## 变体与关联

- **`?`/`#` 截断固定后缀**：同类思路也用于 `file://` 等协议的后缀白名单绕过，见 [[web-generic-ssrf-libcurl-file-scheme-query-drop-vs-file-get-contents]]、[[web-generic-ssrf-curl-pathinfo-extension-windows-fragment-query-bypass]]；Apache RewriteRule 拼接场景见 [[web-generic-file-inclusion-apache-cve-2024-38475-rewrite-source-read]]。
- **穿越编码变体**：静态服务器未规范化时可尝试 `%2e%2e/`、`..%2f`、反斜杠等。
- **Node 源码泄露**：`package.json` 的 `main` 字段是定位入口文件的通用入口；拿到路由源码后常能发现备份、调试接口或下一阶段漏洞。

## 检测与防御

- 检测：`src` 等参数中出现 `../`、`?`、`%2e%2e` 等组合；服务端对自身静态端口的异常路径请求；响应中出现 package.json/源码内容。
- 防御：不要把用户字段拼进内部 URL 的路径段；代发请求前解析 URL，校验 host 与规范化后的路径位于允许目录；静态服务器根目录不要指向应用根，关闭 `..` 穿越；服务端请求的响应不要原样回显给客户端。
