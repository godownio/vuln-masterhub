---
id: web-generic-file-upload-cross-front-path-asp-fallback
title: 跨端图片上传落 Web 端口、管理视图回显文件路径：aspx 失败后换 asp 马 GetShell
type: scenario
domain: web
path: web/generic/file-upload
technique: cross-front-upload-path-asp-fallback
tags:
- web
- file-upload
- asp
- aspx
- iis
- webshell
- path-disclosure
- cross-front
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V965
  verified_at: '2026-11-20T07:16:00+08:00'
  notes: 已对照原文与图27-30核对：管理视图回显上传文件URL且在Web端口、上报人xx燕为普通账号、aspx被404后换asp成功、whoami=iis apppool\web均一致。保留confidence medium：aspx失败原因原文仅为猜测；路径/端口为通用示例。未验证点：未复现跨端上传。
url: /docs/web/generic/file-upload/web-generic-file-upload-cross-front-path-asp-fallback/
draft: false
kb_aliases:
- 上传图片改asp
- 跨端口上传路径
- 低权限上传高权限取路径
- aspx被拦换asp
- IIS上传asp马
- 上传路径跨站回显
---

## 一句话结论

当同一业务系统由“Web 业务站 + App/管理端”多端组成、图片上传的存储目录恰好在另一个端口的 Web 根下时，普通账号上传图片后，管理端功能会回显该文件在 Web 端口的完整路径；把上传文件名后缀改成 `.aspx` 后访问（本例被拦/重定向 404），换成经典 `.asp` 马即可在 IIS 上执行，拿到 WebShell。

## 原理

- **上传目录与访问站点分离**：多端系统常把附件统一存到一个文件存储目录，再由 Web 服务器的静态/脚本站点对外提供；上传接口在 App/管理端，文件的 URL 却落在 Web 站点的端口上。只要该目录处于 Web 根内且脚本扩展名被 IIS 映射，文件就能被当作脚本执行。
- **路径回显是跨端口的关键**：攻击者往往不知道文件落盘位置，但管理端/业务详情页在展示图片时会回显完整 URL（或 `../` 相对路径），把“上传成功但不知道路径”变成“直接可访问”。
- **扩展名校验缺失**：上传接口只按图片处理，未对保存的文件名做白名单/重命名，抓包改 `filename="x.aspx"` 即原样落盘。
- **aspx 失败、asp 成功的原因**：两者在 IIS 上走不同处理程序。`.aspx` 被 ASP.NET 请求过滤/处理程序映射限制（或应用池权限、32/64 位、.NET 版本配置问题）时可能直接 404 或拒绝；而经典 ASP 的 `.asp` 映射若仍启用，脚本由 w3wp/应用池身份执行。本例最终 whoami 为 `iis apppool\web`，说明马跑在 IIS 应用池身份下。具体拦截原因原文未确认，只能按“换可执行后缀逐个尝试”处理。
- **本质**：上传点、存储目录、访问入口三者跨端解耦时，任一端的过滤都不完整；攻击者用低权限上传 + 高权限视图取路径 + 服务端可执行后缀组合完成 GetShell。

## 触发条件

- 业务存在多端（Web + App/管理端），图片/附件上传后的 URL 指向另一个端口或站点的 Web 根目录。
- 攻击者拥有一个可上传的普通账号，且能在管理端/详情页看到上传记录与文件路径（或路径可由响应/规律推导）。
- 存储目录允许脚本后缀落盘，IIS 对 `.asp`/`.aspx`/`.ashx` 等至少一种后缀可执行。
- 上传接口未做内容魔数校验 + 扩展名白名单 + 强制重命名。

## 利用步骤

1. 用已知账号遍历上传功能，先上传正常图片，记录上传请求与响应；到管理端/详情页查看该图片，抓包取回显的文件 URL。
2. 确认 URL 的端口/路径与上传接口不同（如上传在 App 的 20000 端口，URL 在 Web 的 80/443），并确认该 URL 可直接匿名/带 Cookie 访问。
3. 重新上传并抓包，把 multipart 的 `filename` 改为 `x.aspx`，内容替换为无害 ASPX 验证代码；上传后到管理端刷新，拿到新文件路径并访问，观察是否执行或被拦截（本例被重定向到 404）。
4. 若 `.aspx` 不可执行，换 `.asp`（经典 ASP）重试；仍不行再尝试 `.ashx`、`.asmx`、`.asa`、`.cer`、双扩展名、大小写与尾部点/空格等变体。
5. `.asp` 成功后用最小命令执行马验证（whoami、hostname），再按授权范围使用文件管理/命令执行功能；测试结束删除文件并恢复。
6. 若管理端只显示文件名不显示路径，可结合目录规律（按日期/用户 ID）、上传响应头、错误页物理路径泄露等推导 URL。

## PoC

```http
POST /upload/image HTTP/1.1
Host: target.example.com:20000
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX

------WebKitFormBoundaryX
Content-Disposition: form-data; name="file"; filename="x.asp"
Content-Type: image/jpeg

<% Response.Write("ok") %>
------WebKitFormBoundaryX--
```

```http
GET /UploadFiles/2020/11/25/x.asp HTTP/1.1
Host: target.example.com
```

```text
# 预期：返回 ok 说明 ASP 已执行；若 aspx 被拦可换 asp/ashx 等后缀再试
# 本例最终 whoami 输出：iis apppool\web
```

## 变体与关联

- 变体：IIS 黑名单只拦 `.asp/.aspx` 时，`.ashx`、`.asmx`、`.config`、`.cshtml` 等仍可能被解析，见关联卡。
- 变体：上传路径不可直接回显时，利用上传响应里的相对路径、图片 EXIF、目录列举或错误页物理路径拼接 URL。
- 变体：Web 端与 App 端账号权限不同，可用低权限账号上传、高权限账号查看，形成跨账号路径 oracle。
- 关联：[[web-generic-file-upload-aspnet-avatar-extension-aspx-webshell]]（头像上传改 aspx）、[[web-generic-file-upload-dotnet-blacklist-only-asp-aspx]]（黑名单仅拦 asp/aspx）、[[web-generic-file-upload-aspnet-test-upload-illegal-char-path-leak-traversal]]（上传报错泄露物理路径）。
- 边界：上传目录在 Web 根之外、服务端强制重命名并校验魔数、IIS 禁用全部脚本映射时，改后缀无法利用。

## 检测与防御

- 检测：上传目录出现 `.asp`/`.aspx`/`.ashx` 等脚本文件；对上传 URL 的脚本后缀 GET 请求；同一账号短时间内上传图片又频繁刷新管理端记录。
- 修复：上传文件统一重命名为 UUID + 固定安全后缀，按魔数/内容校验图片；存储目录移出 Web 根或禁止脚本执行。
- 加固：IIS 禁用经典 ASP，上传目录单独应用池并限制脚本映射；管理端回显文件路径时使用签名 URL 而非直接暴露物理存储路径；监控上传目录脚本落地。
