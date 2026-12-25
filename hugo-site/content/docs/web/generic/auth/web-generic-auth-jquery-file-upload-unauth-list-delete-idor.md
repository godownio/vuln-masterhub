---
id: web-generic-auth-jquery-file-upload-unauth-list-delete-idor
title: jQuery-File-Upload 默认上传端未授权列表与删除（IDOR）：GET 返回全部已上传文件 JSON，DELETE ?file= 任意删文件
type: scenario
domain: web
path: web/generic/auth
technique: jquery-file-upload-unauth-list-delete-idor
tags:
- idor
- file-upload
- file-delete
- info-disclosure
- jquery
- unauthorized
- access-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:25:55+08:00'
  notes: 已对照原文核对：对上传接口 GET 返回包含所有已上传文件的 JSON（name/size/url/thumbnailUrl/deleteUrl/deleteType），按 deleteUrl 发 DELETE ?file=image.jpg 删除文件，维护者视为有意功能；影响场景（约会网站/证件上传）与修复建议（限制上传接口权限、文件不公开可见）均与原文一致；原文未给出该 IDOR 的版本范围，未设 affected_versions；无比赛名，domain与path一致。
url: /docs/web/generic/auth/web-generic-auth-jquery-file-upload-unauth-list-delete-idor/
draft: false
kb_aliases:
- jQuery-File-Upload IDOR
- jQuery File Upload 任意文件删除
- deleteUrl 任意删除
- 上传接口未授权文件枚举
- server/php 未授权列表
---

## 一句话结论

jQuery-File-Upload 自带 PHP 上传端默认不做认证也不做对象级权限校验：对上传接口发 GET 会返回列出所有已上传文件的 JSON（name/url/thumbnailUrl/deleteUrl），任何人都能枚举并下载全部用户上传的文件；按 `deleteUrl` 发 `DELETE ...?file=<文件名>` 即可删除任意已上传文件。

## 原理

- jQuery-File-Upload 的示例 PHP 上传端把上传目录当作公共文件清单：GET 请求返回 `{"files":[{name,size,url,thumbnailUrl,deleteUrl,deleteType}]}`，遍历上传目录并把所有历史上传文件列出来（原文：向文件上传接口发送 get 请求，服务器就会返回包含所有之前上传文件的 JSON）。
- 响应中每个文件的 `deleteUrl` 形如 `http://example.com/server/php?file=image.jpg`，按它发送 `DELETE` 请求就会删掉 `file` 参数指向的文件——既没有认证，也没有归属校验（IDOR / 不安全的对象引用）。
- 维护者将该行为视为"有意为之的功能"（issue 中明确这样回复），因此站点直接部署默认上传端时该问题默认存在。
- 影响：约会网站/证件上传等场景下，攻击者可一次性获取所有用户上传的图片、身份证/护照等隐私文件；也可批量删除所有上传文件，造成完整性破坏。

## 触发条件

- 站点直接部署了 jQuery-File-Upload 的 `server/php` 上传端（或等价默认上传路由），且没有额外加认证/访问控制。
- 该上传端点可从外部访问（通常是公开的 demo、老站点或复制了示例代码的站点）。

## 利用步骤

1. 发现站点使用 jQuery-File-Upload：页面 JS 引用 jquery.fileupload.js / 上传组件，或直接探测默认上传端路径（如 `/server/php/`）。
2. 对该上传端发 GET，取得包含所有已上传文件的 JSON。
3. 从 `url`/`thumbnailUrl` 下载任意用户上传的文件。
4. 按 `deleteUrl`（`?file=<文件名>`）发 DELETE，删除任意上传文件；可批量枚举、批量下载、批量删除。

## PoC

```bash
# 列出全部已上传文件
curl -s http://example.com/server/php/
# {"files":[{"name":"image.jpg","size":68549,"url":"http:\/\/example.com\/image.jpg","thumbnailUrl":"http:\/\/example.com\/thumbnail\/image.jpg","deleteUrl":"http:\/\/example.com\/server\/php?file=image.jpg","deleteType":"DELETE"}]}

# 按 deleteUrl 删除文件
curl -X DELETE "http://example.com/server/php?file=image.jpg"
```

## 变体与关联

- 同组件的另外两个漏洞（CVE-2018-9206 未授权任意上传、ImageTragick 链）见 web/generic/file-upload 下对应卡。
- 一般模式：任何"上传-列出-删除"一体的接口如果不做认证和对象归属校验，GET 列表接口会变成全站文件枚举源，`file` 类参数会成为任意删除入口。

## 检测与防御

- 严格限制文件上传接口的权限（原文：通常在 `server/php/index.php`），为上传、列表、删除加认证与授权。
- 上传文件不应公开可见：存非 Web 目录、随机文件名、经鉴权接口下载。
- 删除接口必须按会话校验文件归属，不能只凭文件名删除。
- 注意该问题被维护者视为"有意功能"，仅升级版本不一定修复，需要在应用层自行加认证/访问控制。
