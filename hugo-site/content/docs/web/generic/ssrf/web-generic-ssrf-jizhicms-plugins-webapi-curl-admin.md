---
id: web-generic-ssrf-jizhicms-plugins-webapi-curl-admin
title: 极致CMS(JIZHICMS) 2.5.4 后台插件配置 webapi 直接拼接进 curl_exec：# 截断强制 ?version= 后缀请求内网
type: scenario
domain: web
path: web/generic/ssrf
technique: jizhicms-plugins-webapi-curl-fragment-truncate-ssrf
tags:
- php
- ssrf
- curl
- cms
- jizhicms
- source-audit
- admin
cve: []
severity: medium
confidence: high
affected_versions: JIZHICMS 2.5.4（原文明确该最新版本存在 SSRF）
status: verified
created: '2026-12-11'
updated: '2026-12-12'
verification:
  verified_by: V1077
  verified_at: '2026-12-12T14:00:30+08:00'
  notes: 已对照原文全文与3张图核对：v2.5.4为原文所述最新版本(图01 Release 2024-12-20)，set=1&webapi=...%23配置成功回显(图02)与内网php -S收到/2.php#?version=2.5.0请求并弹计算器(图03)均与卡一致；PluginsController index()数据流、#截断、持久化触发描述准确；affected_versions=2.5.4有原文明确依据；无来源泄漏字段。dedup为new
url: /docs/web/generic/ssrf/web-generic-ssrf-jizhicms-plugins-webapi-curl-admin/
draft: false
kb_aliases:
- 极致CMS SSRF
- JIZHICMS SSRF
- PluginsController SSRF
- plugins_config webapi
- webapi
- 后台插件更新地址 SSRF
---

## 一句话结论

极致CMS（JIZHICMS）2.5.4 的后台插件管理 `app/admin/c/PluginsController.php::index()` 把「插件配置」里的 `webapi` 直接拼接 `$webapi.'?version='.$web_version` 后交给 `curl_exec`（`CURLOPT_FOLLOWLOCATION=1`），没有任何协议/主机/内网校验；超级管理员用 `set=1&webapi=http://127.0.0.1:PORT/2.php%23` 保存配置（`#` 把强制追加的 `?version=` 变成 fragment），再访问插件页即让服务器向任意地址发起请求，可探测/触发内网仅 GET 可达的服务（原文在本地 `php -S` 服务上看到请求并触发计算器）。

## 原理

- **数据流**：`index()` 先读 `$this->webconf['plugins_config']` 作为 `$webapi`；请求带 `set` 时校验 `$this->admin['isadmin']==1`，把 `$this->frparam('webapi',1)` 写入 `sysconfig` 的 `plugins_config` 字段并刷新缓存。随后无论是否本次设置，都会执行：
  - `$api = $webapi.'?version='.$this->webconf['web_version'];`
  - `curl_init()` → `CURLOPT_FOLLOWLOCATION=1`、`CURLOPT_RETURNTRANSFER=1`、`CURLOPT_CONNECTTIMEOUT=5`、`CURLOPT_URL=$api` → `curl_exec($ch)`。
- **为什么是 SSRF**：`webapi` 完全来自请求/数据库配置，服务端未限制 scheme（http/https 之外如 gopher 取决于 curl 版本）、未校验主机与解析后的 IP，也没有内网地址黑名单；请求由 Web 服务器发起，可访问攻击者浏览器不可达的 127.0.0.1、内网段、云元数据地址。
- **`#` 截断强制参数**：代码无条件在 URL 后追加 `?version=x`。把 `webapi` 设为 `http://127.0.0.1:8999/2.php#`，拼接后为 `http://127.0.0.1:8999/2.php#?version=x`，fragment 不参与请求（原文日志仍记录到 `?version=`，但服务端命中的是 `/2.php`），因此能请求到任意指定路径而不是被 `?version=` 干扰；若想保留查询串可把 `#` 放在自己的 query 之后。
- **持久化触发**：配置写入 `sysconfig` 后，后续每次打开插件页都会再次发起请求，无需重复设置；原文正是先 POST 保存、再 GET 插件页两步完成。
- **危害边界**：响应内容被 `json_decode` 后用于插件列表渲染，不是直接回显，属半盲 SSRF；但其价值在于以服务器身份请求内网 GET 接口/管理端点（原文内网页面一被请求就执行了 `system('calc')`），也可用于端口探测与云元数据读取（取决于 curl 是否允许相应协议与重定向）。

## 触发条件

- 攻击者持有极致CMS后台超级管理员会话（`isadmin=1`；文章路由 `/index.php/admins/Plugins/index.html`）。
- 目标 PHP 启用 curl 扩展且允许出网/可达目标内网地址。
- 插件配置项 `plugins_config` 可写（默认后台功能即允许）。
- 内网目标接受 HTTP GET（或 curl 支持的其他协议）即可被触发。

## 利用步骤

1. 在本地/攻击者可控主机起一个 HTTP 服务（原文 `php -S 127.0.0.1:8999`）放置 `2.php` 以便观察请求。
2. 带超管会话发送：`POST /index.php/admins/Plugins/index.html`，body `set=1&webapi=http://127.0.0.1:8999/2.php%23`，响应 `{"code":0,"msg":"配置成功！"}`。
3. 访问 `GET /index.php/admins/Plugins/index.html` 触发 `index()` 中的 curl，服务器向 `webapi` 发起请求。
4. 在监听端确认请求来源与路径；将 `webapi` 换成内网 IP:端口、`http://169.254.169.254/latest/meta-data/` 等目标重复第 2-3 步。
5. 通过响应差异/请求日志判断内网服务状态；对 GET 型管理接口可直接触发其行为。

## PoC

```http
POST /index.php/admins/Plugins/index.html HTTP/1.1
Host: target
Cookie: <超级管理员会话>
Content-Type: application/x-www-form-urlencoded
Content-Length: 43

set=1&webapi=http://127.0.0.1:8999/2.php%23
```

```http
GET /index.php/admins/Plugins/index.html HTTP/1.1
Host: target
Cookie: <超级管理员会话>
```

内网监听端可见形如：

```text
[Fri Jan 24 22:09:11 2025] 127.0.0.1:13293 [200]: /2.php#?version=2.5.0
```

## 变体与关联

- 关联：同为「后台 URL 配置/采集参数直接进 curl」的 CMS 后台 SSRF，见 [[web-generic-ssrf-cscms-admin-collect-cjurl-curl]]；本条的差异点是 `webapi` 写入数据库持久生效、以及用 `#` 消除代码强制追加的 `?version=`。
- 变体：`plugins_config` 也可在系统配置中直接修改；若目标 curl 支持 gopher/file 等协议且未限制，可进一步扩展为内网协议利用/文件读取尝试。
- 变体：`update()` 方法中 `download_url` 同样经 `urldecode` 后进入 `fopen($remote_url)`/`curl_init($downurl)`，是同一控制器里的同类 URL 可控点，可作为第二条 SSRF/文件读取路径排查。
- 边界：需要超管权限，降低了可利用面；`CURLOPT_FOLLOWLOCATION=1` 使重定向可被用于二次跳转到内网（若目标允许）。修复后 `webapi` 会做校验或删除该配置。

## 检测与防御

- 检测：`sysconfig.plugins_config` 被改为非官方域名（尤其 127.0.0.1/内网段/元数据地址）；后台插件页请求导致服务器向异常主机外连；访问日志中 `/admins/Plugins/index.html` 与随后内网请求时间相关。
- 防御：对 `webapi` 做 scheme/主机白名单与解析后 IP 内网校验，禁止指向私有地址与元数据网段；关闭不必要的 `FOLLOWLOCATION`；插件更新地址改为硬编码或签名校验；后台超管操作增加二次认证与审计；升级/修补 PluginsController。
