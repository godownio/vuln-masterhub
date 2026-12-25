---
id: web-generic-ssrf-apiexplorer-hardcoded-token-proxy-ssrf
title: 公网暴露的内部 API Explorer 调试前端：硬编码全局身份令牌 + 内置跨域代理，可任意调用内部 API（SSRF 式）并按邮箱/姓名/电话查询用户资料
type: scenario
domain: web
path: web/generic/ssrf
technique: apiexplorer-hardcoded-global-token-proxy-ssrf
tags:
- web
- ssrf
- hardcoded-token
- debug-console
- api-explorer
- internal-api
- info-leak
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:39:51+08:00'
  notes: 已对照原文核对公网 API Explorer 硬编码全局令牌+内置代理、/progress/v1/user/{guid}/contacts?format=json 200 响应、按邮箱姓名电话查询均一致；已泛化目标公司。
url: /docs/web/generic/ssrf/web-generic-ssrf-apiexplorer-hardcoded-token-proxy-ssrf/
draft: false
kb_aliases:
- API Explorer 调试前端暴露
- 硬编码全局令牌 API 代理
- API Explorer SSRF
- 内置代理跨域调用内部 API
- 按邮箱姓名电话查询用户
---

## 一句话结论

面向内部 API 的「API Explorer」调试前端（`apiexplorer.<sub>.example.com/index.php`）暴露在公网：它自带**硬编码的全局身份验证令牌**，并提供**内置代理**替你向不同域的内部 API 发请求（相当于一个完全可控的 SSRF）；攻击者无需认证即可用它调用内部接口，原文称可按电子邮件、姓名或电话查询任意用户及其账户资料（其中一次调用 `/progress/v1/user/{guid}/contacts?format=json` 返回 200 与联系人 JSON）。

## 原理

- **调试前端本不该在公网**：API Explorer 是内部开发用来浏览/调用 API 的页面（URL 形如 `index.php?sel_host=production&txt_hostname=...&txt_hostport=4080`），提供 Endpoint（Environment/Method/guid/URI）、Headers（YCA Header / OAuth Header: from guid）、Request Parameters（format 等）表单，右侧列出 AddressBook/Contact/Contacts 等全部 API 清单。
- **硬编码全局令牌**：页面即把调用内部 API 所需的全局身份令牌写死（原文：「为了方 便起见，它直接将全局身份验证令牌硬编码了」）——请求由前端服务端携带该令牌出网，使用者无需自己的凭据。
- **内置代理 = 可控 SSRF**：页面通过它的服务端代理向指定 Host/Port/URI 发起调用（OAuth Header 可选 from guid / from cookie / Non user），原文明言「提供了通过内置代理在不同域中调用 API 等功能（相当于提供了完全可控的服务器端请求伪造漏洞）」。
- **攻击入口**：NSE 脚本扫 C 段/24 网段发现 `/index.php`；API Explorer 的 URI 中 `guid` 为路径参数，可换成任意用户，`/progress/v1/user/{guid}/contacts?format=json` 等接口返回对应用户的联系人/资料（原文截图 Response 200 OK + contacts JSON）。
- **为什么成立**：内部调试工具在公网可达，且把本应属于服务端的全局令牌和出网代理暴露给任意访问者——访问者等于拿到了内部 API 的最高调用能力；「按邮箱/姓名/电话查询任意用户」进一步放大为全站用户信息检索。

## 触发条件

- 内部 API Explorer / Swagger / GraphQL Playground 等调试前端部署在公网可访问位置。
- 该前端替使用者设置硬编码的全局/管理员令牌，或提供任意 host/port 的服务端代理。
- 内部 API 接受该令牌、且缺少按用户的访问控制（能按 guid/email/phone 查任意用户）。

## 利用步骤

1. 资产发现：大面积网段扫描（原文用 NSE 脚本扫目标公司 /24 网段）或子域枚举中找到 `apiexplorer.<sub>/index.php` 这类调试前端。
2. 打开页面确认功能：环境选择（production）、Host/Port、URI 输入、OAuth Header 等；从右侧 API 清单读内部接口名（AddressBook/Contact/Contacts…）。
3. 直接用页面「try it」或照抄其请求：把 URI 换成目标内部接口（如 `/progress/v1/user/{guid}/contacts?format=json`），看是否 200 且返回数据。
4. 枚举 guid/用户标识，或按原文字样按 email/name/phone 查询任意用户及其账户详情；亦可用其内置代理向其他域/内网地址发起请求（SSRF 面）。
5. 只做只读验证、避免影响面（原文作者称未继续深挖，以免再次被封）。

## PoC

```http
# 原文截图中经 API Explorer / 浏览器可见的调用（Authorization 为硬编码全局令牌，略）
GET /progress/v1/user/<guid>/contacts?format=json HTTP/1.1
Host: <api-host>:4080
Accept: */*
Authorization: <hardcoded global token>
```

```text
HTTP/1.1 200 OK
Server: ATS
{"contacts":{"contact":[{"id":1,"fields":[{"type":"name","value":{"givenName":"...", ...
```

## 变体与关联

- 同族「调试/文档前端暴露」：[[web-generic-auth-swagger-unauth-user-management]]、[[web-generic-auth-swagger-unauth-export-xlsx-pii-dump]]（Swagger 暴露未鉴权接口）。
- 同族 SSRF：任何「服务端代理请求指定 URL」的类目见 web/generic/ssrf 其他卡；本卡的特征是代理与硬编码全局令牌同体。
- 变体：GraphQL Playground 暴露、内部 Admin 面板（/manager、/console）；OAuth Header 选 from cookie / from guid 的差异；把 Host 改为内网 IP 做 SSRF。
- 边界：原文没有完整展示该 API Explorer 的 URL/凭据（截图打码），「按邮箱/姓名/电话查询任意用户」为作者陈述、未逐条给 PoC；作者明确表示未继续验证更多能力 → confidence: low。

## 检测与防御

- 检测：公网资产中发现 *apiexplorer* / API 调试台 / Swagger 等；代码中 `Authorization` 常量/硬编码 token；服务端代理接口可改 host。
- 防御：内部调试前端只放内网/VPN 后；禁止前端持有全局令牌（改用用户自己的 OAuth）；代理目标做白名单与 SSRF 校验（私网/回环拒绝）；内部 API 做用户级授权与审计。
