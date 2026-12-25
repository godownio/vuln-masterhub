---
id: mobile-android-app-reverse-api-endpoint-guess-pagination-enumeration
title: 新上线资产的 Android App 逆向 + Genymotion 动态抓包 → 猜解 /api/v1.1/users?page= 端点与分页参数，Intruder 枚举批量拉取用户资料
type: scenario
domain: mobile
path: mobile/android
technique: android-app-reverse-api-endpoint-guess-pagination-enumeration
tags:
- mobile
- android
- api
- endpoint-discovery
- pagination
- enumeration
- idor
- burp-intruder
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:39:57+08:00'
  notes: 已对照原文核对新上线资产 Android App 逆向+Genymotion 动态分析、/api/v1.1/users?page= 猜解、Intruder 枚举 110K 用户资料一致。
url: /docs/mobile/android/mobile-android-app-reverse-api-endpoint-guess-pagination-enumeration/
draft: false
kb_aliases:
- 猜解 endpoint 和参数
- App 逆向 API 端点猜解
- api/v1.1/users?page= 枚举
- Genymotion 动态分析挖 API
- 分页参数遍历用户
---

## 一句话结论

从新上线域名找到对应的 Android App，逆向 + Genymotion 动态分析并抓包，认证后观察其 API 请求可得到端点命名模板 `/api/v1.1/<endpoint>`；据此猜出列表端点 `/api/v1.1/users?page=1`，用 Burp Intruder 枚举 `page` 参数就能逐页拉取用户资料（JSON：id、name、email、updated），原文称 110K 用户资料、$7,000 赏金。

## 原理

- **新上线的 App 后端往往最松**：新业务刚上线时 API 未收紧鉴权/限流，且未进防守方监控。
- **从 App 学习路由模板**：对 Android App 做逆向（拆包、反编译）与 Genymotion 模拟器动态分析，登录后抓包即可看到 App 正常功能调用的 API——host、路径前缀与命名规律（原文 `API 端点位于 /api/v1.1/<endpoint>`）。
- **猜解端点与参数**：拿到模板 `/api/v1.1/` 后按常见资源名枚举 `<endpoint>`（users、profile、orders、settings…），命中 `/api/v1.1/users?page=1` 直接返回分页的用户 JSON。
- **分页参数遍历**：`page` 为可枚举整数；用 Burp Intruder 把 page 设为 payload（1..N），响应 200、Length 5800~6400 不等、email 字段互异 → 逐页拿到全部用户记录（原文称 110K 用户）。
- **为什么成立**：接口把分页列表数据无鉴权/无对象级过滤地返回给客户端，且客户端拿到的端点命名可预测；所有者只靠「不认识这个 URL」做隐蔽性保护（security by obscurity），在资产发现 + 猜解下失效。

## 触发条件

- 目标有 Android App（可从商店/官网下载），且 App 后端 API 与网站同源可抓包。
- 能运行 Android 模拟器（Genymotion 等）与抓包代理（Burp/Charles），或静态分析能提取 base URL。
- 列表接口返回分页数据且未做（或弱做）鉴权/授权限流。

## 利用步骤

1. 被动子域监控发现新上线资产（原文：收到 Pushover 新域通知）→ 据此在应用商店搜索并下载对应的 Android App。
2. 逆向 APK（看包名/接口字符串）+ Genymotion 动态启动，挂 Burp/Charles 抓包，注册/登录后观察 App 调用的 API 端点。
3. 归纳 API 模板（如 `/api/v1.1/<endpoint>`）与鉴权头。
4. 猜解端点：遍历常见资源名（users/profile/…），测 `/api/v1.1/users?page=1`。
5. 命中后用 Burp Intruder 对 `page` 做数字 payload 批量枚举（或改 `pageSize`/`limit` 放大），按响应 JSON 的 id/name/email/updated 字段去重收集。
6. 换用自己账号的 token 重放，或试去 token 访问，确认越权范围。

## PoC

```http
GET /api/v1.1/users?page=1 HTTP/1.1
Host: <target>
Authorization: <own token / none>
Accept: application/json
```

```text
HTTP/1.1 200 OK
[{"id": ..., "name": "...", "email": "...@gmail.com", "updated": ...}, ...]

# Burp Intruder 对 page=0..17 枚举：均 200，Length 5800~6400，
# email 字段 @gmail.com/@hotmail.com 各不相同 → 逐页用户资料
```

## 变体与关联

- 同族「从 App 挖 API」：[[mobile-android-apk-hardcoded-admin-jwt-api-takeover]]、[[mobile-android-hybrid-apk-assets-www-js-aes-key-method-idor-enumeration]]、[[mobile-android-unity-il2cpp-metadata-api-route-recovery]]。
- 同族「前端接口发现 + 未授权批量枚举」：[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]、[[web-generic-auth-endpoint-granularity-unauth-list-bulk-pii]]。
- 变体：从 JS bundle 提接口；GraphQL 别名批量；改 `pageSize`/`limit`/`offset`；用未授权 token。
- 边界：接口需认证且做数据范围过滤、限流或 WAF 则难；原文未给出完整端点路径与鉴权细节；未在本机复现。

## 检测与防御

- 检测：日志中同 IP 短时间内 `page=` 大量递增、单接口 200 次数异常；对未授权列出用户资料的接口做审计告警。
- 防御：列表接口强制服务端鉴权+数据权限过滤（只返回本人可见范围）；分页接口限流与总量上限；不返回 email 等不必要的 PII；新业务上线纳入资产监控，API 网关统一鉴权。
