---
id: web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal
title: Nginx 前缀 location + proxy_pass 带 URI 替换：/to_app../other_path 被拼成 /any_path/../other_path，后端归一化后遍历任意路径
type: scenario
domain: web
path: web/generic/auth
technique: nginx-prefix-location-proxy-pass-dotdot-traversal
tags:
- nginx
- reverse-proxy
- path-traversal
- location
- proxy_pass
- url-normalization
- proxy-misconfiguration
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:17:16+08:00'
  notes: V1340 已对照原文全文核对：location /to_app + proxy_pass http://server/any_path/ 配置、GET /to_app../other_path → /any_path/../other_path 拼接与后端归约均与原文一致；dedup new 复核成立；原文未给受影响版本，未设置。未实机复现。
url: /docs/web/generic/auth/web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal/
draft: false
kb_aliases:
- Nginx proxy_pass 路径遍历
- location 前缀 .. 穿越
- /to_app../other_path
- proxy_pass URI 替换遍历
- Nginx 前缀匹配路径穿越
---

## 一句话结论

当 Nginx 使用前缀 `location /to_app { proxy_pass http://server/any_path/; }`（location 无尾部斜杠、proxy_pass 带 URI 部分）时，请求 `/to_app../other_path` 仍会命中 `/to_app` 前缀；Nginx 把匹配到的前缀替换成 `/any_path/` 并把剩余部分原样拼接，得到 `http://server/any_path/../other_path`，后端服务器规范化 `..` 后路由到 `/other_path`，从而访问后端任意路径。

## 原理

- 前缀 location 是字面字符串前缀匹配：`location /to_app` 不加 `=`（也不是精确匹配）时，`/to_app`、`/to_app/`、`/to_app_anything` 乃至 `/to_app../other_path` 都命中该规则。
- `proxy_pass` 带 URI（如 `http://server/any_path/`）时，Nginx 做 URI 替换：把请求 URI 中与 location 匹配的部分替换为 proxy_pass 里的 URI，剩余部分原样附在后面。
- 关键在于 `/to_app../other_path` 中 `to_app..` 是同一个路径段（`/` 之前没有独立的 `..` 段），Nginx 解析/规范化 URI 时不会把它当成父目录；替换后 `/any_path/` + `../other_path` = `/any_path/../other_path`，此时 `..` 才成为独立段，Nginx 不替后端规范化，后端收到后按常规路径解析把 `/any_path/../other_path` 归约为 `/other_path`。
- 于是攻击者能越过该 location 想锁定的前缀范围，遍历后端服务器上的其他路径/端点。
- 这也是 payload 必须写成 `/to_app../other_path` 而非 `/to_app/../other_path` 的原因：后者在 Nginx 匹配 location 之前就会被归约成 `/other_path`，不再命中 `/to_app`。

## 触发条件

- Nginx 配置为不带尾部斜杠的前缀 `location /prefix`，且 `proxy_pass` 指向带 URI 的地址（`http://server/somepath/`）。
- 后端服务器（如 Tomcat 等 Web 服务）会对 `..` 做路径规范化。
- 攻击者可以发送原始未规范化的请求行路径（curl/Burp 等）。

## 利用步骤

1. 观察响应或已知配置确认某前缀 location 与 proxy_pass 的 URI 替换关系（如 /to_app 只允许访问 /any_path/ 下的资源）。
2. 发送 `GET /to_app../other_path HTTP/1.1`，确认后端返回目标路径内容。
3. 将 `other_path` 换成想访问的后端端点/目录，逐个枚举。
4. 记录请求与实际回显作为证据。

## PoC

```nginx
location /to_app {
    proxy_pass http://server/any_path/;
}
```

```http
GET /to_app../other_path HTTP/1.1
Host: nginx.example

# Nginx 实际转发：http://server/any_path/../other_path
# 后端规范化后：/other_path
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 变体：location 无尾斜杠且 proxy_pass 不带 URI（`proxy_pass http://server;`）时请求 URI 原样透传，`to_app..` 仍是同一路径段，不构成穿越；必须存在 URI 替换才会出现独立的 `../` 段。
- 变体：`..` 可与编码（`%2e%2e`）、反斜杠、分号等组合，需视后端解析行为。
- 关联：[[web-generic-file-inclusion-nginx-alias-off-by-slash-traversal]]（alias 少尾斜杠的同类 off-by-slash 穿越）；[[web-generic-auth-nginx-request-line-path-normalization-bypass]]（Nginx 与后端路径解析差异）；[[web-java-component-tomcat-semicolon-path-param-access-bypass]]（后端 Tomcat 的 `..;` 归一化）。
- 边界：若 location 使用 `= /to_app` 精确匹配或带尾斜杠的 `location /to_app/`（`/to_app..` 不以该前缀开头），该请求不会命中。

## 检测与防御

- 检测：Nginx access log/上游日志出现 `..` 紧贴 location 前缀的请求（`/prefix..`）；上游被访问了未在 location 声明范围内的路径。
- 防御：location 使用尾部斜杠（`location /to_app/`）或精确匹配 `=`；避免在 proxy_pass 中做 URI 重写；转发前对归一化后的路径做白名单校验，拒绝含 `..`/`%2e%2e` 的路径；用归一化后的 URI 而非原始串做判断。
- 加固：关注 Nginx 对 proxy_pass URI 替换的规范化行为；后端使用白名单路由。
