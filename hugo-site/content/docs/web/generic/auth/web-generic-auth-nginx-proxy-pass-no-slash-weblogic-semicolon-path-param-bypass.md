---
id: web-generic-auth-nginx-proxy-pass-no-slash-weblogic-semicolon-path-param-bypass
title: Nginx location 按规范化路径匹配 + WebLogic 忽略分号后路径参数：/any_path;/../to_app 命中 /to_app 却访问任意目录
type: scenario
domain: web
path: web/generic/auth
technique: nginx-normalized-location-match-weblogic-semicolon-path-param-bypass
tags:
- web
- nginx
- weblogic
- reverse-proxy
- access-control
- bypass
- path-normalization
- semicolon
- path-parameter
- parser-differential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:51:12+08:00'
  notes: 已对照原文核对：location /to_app { proxy_pass http://weblogic; } 无尾斜杠；GET /any_path_on_weblogic;/../to_app 经 Nginx 规范化得 /to_app 命中规则并原样转发，WebLogic 把第一个 ; 及之后视为路径参数（RFC 3986 path params）只处理 /any_path_on_weblogic，与原文一致；dedup 复核非同链；原文无受影响版本。
url: /docs/web/generic/auth/web-generic-auth-nginx-proxy-pass-no-slash-weblogic-semicolon-path-param-bypass/
draft: false
kb_aliases:
- Nginx 分号路径参数绕过
- WebLogic 分号 路径参数
- /any_path;/../to_app
- Nginx location 规范化绕过
- WebLogic path parameter bypass
---

## 一句话结论

Nginx 只放行某个前缀（如 `location /to_app { proxy_pass http://weblogic; }`，无尾斜杠、原样转发）时，发送 `GET /any_path_on_weblogic;/../to_app HTTP/1.1`：Nginx 规范化后得到 `/to_app` 命中规则并原样转发；WebLogic 把第一个 `;` 及之后全部当作路径参数忽略，实际处理 `;` 前的 `/any_path_on_weblogic`——从而可访问 WebLogic 上任意目录。

## 原理

- `proxy_pass` 无尾斜杠（不带 URI）时 Nginx 原样转发原始请求行 URI，不重写路径。
- Nginx 在匹配 location 前对路径做规范化（`..` 归约）：`/any_path_on_weblogic;/../to_app` 中的 `/../` 归约后得到 `/to_app`，命中 `location /to_app` 的代理规则（放行）。
- WebLogic 支持 URI 路径参数（RFC 3986 path params，形如 `/path;param=val`）：遇到第一个 `;` 就把它及之后全部当作路径参数忽略，实际路由到 `;` 之前的 `/any_path_on_weblogic`。
- 同一请求：Nginx 看到规则内的 `/to_app`，WebLogic 看到任意目录 `/any_path_on_weblogic`——「只代理单端点」的限制被绕过，可接触后端其它目录/端点；原文还指出可在 `;` 后追加 `/../` 进一步访问内部其它内容。
- 原文对比：Tomcat 允许 `/..;/..;/` 这类诡异遍历，而 WebLogic 的规则不同——第一个 `;` 后的所有字符都被当作路径参数忽略。

## 触发条件

- Nginx 用 location 限制只代理某个前缀/端点（如 `location /to_app`），且 `proxy_pass` 无尾斜杠（原样转发原始 URI）。
- 后端为 WebLogic（或同样支持 `;` 路径参数并忽略其后内容的容器）。
- 攻击者可发送含 `;` 与 `..` 的原始请求行（Burp 或 `curl --path-as-is`）。

## 利用步骤

1. 确认 Nginx 的 location 前缀，以及 `proxy_pass` 是否无尾斜杠（原样转发），并确认只有该前缀可达后端。
2. 构造 `GET /any_path_on_weblogic;/../to_app HTTP/1.1`：`;` 前写想访问的 WebLogic 路径，`;` 后用 `/../to_app` 让 Nginx 规范化成被允许的 `/to_app`。
3. 发送（用 Burp 或 `curl --path-as-is`，避免客户端提前规范化）。
4. 观察是否返回 `;` 前目标路径的内容；成功则把 `;` 前路径换成 `/console/` 等敏感目录继续访问。
5. 需要时按原文在 `;` 后用 `/../` 追加其他遍历组合。

## PoC

```http
GET /any_path_on_weblogic;/../to_app HTTP/1.1
Host: victim.example
```

```nginx
location /to_app {
    proxy_pass http://weblogic;
}
```

```text
Nginx: 规范化 /any_path_on_weblogic;/../to_app -> /to_app（命中 location /to_app，原样转发）
WebLogic: 忽略第一个 ; 之后的 /../to_app -> 实际处理 /any_path_on_weblogic（任意目录）
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 同文另一例（`#` fragment 差异）：[[web-generic-auth-nginx-proxy-pass-no-slash-weblogic-fragment-path-bypass]]。
- 同族机制：[[web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal]]（Nginx 前缀 location + proxy_pass URI 替换的 `..` 穿越）；[[web-java-component-weblogic-cve-2020-14882-wls-console-path-traversal-mvel]]（WebLogic 分号/路径遍历）；[[web-java-component-tomcat-semicolon-path-param-access-bypass]]（Tomcat `;` 路径参数）；[[web-generic-cache-poisoning-nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd]]（Tomcat `..;` + Nginx 缓存欺骗）。
- 变体：`%3b` 编码、多重 `;`、`..;/` 组合视后端解析而定。

## 检测与防御

- 不要用前端 location 做唯一访问控制；后端对敏感路径独立鉴权。
- Nginx 侧用精确/带尾斜杠 location，转发前对规范化路径做白名单校验，拒绝含 `;`、`..` 的原始 URI（评估 `;jsessionid` 业务需求）。
- 升级 WebLogic 并应用官方路径规范化修复。
- 检测：Nginx 访问日志路径含 `;` 与 `../`；对照 Nginx 与 WebLogic 两侧日志，Nginx 记的是规范化后的 `/to_app` 而 WebLogic 实际访问了其它目录。
