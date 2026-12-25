---
id: web-generic-auth-nginx-proxy-pass-no-slash-weblogic-fragment-path-bypass
title: Nginx proxy_pass 无尾斜杠原样转发 + WebLogic 把
type: scenario
domain: web
path: web/generic/auth
technique: nginx-proxy-pass-raw-forward-weblogic-fragment-path-deny-bypass
tags:
- web
- nginx
- weblogic
- reverse-proxy
- access-control
- bypass
- path-normalization
- fragment
- parser-differential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:51:05+08:00'
  notes: '已对照原文核对：location /console/ deny 403 + location / 的 proxy_pass http://weblogic 无尾斜杠原样转发；GET /#/../console/ 中 Nginx 忽略 # 之后内容（视为 /）放行，WebLogic 把 # 当有效路径字符并规范化为 /console/，与原文“无视#后面的所有东西/转发原始路径给Weblogic进入/console/”一致；dedup 复核非同链（与同文分号卡属不同解析差异）；原文无受影响版本。'
url: /docs/web/generic/auth/web-generic-auth-nginx-proxy-pass-no-slash-weblogic-fragment-path-bypass/
draft: false
kb_aliases:
- Nginx proxy_pass 无尾斜杠绕过
- WebLogic
- GET /#/../console/
- Nginx fragment 路径解析差异
- Weblogic 管理面板 403 绕过
---

## 一句话结论

Nginx 用 `location /console/ { deny all; return 403; }` 拦 WebLogic 管理面板、其余 `location / { proxy_pass http://weblogic; }`（无尾斜杠，原样转发原始请求）时，发送 `GET /#/../console/ HTTP/1.1`：Nginx 把 `#` 之后视为 fragment 忽略、按 `/` 匹配放行并原样转发；WebLogic 把 `#` 当作有效路径字符并规范化 `/#/../console/` 为 `/console/`，403 被绕过、进入管理面板。

## 原理

- Nginx 的 `proxy_pass` 不带 URI（地址后无尾斜杠，`proxy_pass http://weblogic;`）时，直接将用户的原始请求行路径转发给后端，不做 URI 重写或重编码。
- Nginx 解析请求行 URI 时把 `#` 后面当作 fragment 忽略：对 `/#/../console/` 它看到的是 `/`，`location /console/` 的 deny 匹配不上，请求落入 `location /` 并被放行。
- 后端 WebLogic 把 `#` 视为路径中的普通有效字符，并按自己的规则规范化 `/#/../console/` → `/console/`（`#` 段被 `..` 抵消），于是请求实际到达被保护的 `/console/`。
- 同一请求在两侧解析出不同路径：Nginx 的 ACL 看到 `/`（放行），WebLogic 执行 `/console/`（受限）——访问控制绕过。原文以此演示「绕过限制」。
- 成立关键：`proxy_pass` 无尾斜杠（原样转发），且前端访问控制仅靠 Nginx location 做字符串匹配，后端不把 `#` 当 fragment。

## 触发条件

- Nginx 反向代理后端是 WebLogic（或同样把 `#` 当路径字符、不当作 fragment 的后端）。
- Nginx 用 location（如 `location /console/` deny）做访问控制，放行用的 `location /` 的 `proxy_pass` 无尾斜杠（原样转发原始 URI）。
- 受限路径在 WebLogic 侧可通过 `#/../` 规范化回来。
- 攻击者能发送原始请求行（`#` 在 URL 里会被浏览器/curl 当 fragment 截掉，需用 Burp 或 raw socket 构造）。

## 利用步骤

1. 确认 `/console/` 被拦截：直接请求 `GET /console/` 返回 403。
2. 构造原始请求 `GET /#/../console/ HTTP/1.1`，用 Burp Repeater/raw socket 发送（不要在浏览器地址栏发，客户端会把 `#` 后当 fragment 去掉）。
3. Nginx 按 `/` 匹配放行并原样转发；观察响应是否为 WebLogic 管理面板而非 403。
4. 进入面板后按 WebLogic 管理后台弱口令/漏洞进一步利用（本卡只覆盖访问控制绕过）。

## PoC

```http
GET /#/../console/ HTTP/1.1
Host: victim.example
```

```nginx
location /console/ {
    deny all;
    return 403;
}
location / {
    proxy_pass http://weblogic;
}
```

```text
Nginx: /#/../console/ -> 忽略 # 之后 -> 视为 / -> 命中 location / -> 原样转发原始 URI
WebLogic: /#/../console/ -> 规范化 -> /console/ -> 进入管理面板
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 同文另一例（`;` 路径参数差异）：[[web-generic-auth-nginx-proxy-pass-no-slash-weblogic-semicolon-path-param-bypass]]。
- 同族：WebLogic 分号/路径遍历见 [[web-java-component-weblogic-cve-2020-14882-wls-console-path-traversal-mvel]]；Tomcat 分号路径参数绕过见 [[web-java-component-tomcat-semicolon-path-param-access-bypass]]。
- Nginx 其它路径解析差异绕过：[[web-generic-auth-nginx-exact-location-deny-trim-bypass]]、[[web-generic-auth-nginx-regex-deny-unicode-byte-bypass]]、[[web-generic-auth-nginx-request-line-path-normalization-bypass]]、[[web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal]]。
- 边界：若 `proxy_pass` 带尾斜杠/URI（Nginx 会先处理并重编码 URI）或后端不把 `#` 当路径字符，该绕过不成立。

## 检测与防御

- 不要只依赖前端 location 的原始字符串匹配做访问控制；敏感路径在后端也应有独立鉴权，管理面板限制来源 IP。
- Nginx 侧对转发路径做规范化校验，拒绝含 `#`、`..` 的异常 URI；deny 规则放在最具体的 location 并核对 `proxy_pass` 是否带 URI。
- 检测：对照 Nginx 与 WebLogic 两侧访问日志——同一请求在两侧解析路径不一致（Nginx 记 `/`、WebLogic 实际访问 `/console/`）；请求行 URI 中出现 `#/`。
- 升级 WebLogic 并应用官方路径规范化修复。
