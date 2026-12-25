---
id: web-generic-cache-poisoning-drupal-destination-open-redirect-backslash-url-parser-bypass
title: Drupal destination 参数开放重定向的反斜杠 URL 解析绕过：destination=https://evil\@victim/ 让 Drupal 认为仍访问 victim 域，浏览器把反斜杠归一化为斜杠后落到 evil 域
type: scenario
domain: web
path: web/generic/open-redirect
technique: drupal-destination-open-redirect-backslash-parser-bypass
tags:
- web
- open-redirect
- drupal
- destination
- backslash
- url-parser
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:02:11+08:00'
  notes: 已对照原文核对：GET //?destination=https://evil.example\@victim.example/ → 302 Location、Drupal 解析为 userinfo 而浏览器把 \ 归一化为 / 落到 evil 域与原文一致；2018-05-29 向 Drupal/Symfony/Zend 披露的信息一致。未实测。
url: /docs/web/generic/open-redirect/web-generic-cache-poisoning-drupal-destination-open-redirect-backslash-url-parser-bypass/
draft: false
kb_aliases:
- Drupal destination 开放重定向
- destination 参数反斜杠绕过
- Drupal 重定向 URL 解析绕过
- destination=https 反斜杠
- Drupal URL 校验绕过
- destination open redirect
---

## 一句话结论

Drupal 在所有重定向响应中允许用 `destination` 查询参数覆盖跳转目标，并用自己的 URL 解析来判断“是否跳去外部域”；绕过方式是 `GET //?destination=https://evil.example\@victim.example/`：Drupal 把目标解析成“用户名 `evil.example\`、主机 victim.example”认为合法，服务器返回 `302 Location: https://evil.example\@victim.example/`，而浏览器按 WHATWG URL 把反斜杠归一化为 `/`，实际跳去 `evil.example/@victim.example`（攻击者域）。开放重定向本身危害有限，但它是缓存投毒链（持久重定向劫持/嵌套缓存投毒）的关键拼图。

## 原理

- **destination 参数**：Drupal 的 `Url`/重定向处理允许 `?destination=...` 覆盖跳转后的落点（登录、规范化路径等场景都会用到）。
- **Drupal 的校验逻辑**：它会做 URL 解析并尝试保证不会重定向到外部域；解析 `https://evil.example\@victim.example/` 时，`\` 之前的 `evil.example\` 被当成 **userinfo（用户名）**，主机是 `victim.example`，因此认为是站内目标。
- **浏览器怎么解析**：浏览器（WHATWG URL 标准）把 `\` 当作 `/` 处理：`https://evil.example\@victim.example/` 变成 `https://evil.example/@victim.example/` —— 主机是 `evil.example`，`@victim.example` 成了路径。
- **解析差异**：同一字符串在 Drupal 的解析器里 host=victim、在浏览器里 host=evil，校验被绕过。
- **触发场景**：双斜杠路径 `//` 让 Drupal 想规范化（重定向到 `/`），这时 `destination` 参数生效，于是无需登录等交互即可由普通 302 带出恶意 Location。

## 触发条件

- 目标为 Drupal（存在 `destination` 参数处理与重定向响应）。
- Drupal 对 `destination` 的外部域校验基于其自身 URL 解析（反斜杠被当作 userinfo 分隔前字符）。
- 浏览器为按 WHATWG 标准把 `\` 归一化为 `/` 的现代浏览器（Chrome/Firefox/Safari/Edge 均如此）。

## 利用步骤

1. 确认 Drupal 与 `destination` 参数：访问任意 Drupal 站点，`GET /?destination=/` 看是否 302 到 `/`。
2. 探测外域校验：`GET //?destination=https://evil.example/` 被拒绝（可能回落到站内）。
3. 加反斜杠绕过：`GET //?destination=https://evil.example\@victim.example/ HTTP/1.1`，观察 `302 Location: https://evil.example\@victim.example/`。
4. 在浏览器中访问该链接，确认最终落在 `evil.example/@victim.example`。
5. 把它作为缓存投毒链的跳转原语：配合 X-Original-URL 让任意路径被缓存成此 302（见关联卡）。

## PoC

```http
GET //?destination=https://evil.example\@victim.example/ HTTP/1.1
Host: www.victim.example

HTTP/1.1 302 Found
Location: https://evil.example\@victim.example/
```

```text
# 浏览器行为：\ 归一化为 /
https://evil.example/@victim.example/   → 主机 evil.example
```

## 变体与关联

- 通用 URL 解析歧义家族（@、反斜杠、协议相对、编码分隔符等）：[[web-generic-open-redirect-url-parser-confusion-bypass]]。
- 基于该跳转原语的缓存投毒：[[web-generic-cache-poisoning-drupal-destination-x-original-url-persistent-redirect-nested-cache]]、[[web-generic-cache-poisoning-drupal-internal-cache-x-original-url-query-string-poison]]。
- 变体：`destination` 也支持其它参数写法（数组/嵌套）；反斜杠可换成 `//evil.example\\@victim/` 等变体；其它拥有类似 `destination`/`next`/`return` 参数且用 URL 解析的框架也值得测。

## 检测与防御

- 修复/版本：`destination` 是 Drupal 的重定向特性；原文称相关 X-Original-URL/Drupal 问题已于 2018-05-29 向 Drupal、Symfony、Zend 团队披露并协调发布补丁，`destination` 解析的具体修复状态需按目标版本核对。
- 防御：跳转目标只允许相对路径或严格白名单 host；解析时拒绝 userinfo、反斜杠等歧义字符。
- 检测：日志中 `destination` 参数出现 `\`、`@` 等字符；跳转 Location 指向外部域。
