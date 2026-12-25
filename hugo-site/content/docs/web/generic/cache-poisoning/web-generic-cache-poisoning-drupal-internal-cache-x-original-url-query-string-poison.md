---
id: web-generic-cache-poisoning-drupal-internal-cache-x-original-url-query-string-poison
title: Drupal 内置缓存的键缺陷：X-Original-URL 的路径入缓存键但其查询串未入键，向 /search/node?keys=<A> 发 X-Original-URL 指向 /search/node?keys=<B> 可把任意搜索结果缓存给所有访客
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-drupal-internal-cache-x-original-url-query-poison
tags:
- web
- cache-poisoning
- drupal
- x-original-url
- internal-cache
- query-string
- cache-key
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:01:51+08:00'
  notes: 已对照原文与图11核对：Drupal 内置缓存把 X-Original-URL 路径入键而查询串未入键（/search/node?keys=kittens 为 used+keyed，keys=snuff 为 used+unkeyed）、/search/node 结果页被替换为 snuff 与原文一致。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-drupal-internal-cache-x-original-url-query-string-poison/
draft: false
kb_aliases:
- Drupal 内部缓存投毒
- internal cache poisoning
- X-Original-URL 查询串未入键
- search/node keys 投毒
- Drupal 内置缓存
---

## 一句话结论

Drupal 默认启用的内置缓存能识别 `X-Original-URL` 并将它纳入缓存键，但处理有缺陷：缓存键里的“路径”用了头部路径，**头部里的查询串却没进键**（真实 URL 的 `?keys=kittens` 是 used and keyed，而 `X-Original-URL` 里的 `keys=snuff` 是 used and unkeyed）。于是 `GET /search/node?keys=kittens HTTP/1.1` 加 `X-Original-URL: /search/node?keys=snuff`，返回并缓存的是 “Search results for 'snuff'”——所有访问 `keys=kittens` 的访客都会看到被替换的搜索结果；这本身影响有限，但可与外部缓存组合成更严重利用链（见嵌套缓存投毒卡）。

## 原理

- **Drupal 内置缓存**：Drupal 通常与 Varnish 等第三方缓存配合，自身也带默认启用的内部缓存。
- **缓存键构造缺陷**：它知道 `X-Original-URL` 并把头部路径放进缓存键，但头部里的查询串没有进键（图 11：`/search/node?keys=kittens` 为 used and keyed；`keys=snuff` 为 used and unkeyed）。
- **内容选择用头部查询串**：`/search/node` 按 `keys` 参数生成结果页；`X-Original-URL` 里的 `keys=snuff` 覆盖了真实 URL 的 `keys=kittens`，响应变成 “Search results for 'snuff'”，而缓存键仍是真实 URL `/search/node?keys=kittens`。
- **放大**：之后任何访问 `/search/node?keys=kittens` 的人（无特殊头）都从 Drupal 内部缓存拿到 snuff 的结果页。
- **为什么只是“一块拼图”**：搜索结果内容替换本身危害有限；它的价值在于 Drupal 内部缓存会按 `X-Original-URL` 的**路径**缓存响应——这让后续能用它把内部缓存里的某个路径变成攻击者想要的重定向（见关联卡）。

## 触发条件

- 目标为 Drupal（内部缓存默认开启）且未剥离客户端传入的 `X-Original-URL`。
- 存在接受查询参数、结果会被缓存的页面（如 `/search/node?keys=...`）。
- 需要链式利用时：前面还有一层外部缓存（Varnish 类）。

## 利用步骤

1. 确认 Drupal：页脚/生成器/登录页/`CHANGELOG.txt` 等特征，或错误页结构。
2. 确认内部缓存吃 `X-Original-URL`：`GET /search/node?keys=kittens` + `X-Original-URL: /search/node?keys=snuff`，看响应是否变成 snuff 的结果。
3. 验证缓存：不带 `X-Original-URL` 重发 `/search/node?keys=kittens`，若仍返回 snuff 结果说明已被内部缓存持久投毒。
4. 用它作为下一阶段的基础：把内部缓存里某个路径（如 `/redir`）缓存成 302 响应，再让外部缓存按别的 URL 取到它（见关联卡）。

## PoC

```http
GET /search/node?keys=kittens HTTP/1.1
Host: www.target.example
X-Original-URL: /search/node?keys=snuff

HTTP/1.1 200 OK
...
Search results for 'snuff'
```

```http
# 复验：不带 X-Original-URL 再请求，仍拿到被缓存的结果页
GET /search/node?keys=kittens HTTP/1.1
Host: www.target.example
```

## 变体与关联

- 前置：[[web-generic-cache-poisoning-x-original-url-x-rewrite-url-path-override-waf-bypass-content-swap]]（X-Original-URL 路径覆盖）。
- 组合利用：[[web-generic-cache-poisoning-drupal-destination-x-original-url-persistent-redirect-nested-cache]]（用内部缓存 + 外部缓存做嵌套投毒）。
- 相关：[[web-generic-cache-poisoning-drupal-destination-open-redirect-backslash-url-parser-bypass]]。
- 变体：其它“把 X-Original-URL 当缓存键一部分、却漏了它的查询串/片段”的框架实现值得逐个测；也可是相反方向（真实 URL 查询串未入键）。

## 检测与防御

- Drupal/框架：不要信任客户端 `X-Original-URL`，或将其完整值（含查询串）规范化后参与缓存键；升级到修复版本。
- 缓存层：缓存键使用归一化后的最终路由与完整查询串。
- 检测：请求同时带真实 `keys=` 与 `X-Original-URL` 内不同 `keys=`；缓存页内容与 URL 参数不一致。
