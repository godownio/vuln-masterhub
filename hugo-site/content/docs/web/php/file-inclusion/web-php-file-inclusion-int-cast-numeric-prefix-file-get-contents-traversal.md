---
id: web-php-file-inclusion-int-cast-numeric-prefix-file-get-contents-traversal
title: PHP (int) 强转只取数字前缀：file_exists('./pws/'.(int)$id.'.pw') 被数字 id 满足，原串 id=数字/../.. 再进 file_get_contents 路径穿越
type: scenario
domain: web
path: web/php/file-inclusion
technique: int-cast-numeric-prefix-file-get-contents-traversal
tags:
- php
- file-inclusion
- path-traversal
- type-juggling
- intval
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T21:59:16+08:00'
  notes: 已对照原文核对：file_exists('./pws/'.(int)$id.'.pw') 与 echo file_get_contents($BACKEND."get/".$id) 两段代码、id=3761012476392169467/../../admin&pw=... 的 PoC 与原文一致；(int) 只取数字前缀的解释正确；卡片未含比赛名/题目名/来源 URL。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-int-cast-numeric-prefix-file-get-contents-traversal/
draft: false
kb_aliases:
- PHP int 截断 路径穿越
- (int) 强转绕过 file_exists
- view.php id 数字前缀 ../..
- PHP (int) 只取数字前缀
---

## 一句话结论

代码用 `file_exists("./pws/" . (int) $id . ".pw")` 校验、校验通过后却把**未强转的原始 $id** 拼进 `file_get_contents($BACKEND . "get/" . $id)` 时，提交 `id=<纯数字>/../../admin` 即可：`(int)$id` 只取数字前缀让校验命中已存在的 `.pw`，原始 $id 带着 `/../` 把后端请求穿越到只能本机访问的 /admin。

## 原理

- PHP 的 `(int)` 强转只取字符串开头连续的数字，遇到 `/` 等非数字即停：`(int) "3761012476392169467/../../admin" === 3761012476392169467`。
- 校验式 `"./pws/" . (int) $id . ".pw"` 只由数字部分构成，指向一个已存在的 `.pw` 文件 → `file_exists` 为真。
- 同一请求里实际使用的是**原始** `$id`：`echo file_get_contents($BACKEND . "get/" . $id);` → 拼出 `.../get/3761012476392169467/../../admin`，路径规范化后落到 /admin。
- 原文 /admin 只允许 localhost 访问——用 `file_get_contents` 让服务器自己向 `$BACKEND`（本机）发请求，借「来源是本机」越过限制。
- 本质：校验处与使用处对同一个变量做了不同处理（一个先强转、一个没强转），校验口径 ≠ 使用口径。

## 触发条件

- 存在 `(int)`/`intval` 强转后再校验、但用原始字符串拼路径/请求的代码。
- 有一个存在的 `.pw` 数字 id 能通过 `file_exists`。
- 目标路径可用 `/../` 穿越到达（本题为 localhost 的 /admin）。

## 利用步骤

1. 审计 view.php：`echo file_get_contents($BACKEND . "get/" . $id);`。
2. 找到 $id 的校验：`file_exists("./pws/" . (int) $id . ".pw")`。
3. 任选一个已存在 `.pw` 的数字 id，后面接 `/../../admin`，并带上对应 pw 参数。
4. 请求后响应即 /admin 的内容（flag）。

## PoC

```http
GET /view.php?id=3761012476392169467/../../admin&pw=45353ac5e4d20a3d440d55ff00844e2f HTTP/1.1
Host: target
```

## 变体与关联

- 同族「数字前缀串同时通过两处校验」：[[ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal]]（switch 弱比较 + require 穿越）、[[web-generic-file-inclusion-required-dir-substring-check-dotdot-bypass]]。
- 同族「校验与使用口径不一致」：intval 截断、白名单只查前缀、stripos 判断等。
- 相关数值前缀卡：[[web-php-intval-prefix-arithmetic-scientific-gate-bypass]]。

## 检测与防御

- 校验与使用必须基于同一个规范化后的值（如先 `realpath` 再前缀校验）。
- 路径参数用白名单/`basename`；不要用 `(int)` 结果做路径校验却用原串使用。
