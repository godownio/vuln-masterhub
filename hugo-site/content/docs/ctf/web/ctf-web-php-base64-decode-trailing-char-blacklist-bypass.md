---
id: ctf-web-php-base64-decode-trailing-char-blacklist-bypass
title: PHP base64_decode 非严格模式忽略尾部多余字符：提交 bXlmbGFn1 等追加字符的串，绕过对原 base64 串的黑名单，解码仍得 myflag
type: scenario
domain: ctf
path: ctf/web
technique: php-base64-decode-trailing-char-truncation-bypass
tags:
- ctf
- web
- php
- base64
- parser-differential
- waf-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:59:43+08:00'
  notes: 已对照原文核对；图 08 页面「提交[base]，base64解码后为"myflag"」与过滤字符数组一致，bXlmbGFn1 绕过与原文一致；PHP base64_decode 默认非严格忽略不足4字符尾部为真；dedup 最高候选为自身，其余 related/new 差异成立；非组件类无版本字段。
url: /docs/ctf/web/ctf-web-php-base64-decode-trailing-char-blacklist-bypass/
draft: false
kb_aliases:
- base64 尾部多余字符绕过
- base64 截断绕过
- base64_decode 忽略多余字符
- bXlmbGFn1
- base64 黑名单绕过
---

## 一句话结论

页面要求提交 `$_GET['base']` 且「base64 解码后为 myflag」，同时按原始 base64 串拦截等于 `bXlmbGFn` 的输入（回显「不能输入bXlmbGFn！」）；由于 PHP 的 `base64_decode()` 默认是非严格模式，长度不足 4 字符的尾部多余字符会被忽略，提交 `bXlmbGFn1` 这种在原串后追加 1 个字符的串，输入检查不命中而解码结果仍是 `myflag`，绕过拿到 flag。

## 原理

- Base64 按每 4 个字符一组解码为 3 字节；字符串长度不是 4 的倍数时，尾部的零散字符（<4）不参与输出。
- PHP `base64_decode($str, $strict = false)` 默认非严格：遇到非 base64 字母表字符直接跳过，对不足 4 字符的收尾组也不输出——`base64_decode('bXlmbGFn1')` 仍返回 `myflag`（前 8 个字符完整解出，尾部 `1` 被忽略）。
- 题目检查的是**原始输入串**（黑名单/精确比对「bXlmbGFn」），而业务判定看的是**解码结果**。在同一编码串尾部追加无害字符，让检查端与解码端对同一段数据的理解分叉，即可绕过。
- 变体：尾部追加任意 base64 合法字符（如 `1`、`A`）；尾部追加非法字符（如 `!`）在非严格模式下同样被跳过；追加 2~3 个字符同样被忽略（按 4 的余数分组）。

## 触发条件

- 校验端对原始 base64 字符串做黑名单/精确比对（禁止某个 b64 串），而不是对解码结果做判断。
- 后续用非严格模式解码（PHP `base64_decode` 默认、Python `base64.b64decode(validate=False)` 等）。
- 业务只检查解码后的明文。

## 利用步骤

1. 按页面要求构造原串：`myflag` → base64 得 `bXlmbGFn`，提交 `?base=bXlmbGFn` 被拒（「不能输入bXlmbGFn！」）。
2. 在尾部追加 1 个字符：`?base=bXlmbGFn1`——输入检查不命中，`base64_decode('bXlmbGFn1')` 仍返回 `myflag`。
3. 通过判断，得到 flag。

## PoC

```text
# 被拦截
GET /?base=bXlmbGFn
→ 不能输入bXlmbGFn！

# 尾部追加字符绕过
GET /?base=bXlmbGFn1
→ flag
```

（PHP 侧验证：`var_dump(base64_decode('bXlmbGFn1'));` 输出 `string(6) "myflag"`。）

## 变体与关联

- 变体：尾部追加 2 或 3 个字符；或追加非字母表字符被非严格模式跳过。
- 关联：[[web-php-query-string-get-parser-differential-upload]]、[[web-php-param-name-leading-space-parser-differential]]（同为「检查端与使用端解析不一致」的 parser differential 思路）。
- 边界：若解码使用严格模式（`base64_decode($s, true)`）或先校验长度/`%4==0`，则追加字符会返回 false/被拒；若检查的是解码结果，本绕过无效。

## 检测与防御

- 防御：用 `base64_decode($s, true)` 严格模式并在失败时拒绝；对**解码结果**做校验而不是对编码串做黑名单；要求输入长度与 padding 合法。
- 检测：同一参数在编码层与解码层校验结果不一致的请求（尾部长于 4 的倍数的 base64 串）；审计里搜 `base64_decode(` 未带第二参数的地方。
