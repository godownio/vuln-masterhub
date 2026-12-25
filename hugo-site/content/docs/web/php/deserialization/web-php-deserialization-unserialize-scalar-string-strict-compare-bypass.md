---
id: web-php-deserialization-unserialize-scalar-string-strict-compare-bypass
title: unserialize 入口与固定串做 === 比较：传序列化标量字符串 s:N:"..." 即可严格相等通过校验
type: scenario
domain: web
path: web/php/deserialization
technique: php-unserialize-scalar-string-strict-compare-bypass
tags:
- php
- deserialization
- unserialize
- scalar
- strict-compare
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1383
  verified_at: '2026-12-19T11:37:13+08:00'
  notes: 已对照原文 0x01 热身题段落核对：unserialize($str) === "$KEY" 场景下用 s:N 序列化标量字符串即可严格相等，逻辑与原文 payload 形式一致；原 PoC 示例的占位串字节数有误(KEY!!! 为6字节却写 s:7)已改为7字节示例 MyKey!! 并同步 staging；原文未给受影响版本，未填正确；CVE-2016-7124 wakeup 属性数绕过、session handler 不一致、POP 链教学均已有 verified 卡覆盖，未成卡合理；dedup 判 new，related 首位 weak-compare-bool-true 为 == 弱比较布尔 true，机制不同非重复；无比赛名/题目名泄漏。
url: /docs/web/php/deserialization/web-php-deserialization-unserialize-scalar-string-strict-compare-bypass/
draft: false
kb_aliases:
- unserialize 返回值严格比较
- unserialize 标量字符串绕过
- unserialize s: 标量
- unserialize === 字符串
---

## 一句话结论

当入口形如 `if (unserialize($_GET['str']) === $KEY) { echo $flag; }`——把反序列化结果与一个固定字符串做严格比较时，不需要任何对象或魔术方法：直接提交 PHP 序列化后的字符串标量 `s:<长度>:"<KEY>";`，`unserialize()` 返回该字符串，与 `"$KEY"` 同类型同值，`===` 成立，直接进入分支。

## 原理

- `unserialize()` 不是只能还原对象：`O:` 对象、`a:` 数组之外，还接受标量——字符串 `s:<字节数>:"<内容>";`、整数 `i:<n>;`、布尔 `b:0;`/`b:1;`、`N;`（null）。对 `s:` 反序列化得到普通 PHP string，与 `"$KEY"` 同类型同值，因此 `===` 为真。
- 构造要点只有格式：`s:` 后的数字是内容的**字节长度**（`<长度>:"<内容>";`，引号内按字节计；纯 ASCII 即字符数）。目标 KEY 来自源码（常见于 `show_source(__FILE__)` 直接回显的题面），长度与内容都已知。

## 触发条件

- 入口直接把用户参数交给 `unserialize()`（或先 `base64_decode` 再 `unserialize()`）。
- 比较使用 `===`/`==`，比较对象是源码中可见的固定字符串（如 `$KEY`）。

## 利用步骤

1. 从源码/回显读出 `$KEY` 的值与字节长度 N。
2. 构造 `s:N:"<KEY>";`；若入口先 base64_decode，则对该串做 base64 再提交。
3. 提交后 `unserialize` 返回字符串，与 `"$KEY"` 严格相等，命中分支输出 flag。

## PoC

```text
?str=s:<N>:"<KEY>"
# 例：KEY 为 7 字节的 "MyKey!!" → ?str=s:7:"MyKey!!"
# base64 入口时先 base64("s:7:\"MyKey!!\"") 再传
```

## 变体与关联

- 若比较用 `==` 弱比较且目标是纯数字串，还可考虑 `i:` 等标量类型（如 `i:0; == "0"`）；`===` 必须同类型，故用 `s:`。
- 与 [[web-php-deserialization-weak-compare-bool-true]]（`==` 弱比较布尔 true）、[[web-php-deserialization-areserialz-int-string-strict-loose-bypass]]（同属性同时参与 `===` 与 `==`）同属反序列化入口校验绕过；与 [[web-php-deserialization-magic-chain-eval-wakeup-bypass]] 的 POP 链无关（本卡无对象参与）。

## 检测与防御

- 不要把 `unserialize()` 的返回值直接当作可信凭据比较；先 `is_string`/`is_object` 校验类型，或对 `unserialize` 使用 `allowed_classes` 并校验格式。
- 敏感比较放在反序列化之前（比较原始输入）或改用签名/密钥；错误使用 `==` 时避免把数字串当口令。
