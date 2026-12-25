---
id: web-generic-json-boolean-array-loose-compare-accounting-bypass
title: 抽奖/比价逻辑逐项 == 比较数字：JSON 传布尔数组 [true,true,…] 让 true==每个非零数字，全中拿奖励
type: scenario
domain: web
path: web/generic
technique: json-boolean-array-loose-compare-all-match-bypass
tags:
- php
- business-logic
- loose-comparison
- type-juggling
- json
- boolean
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:13+08:00'
  notes: 已对照原文与图片核对逐项 == 与布尔数组 payload；已修正 JSON 解码表述；未复现抽奖
url: /docs/web/generic/web-generic-json-boolean-array-loose-compare-accounting-bypass/
draft: false
kb_aliases:
- 布尔数组绕过比较
- true == 1 弱类型
- JSON 数组弱比较
- 抽奖号码弱类型
- 7 个 true
---

## 一句话结论

中奖判断写成 `for($i=0;$i<7;$i++){ if($numbers[$i] == $win_numbers[$i]) $same_count++; }`，`$numbers` 直接来自 JSON 请求体。提交 `numbers: [true,true,true,true,true,true,true]` 时，`true == 任意非零数字` 恒为真，7 个号码全部「命中」，无需知道中奖号码即可领奖。

## 原理

- 前端用 `JSON.stringify({action:"buy",numbers:numbers})` 提交 JSON 请求体，服务端解码（如 `json_decode(file_get_contents('php://input'), true)`）后 `$numbers` 是数组；后端 loop 用 `==` 逐项与中奖数字比较，没有校验元素类型。
- PHP 松散比较中布尔与数字比较：`true == 1`、`true == 2`、`true == 999` 均为 true（`false == 0` 同理）。攻击者把元素全设为 `true`，任意非零中奖号码都判等。
- 前端 `<input>` 的 `validity.valid` 只在浏览器端，直接用脚本/代理改 JSON 即可绕过。
- 边界：服务端使用 `===`、`intval`/类型过滤、或校验数组长度与元素范围时失效。

## 触发条件

- 请求体为 JSON，服务端把数组元素与中奖号码数组逐项松散比较。
- 比较使用 `==`/`in_array`（无 strict），且非零数字参与比较。
- 中奖判定只看命中个数，不校验号码来源/购买凭证。

## 利用步骤

1. 抓取购买/抽奖请求，确认 `numbers` 以 JSON 数组提交、后端逐项 `==`。
2. 把 `numbers` 改为 `[true,true,true,true,true,true,true]` 重放。
3. `same_count` 达到 7，领取奖励/flag 或获得退款。

## PoC

```http
POST /api.php HTTP/1.1
Content-Type: application/json

{"action":"buy","numbers":[true,true,true,true,true,true,true]}
```

```php
// 触发代码形态
for($i=0; $i<7; $i++){
    if($numbers[$i] == $win_numbers[$i]){ $same_count++; }
}
```

## 变体与关联

- 变体：`[false,false,…]` 通吃全 0；`["0e123", "0e456"]` 通吃 0 值；`[]`/字符串转换绕过长度校验；`[1,1,1,…]` 在允许重复时也可用。
- 关联：`in_array` 松散白名单、`md5==` 魔术哈希、`checkout 数量/金额` 类业务逻辑卡；根因都是 JSON→PHP 类型未约束。
- 防御：`===`、元素 `intval`/`is_int` 校验、限定号码范围与个数；金额/中奖结果以服务端生成的凭证为准。

## 检测与防御

- 检测：`numbers` 数组元素出现布尔、字符串、对象等非数字类型；同一账号高频中奖；请求体与前端表单类型不符。
- 防御：JSON schema 校验（integer 数组 + 长度 + 范围）；严格比较；中奖号码与用户购买记录绑定、服务端生成。
