---
id: ctf-web-multi-backend-polyglot-bigint-comment-blind-oracle
title: 多后端（Python/PHP/Node）同表达式一致性裁决下的 polyglot 盲注：JS 大整数精度差选分支 + 三语言注释语法差隔离各端代码，一致才回显变布尔 oracle
type: scenario
domain: ctf
path: ctf/web
technique: multi-backend-consistency-polyglot-bigint-comment-blind-oracle
tags:
- ctf
- web
- polyglot
- expression-eval
- blind-injection
- nodejs
- php
- python
- bigint
- comment-syntax
- oracle
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T04:43:48+08:00'
  notes: 已对照原文与4张图核对：NestJS 前端把表达式经 BSON 序列化并发往三个后端(10.0.20.11/12/13)、set.size===1 才回显、isVip 真布尔跳 15 字节长度校验、JS 大整数精度差选分支、三语言注释差异 polyglot、载荷与 EXP 均与原文一致；已将 PoC 外层请求体修正为原文 EXP 的 expression 对象形态（value+_bsontype Symbol）。未本机复跑。
url: /docs/ctf/web/ctf-web-multi-backend-polyglot-bigint-comment-blind-oracle/
draft: false
kb_aliases:
- 拟态防御 表达式盲注
- 多后端表达式 polyglot
- JS 大整数精度差 选分支
- 三语言注释语法差异
- 三端一致才回显 布尔盲注
- 表达式计算器 盲注读 flag
---

## 一句话结论

一个计算器把同一表达式分发给 Python、PHP、Node 三个后端各自求值，只有三份响应完全一致才回显（否则返回 classified）；攻击者先用 JSON body 的真布尔 `"isVip": true` 跳过 15 字节长度校验，再构造一个在三语言里都能解析但语义分叉的 polyglot 表达式——用 `10000000000000001 - 10000000000000000` 在 JS 得 0、PHP/Python 得 1 来选分支，用 `//`、`'''`、`/* */`、`?>`、`#` 在三语言里的注释/字符串语义差异让每个后端只执行属于自己那段代码；让每个后端各自读 `/flag` 比较一个字符、猜中返 1 猜错返 2，则"三端一致才回显"就变成逐字符猜 flag 的布尔盲注 oracle。

## 原理

- **裁决机制**：NestJS 前端 `@Post('/calculate')` 把 `calculateModel` 用 BSON 序列化（后一版改成 `JSON.stringify`）后并发 POST 到 `10.0.20.11/12/13` 三个后端容器，响应反序列化后 `new Set(jsonResponses.map(p => JSON.stringify(p)))`，`set.size === 1` 才随机取一份 `res.json(...)` 回显，否则 `res.end("That's classified information. - Asahina Mikuru")`。三个后端分别是 Node、PHP、Python 对 `expression` 求值。
- **长度校验绕过（isVip）**：class-validator 自定义校验器 `ExpressionValidator(15)` 里 `if (!args.object.isVip && str.length >= 15) return false`，再对 `str = value.toString()` 做正则白名单 `^[0-9a-z\[\]\(\)\+\-\*\/ \t]+$/i`。`@IsBoolean()` 判断是 `value instanceof Boolean || typeof value === "boolean"`，NestJS 不做字符串→布尔自动转换（表单 `isVip=True` 不行）；但 express 适配器挂了 `bodyParser.json()`，用 `Content-Type: application/json` 发 `"isVip": true`（真布尔）即可跳过长限制，放得下长 polyglot 载荷。
- **大整数精度差（选分支）**：JS Number 是 IEEE-754 双精度，`10000000000000001 - 10000000000000000` 两个字面量都被舍入成同一个 double（1e16），结果 `0`；PHP 与 Python 是精确整数，结果 `1`。于是 `[1,0][10000000000000001 - 10000000000000000]` 在 Node 为 `0`（走 else），在 PHP/Python 为 `1`（走 if）——一次算术即可让 Node 与另两个后端走不同分支。
- **注释/字符串语法差（隔离各语言代码）**：`//` 在 PHP/JS 是行注释、在 Python 是整除；`#` 在 Python（和 PHP）是行注释；`'''…'''` 在 Python 是多行字符串字面量；`/* */` 在 JS/PHP 是块注释；`?>` 在 PHP 结束 PHP 模式。把各后端要执行的代码按这些记号交错拼成一段字符串，同一字符串在每个后端解析器眼里只有属于它的那段是可执行代码（原文：放进 python 和 php 语法高亮规则里就能看出来）。
- **把"一致才回显"变成 oracle**：对某个后端构造载荷，让它读 `/flag[i]` 与猜测字符比较，中则返 `1`，另两个后端的载荷恒返 `1`。三端一致（都 1）→ 前端回显，猜错（该端返 2）→ classified。逐字符遍历字符集即读出 flag。
- **原文另述思路**：三后端容器共享同一个 flag 文件，也可不拼 polyglot，直接对 Python 后端 `eval` 做时间盲注（见关联卡）。

## 触发条件

- 应用把同一用户输入交给多个不同语言的后端求值，并只在"全部一致"时才回显结果（拟态防御 / 多模裁决类设计）。
- 输入经过"长度 + 字符白名单"校验，但长度的判断被一个布尔开关（如 VIP 字段）控制，且该开关可由 JSON 真布尔传 true。
- 各后端对表达式直接 eval / 运算，且至少一个后端能读 flag 文件（如共享 /flag）。
- 攻击者能看到或猜出后端语言（源码 / 响应 / 题目给源码）。

## 利用步骤

1. 用 `Content-Type: application/json` 发 `"isVip": true`，确认可提交超过 15 字节的表达式。
2. 确认三个后端语言（源码 diff 或响应行为：python、php、node）。
3. 构造 polyglot：`10000000000000001 - 10000000000000000` 让 JS 与 PHP/Python 走不同分支；用 `//`、`'''`、`/* */`、`#`、`?>` 把各语言代码互隔。
4. 针对一个后端写"读 /flag[某位] 是否等于某字符 ? 1 : 2"判断，另两端恒返 1。
5. 逐字符遍历（如 `0-9a-z{}_`）发送，前端回显（三端一致）即猜中，拼出完整 flag。
6. 轮换三套载荷（分别以 Node / PHP / Python 为主猜解者）覆盖不同情况。

## PoC

原文 exp 载荷之一（照录；该版前端经 BSON 传 `expression`，外层请求体为 `{"expression":{"value":"<下述字符串>","_bsontype":"Symbol"},"isVip":true}`（见 BSON Symbol 卡），`\n` 为真实换行）：

```
1 + 0//5 or '''
//?>
require('fs').readFileSync('/flag','utf-8')[5] == 'b' ? 1 : 2;/*<?php
function open(){echo MongoDB\BSON\fromPHP(['ret' => '1']);exit;}?>*///'''
```

- Python 看到 `1 + 0//5 or '''…'''`：`0//5` 整除得 0，`1+0` 为真，`or` 短路，三引号字符串把其余内容当字面量。
- Node（JS）看到：第一行 `1 + 0` 后 `//` 注释；第二行 `//?>` 注释；第三行执行 `require('fs').readFileSync('/flag','utf-8')[i] == 'c' ? 1 : 2;`，`/* … */` 块注释掉 PHP 段，行尾 `//'''` 注释。
- PHP 看到：`//`、`?>`、`/* */` 把代码隔开，落到它自己的 `MongoDB\BSON\fromPHP(...)` 分支（原文未逐句展开，置信度 medium）。

大整数分叉思路（原文）：

```
if([1,0][10000000000000001 - 10000000000000000]){
    ...node...
}else{
    // comment
}
```

## 变体与关联

- **变体（单后端时间盲注）**：不依赖"三端一致"回显差异，直接对 Python 后端 `eval` 用 `sleep` 做时间盲注（chr 拼接见 [[ctf-web-python-eval-chr-concat-time-blind-whitelist]]）。
- **变体（BSON 类型伪造型校验绕过）**：若表达式经 BSON 传输，可用 `_bsontype: Symbol` 对象让正则只看到 `[object Object]`（见 [[ctf-web-bson-bsontype-symbol-tostring-validation-bypass]]）。
- **关联**：[[web-nodejs-class-validator-proto-key-validation-skip]]（同系列题目修复前的 NestJS class-validator `__proto__` 跳过校验）。
- **边界**：后一版把传输统一成 JSON 并给 axios 加 `timeout: 200` 修掉时间盲注；若只返回"一致/不一致"或各端独立校验，需重新构造 polyglot。

## 检测与防御

- 不要把多后端"结果一致才回显"当安全边界：每个后端都应独立做输入校验与权限控制；多模裁决结果不一致本身应告警。
- 长度/字符白名单校验不要被业务布尔开关（VIP）短路；对 DTO 做严格类型与白名单（`whitelist`/`forbidNonWhitelisted`），不接受未声明字段。
- 表达式后端禁用 eval、改 AST 白名单；各后端容器隔离 flag 文件，不让"读本地文件"成为任何后端的可达能力。
- 检测：同一接口高频重复提交、同 IP 大量同模板长表达式；响应由 classified 变回显的频率异常。
