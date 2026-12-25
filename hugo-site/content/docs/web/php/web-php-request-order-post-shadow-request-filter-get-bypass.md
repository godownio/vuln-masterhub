---
id: web-php-request-order-post-shadow-request-filter-get-bypass
title: PHP `$_REQUEST` 过滤 + `$_GET` 取值的同名参数遮蔽绕过：request_order=GP 下 POST 同名值覆盖 `$_REQUEST`，业务仍读到 GET 原值
type: scenario
domain: web
path: web/php
technique: php-request-order-post-shadow-request-filter-get-bypass
tags:
- php
- request-order
- superglobal
- filter-bypass
- magic-hash
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1141
  verified_at: '2026-12-13T10:15:11+08:00'
  notes: 已对照原文 ez_md5 段与图 04/05/06 核对：$_REQUEST 遍历过滤与 $_GET 取值错位、request_order=GP 下 POST 同名值覆盖 $_REQUEST 的方向、魔术哈希对 0e215962017/s878926199a、Build[CTF.com 未闭合括号构造带点键 Build_CTF.com、md5 目标值 1145146803531 均与原文一致；修正原稿两处：示例哈希对含纯数字值 240610708（本不需遮蔽）改为原文用例且两者均含字母，带点键构造由 Build_CTF[com（实际得到 Build_CTF_com）改为 Build[CTF.com
url: /docs/web/php/web-php-request-order-post-shadow-request-filter-get-bypass/
draft: false
kb_aliases:
- request_order 遮蔽绕过
- $_REQUEST 与 $_GET 取值错位
- POST 同名参数覆盖 GET
- 魔术哈希黑名单绕过
- 超全局变量取值不一致绕过
---

## 一句话结论

当校验逻辑遍历 `$_REQUEST` 做字符黑名单、而业务逻辑用 `$_GET` 取同名参数时，PHP 默认的 `request_order = "GP"` 会让 POST 的同名值在 `$_REQUEST` 中覆盖 GET 值：过滤看到的是无黑名单字符的 POST 占位值，业务读到的却是带黑名单字符的 GET 原值，黑名单被整体绕过。

## 原理

- PHP 的 `request_order`/`variables_order` 决定超全局的填充顺序。php.ini 默认 `request_order = "GP"`：`$_REQUEST` 先并入 GET、再并入 POST，同名键**后写入的 POST 覆盖 GET**。
- 校验侧与业务侧读的不是同一个超全局：`foreach ($_REQUEST as $value) { if (preg_match('/[a-zA-Z]/i', $value)) die(); }` 检查的是合并后的值；而 `$a = $_GET['a'];` 永远取原始 GET 值。两条读取路径对同名参数可见性不同，构成差分。
- 因此只要 GET 与 POST 同时提交同名参数，过滤审的是 POST 值（可放纯数字/无字母占位），业务用的是 GET 值（可带任意字母）。攻击需要的“带字母”与过滤禁止的“字母”被拆到了两个不同的超全局里。
- 本例第二层用松散比较 `md5($a) == md5($b)`：选一对 0e 魔术哈希（本例 `0e215962017` 与 `s878926199a`，摘要分别以 `0e2912…`、`0e5459…` 开头），`==` 时按数值比较相等，而字符串本身不相等，`$a != $b` 同时成立。这两个 GET 值都含字母、会被过滤拦截，正好由前述遮蔽绕过送进去。

## 触发条件

- PHP 使用默认 `request_order = "GP"`（或任何 POST 在 GET 之后合并的配置，如 `GPC` 中 POST 在 GET 后）。
- 过滤/校验代码读 `$_REQUEST`（或手工合并 `$_GET + $_POST` 且 POST 在后），业务代码读 `$_GET`（反向亦成立：过滤读 `$_GET`、业务读 `$_REQUEST`）。
- 过滤按参数**值**做字符黑名单，且攻击所需的值恰好命中黑名单字符。
- 网关/WAF 不额外阻断“同名参数同时出现在 query 与 body”这种正常但少见的请求形态。

## 利用步骤

1. 审计源码，找出“过滤与业务取自不同超全局”的参数：`$_REQUEST` 遍历 + `$_GET`/`$_POST` 取值（或反向）。
2. 把攻击所需的真实值放进 GET（带黑名单字符），在 POST 里放同名参数、值取无黑名单字符的占位（如 `1`）。
3. 过滤遍历 `$_REQUEST` 时命中 POST 占位值，通过；业务 `$_GET` 读到真实值继续执行。
4. 若后续环节要求“带点参数名”（如 `$_POST["Build_CTF.com"]`），再叠加[[web-php-param-name-unclosed-bracket-dotted-key]]的未闭合 `[` 技巧构造带点键，值本身同样要满足黑名单（纯数字即可）。

## PoC

示意（魔术哈希碰撞 + 同名遮蔽 + 带点键构造）：

```http
POST /?a=0e215962017&b=s878926199a HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

a=1&b=1&Build%5BCTF.com=1145146803531
```

- query 里 `a=0e215962017&b=s878926199a` 是 0e 魔术哈希对（`md5("0e215962017")=0e291242476940776845150308577824`，`md5("s878926199a")=0e545993274517709034328855841020`），两者都含字母，直接被过滤拦截；
- body 里 `a=1&b=1` 与 query 同名，`$_REQUEST['a']/$_REQUEST['b']` 变成 `1`，过滤通过；业务 `$_GET['a']/$_GET['b']` 仍是魔术哈希原值；
- `Build%5BCTF.com` 即 `Build[CTF.com`，经 PHP 参数名回退解析（未闭合 `[` 变 `_` 且其后点号保留）得到带点键 `Build_CTF.com`；其值 `md5("1145146803531")=3e41f780146b6c246cd49dd296a3da28`，原文根据 robots 提示 `md5(114514xxxxxxx)` 爆破得到（具体值以目标提示为准）。

## 变体与关联

- **方向反转**：过滤读 `$_GET`、业务读 `$_REQUEST` 时同理——把带黑名单字符的值放 POST、GET 留空或放干净占位。
- **配置变体**：`request_order = "GPC"` 时同名 COOKIE 也会参与覆盖，可用 Cookie 遮蔽；`request_order = "G"` 时 `$_REQUEST` 不含 POST，遮蔽失效。
- **数组形态**：同名参数以数组提交（`a[]=1`）时，`$_REQUEST['a']` 整体被 POST 数组覆盖，过滤遍历到的元素数也随之变化，可用于让过滤循环少检查甚至不检查。
- 关联：[[web-php-param-name-unclosed-bracket-dotted-key]]（带点键构造）。
- 边界：若框架层（如 ThinkPHP/Laravel 的 Request 封装）已统一了参数来源，或过滤直接读 `$_GET` 与业务一致，则本差分不存在。

## 检测与防御

- 检测（审计）：grep `$_REQUEST` 与 `$_GET`/`$_POST` 在同一参数上的混用；过滤循环遍历 `$_REQUEST` 而业务取 `$_GET` 是最典型的错位。
- 修复：过滤与业务强制取同一来源（统一 `$_GET` 或 `$_POST`，禁用 `$_REQUEST`）；按参数名白名单取值；`md5` 比较改用 `===`/`hash_equals`，避免松散比较与魔术哈希。
- 加固：WAF 对“query 与 body 同名参数”告警；应用层对重复参数名直接拒绝。
