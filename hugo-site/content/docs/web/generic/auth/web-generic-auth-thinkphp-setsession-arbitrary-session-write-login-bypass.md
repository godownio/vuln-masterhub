---
id: web-generic-auth-thinkphp-setsession-arbitrary-session-write-login-bypass
title: ThinkPHP 应用 setsession 任意键值写 Session：value[id] 数组注入 $_SESSION['user']，仅判非空的 check_login 被绕过
type: scenario
domain: web
path: web/generic/auth
technique: thinkphp-setsession-arbitrary-write-auth-bypass
tags:
- php
- thinkphp
- session
- auth-bypass
- code-audit
- parameter-tampering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V916
  verified_at: '2026-11-17T17:49:23+08:00'
  notes: 已对照原文与图片核对：Api/CodePayController::setsession 直接把 $_REQUEST['key']/$_REQUEST['value'] 传给 session()（图 07）、check_login 仅判 !empty($_SESSION['user']['id'])、登录控制器写入 user 数组 id/username/avatar（图 08）均与原文一致。key=user&value[id]=1 的请求是按源码推导的 PoC（原文仅结论性说“可构造变量达到未授权登录”，未给具体请求），未在本机执行，confidence medium 恰当。与库内 TP5 _initialize 空 Session、eyoucms get_token 等卡非同一链；原文 AreaController SQL 注入场景库内已有同类 TP where exp 注入覆盖，本卡不涉及。
url: /docs/web/generic/auth/web-generic-auth-thinkphp-setsession-arbitrary-session-write-login-bypass/
draft: false
kb_aliases:
- setsession 任意 Session
- session($key,$value) 注入
- ThinkPHP Session 操控
- check_login 仅判非空
- value[id] 覆盖
- 未授权登录 Session
---

## 一句话结论

API 控制器里若存在 `setsession` 这类把 `$_REQUEST['key']`、`$_REQUEST['value']` 原样交给 ThinkPHP `session($key,$value)` 的方法，攻击者即可任意写 `$_SESSION`；由于 `check_login()` 只判断 `!empty($_SESSION['user']['id'])`，请求 `key=user&value[id]=1` 就能伪造登录态，达到未授权访问后台的目的。

## 原理

- **任意 Session 写入点**：ThinkPHP 3.2 的 `session($name,$value)` 在 `$value` 非空时执行 `$_SESSION[$name] = $value`。案例代码：
  ```php
  $key = (isset($_REQUEST['key']) && !empty($_REQUEST['key'])) ? $_REQUEST['key'] : '';
  $value = (isset($_REQUEST['value']) && !empty($_REQUEST['value'])) ? $_REQUEST['value'] : '';
  session($key, $value);
  ```
  `key` 与 `value` 都来自请求参数，且 `$_REQUEST` 会解析 `value[id]=1` 这类数组语法，于是攻击者可以写入任意键、任意类型（含数组）的值。
- **鉴权只判「存在」**：`check_login()` 的实现是 `if (!empty($_SESSION['user']['id'])) return true;`，只检查登录态结构里有没有一个非空的 `id`，不校验来源、签名或与服务器的绑定关系。攻击者把 `$_SESSION['user']` 直接建成 `['id'=>1]`（`value[id]=1`），就能通过所有依赖 `check_login()` 的页面。
- **为什么数组参数有效**：PHP 会把 `value[id]=1` 解析为 `['id'=>'1']`，`!empty()` 为真，`session('user', ['id'=>'1'])` 把整个数组存入 Session；后续 `$_SESSION['user']['id']` 正常取到 `'1'`。若只允许字符串，部分 PHP 版本（7.x）对字符串取 `['id']` 只会告警并取首字符，非空同样能通过——两种形态都说明「存在即登录」的判据不可靠。
- **端点可达性**：该方法位于 API 控制器（案例 `Api/CodePay`），按文章语境无需登录即可访问；如果该端点本身被鉴权中间件保护，则需要先拿到一个低权限会话再提权。
- **危害**：伪造任意用户的登录态（`user.id`/`user.username` 等），访问仅登录可见的后台/接口；若应用用 Session 判断管理员角色，还可继续构造角色字段提升权限。

## 触发条件

- 应用存在把请求参数直接传给 `session()`（或等价 `$_SESSION[$k]=$v`）的公开方法，且键名/值不做白名单和类型校验。
- 登录态判断只检查 Session 中某个键是否存在/非空，未使用签名、服务端会话绑定或二次校验。
- Web 服务端 PHP 版本对数组参数/字符串偏移行为如案例（PHP 7.x；PHP 8 的字符串偏移会抛错，但数组形态仍可用）。
- 会话由服务端 Session 保存（非纯 JWT/Cookie 签名）时该手法直接成立。

## 利用步骤

1. 阅读源码或抓包定位 `setsession` 一类接口及其路由（ThinkPHP 3.2 常见 `index.php?m=Api&c=CodePay&a=setsession`，或 pathinfo 形式）。
2. 确认登录态字段：从登录代码看 `$_SESSION['user']` 的结构（如 `id`、`username`、`avatar`）以及 `check_login()` 的判据。
3. 发送 `key=user&value[id]=1&value[username]=admin`（或 value 为字符串的非空值），写入伪造登录态。
4. 访问依赖 `check_login()` 的后台页面/接口，确认已登录；按需补充其它 Session 键（角色、权限列表等）。
5. 若目标把管理员判定也放在 Session 中，继续构造对应字段完成提权。

## PoC

```http
GET /index.php?m=Api&c=CodePay&a=setsession&key=user&value[id]=1&value[username]=admin HTTP/1.1
Host: target
Cookie: PHPSESSID=<任意会话>
```

随后携带同一 `PHPSESSID` 访问后台：

```http
GET /admin/index/index HTTP/1.1
Host: target
Cookie: PHPSESSID=<同一会话>
```

说明：具体 URL 随路由配置变化；案例代码出自 `Application/Api/Controller/CodePayController.class.php` 的 `setsession`，登录态结构见登录控制器中 `$_SESSION['user'] = array('id'=>..., 'username'=>..., 'avatar'=>...)`。PoC 未在本机执行。

## 变体与关联

- **值形态变体**：`value` 传数组（最稳）或非空字符串；不同 PHP 版本对 `$_SESSION['user']['id']` 的字符串偏移行为不同，数组形态跨版本更可靠。
- **其它键**：除 `user` 外还可覆写角色、权限、验证码、订单等任何代码读取的 Session 键，造成越权、改价、跳过验证等。
- **关联**：ThinkPHP 初始化 Session 为空导致的未授权改密见 [[web-generic-auth-thinkphp-admin-initialize-session-null-unauth-password-update]]；硬编码密钥伪造 Session 见 [[web-generic-auth-cookie-hardcoded-des-session-forgery]]；同类「存在即登录」判据的绕过见 [[web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass]]。
- **边界**：`setsession` 需要鉴权、或 `session()` 对键名/值做了过滤时失效；使用 JWT/签名 Cookie 且服务端不读 `$_SESSION` 的应用不受影响。

## 检测与防御

- **代码**：删除或下线任意 Session 写接口；如必须保留，对 `key` 做白名单、对 `value` 做类型/取值校验，并仅允许写入与当前会话无关的临时键。
- **鉴权设计**：`check_login()` 不能只判「键存在/非空」，应校验服务端生成的会话标识与用户绑定关系，敏感操作二次鉴权。
- **检测**：请求参数中出现 `key=`+`value[`、对 `setsession` 等接口的异常调用、同一 Session 在短时间内从「未登录」变为访问后台；监控 Session 中 `user` 结构被整体替换的行为（服务端 Session 存储审计）。
- **响应**：发现后销毁受影响会话、轮换 Session 密钥/配置，排查是否已通过伪造登录态进行后台操作。
