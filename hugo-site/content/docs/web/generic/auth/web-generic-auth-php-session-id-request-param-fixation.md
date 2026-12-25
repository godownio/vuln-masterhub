---
id: web-generic-auth-php-session-id-request-param-fixation
title: PHP session_id() 采用请求参数导致的会话固定：XiaoCMS POST session_id 与 YxCMS GET sessionid 复用管理员会话
type: scenario
domain: web
path: web/generic/auth
technique: php-session-id-request-param-fixation
tags:
- web
- php
- session
- session-fixation
- auth-bypass
- cookie
- xiaocms
- yxcms
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1239
  verified_at: '2026-12-14T09:45:58+08:00'
  notes: '已对照原文与图14/15/16/18/19/20/21核对：XiaoCMS session.class.php start() 中 isset($_POST[''session_id'']) 即 session_id() 再 session_start()（图14），POST session_id 后右上角由 quan 变为 admin（超级管理员）（图15/16）；YxCMS common.function.php 的 session() 用 request(''request.sessionid'') 非空即 session_id()（图18），request() 支持 POST/SESSION/REQUEST/COOKIE/GET 且默认分支为 GET（图19，本调用走 $_REQUEST 故 GET 链接有效），&sessionid=PHPSESSID 访问后台进入 当前用户: YX（图20/21）。DVWA Weak Session IDs 为靶场练习，作者未建卡合理。未验证点：未在本机复跑 XiaoCMS/YxCMS；原文未标注受影响版本区间（XiaoCMS v1.0 仅测试环境），未设 affected_versions。'
url: /docs/web/generic/auth/web-generic-auth-php-session-id-request-param-fixation/
draft: false
kb_aliases:
- session_id 请求参数会话固定
- PHP 会话固定
- XiaoCMS 会话固定
- YxCMS 会话固定
- sessionid 参数覆盖会话
- 管理员会话复用
---

## 一句话结论

PHP 应用在 `session_start()` 前把请求参数直接传给 `session_id()`（XiaoCMS 取 POST `session_id`、YxCMS 经 `request()` 取 GET `sessionid`），会话 ID 完全由客户端决定且认证后不轮换；攻击者用自己低权限账号的会话 ID 诱导管理员携带该参数访问，管理员的认证态被关联到这个已知会话，攻击者复用同一 ID 即接管管理员会话。

## 原理

- **PHP 会话机制**：`session_start()` 按 `session_id()` 指定值或 Cookie 中的会话 ID 加载/创建会话；若代码在 `session_start()` 之前执行 `session_id(<请求值>)`，请求方就能指定自己的会话 ID。
- **会话固定**：攻击者预先掌握一个会话 ID，让受害者使用它；受害者完成认证后认证态写入该 ID 对应会话，攻击者用同一 ID 访问即通过认证。成立的前提是登录成功后不重新生成会话 ID。
- **XiaoCMS**：`core/library/session.class.php` 的 `start()` 中，只要 `isset($_POST['session_id'])` 就执行 `session_id($_POST['session_id'])`，随后才 `session_start()`——会话 ID 可由 POST 任意指定。
- **YxCMS**：`protected/include/lib/common.function.php` 的 `session()` 中，`$sessionId = request('request.sessionid')`，非空时 `session_id($sessionId)` 再启动会话；`request()` 支持 POST/SESSION/REQUEST/COOKIE/GET 多种来源，默认走 GET，构造链接即可。
- **为什么能接管**：会话 ID 本应只由服务端生成并在认证后轮换；这里请求参数覆盖了 ID 且登录不换 ID，认证态与会话 ID 的绑定完全被攻击者控制。演示中管理员浏览器使用低权限用户的会话 ID 后，攻击者浏览器刷新即从普通用户变成超级管理员 admin。
- **边界**：登录后调用 `session_regenerate_id(true)`/容器等价的会话轮换、只接受服务端生成的 ID、会话与 IP/UA/设备强绑定时，该链不成立。

## 触发条件

- 应用在 `session_start()` 前用请求参数调用 `session_id()`，且认证后不轮换会话 ID。
- 攻击者拥有低权限账号（或可获取一个已知会话 ID），并能诱导已登录管理员访问带 `session_id`/`sessionid` 参数的链接或自动提交表单。
- 会话未与 IP/UA 等强绑定，攻击者可跨浏览器复用该 ID。

## 利用步骤

1. 注册并登录普通账号，记录其会话 ID（XiaoCMS 由 POST `session_id` 指定/读取；YxCMS 取 PHPSESSID）。
2. 构造让管理员携带该 ID 访问的页面/链接：
   - XiaoCMS：向 `/admin/?xiaocms` 自动提交 `session_id=<普通账号会话ID>` 的表单；
   - YxCMS：诱导管理员访问 `/index.php?r=admin/index/index&sessionid=<普通账号PHPSESSID>`。
3. 管理员（已登录状态）触发后，服务端把会话切换为该 ID，管理员的认证态写入该会话。
4. 攻击者用自己的浏览器（同一会话 ID）访问后台，刷新后显示 `admin（超级管理员）`，获得管理员权限。
5. 验证：访问仅管理员可见的后台功能（内容管理/设置等）确认权限已提升。

## PoC

XiaoCMS（自动提交表单，模拟钓鱼页面）：

```html
<html>
<body>
<form action="http://target/admin/" method="post">
  <input type="hidden" name="session_id" value="<普通账号会话ID>">
  <input type="submit">
</form>
</body>
</html>
```

YxCMS（管理员访问带 sessionid 参数的链接后，攻击者用同一 PHPSESSID 访问）：

```http
GET /index.php?r=admin/index/index&sessionid=<普通账号PHPSESSID> HTTP/1.1
Host: target

# 攻击者复用同一会话
GET /index.php?r=admin/index/index HTTP/1.1
Host: target
Cookie: PHPSESSID=<普通账号PHPSESSID>
```

说明：原文用两个浏览器分别扮演普通用户与管理员，XiaoCMS 演示刷新后右上角由 `quan` 变为 `admin（超级管理员）`，YxCMS 演示复用 PHPSESSID 后进入 `当前用户: YX` 的后台；均为截图实测，未在本机复跑。

## 变体与关联

- 关联：[[web-generic-auth-session-fixation-config-param-attribute-control]]——同为会话固定，但该卡是 Java 应用经 `config` 参数把 `JSESSIONID` 写入会话属性；本卡是 PHP 应用把请求参数直接交给 `session_id()`，机制与 PoC 不同。
- 关联：[[web-generic-auth-php-session-file-read-hijack-admin]]、[[web-generic-auth-php-session-file-write-forge]]——读写 PHP session 文件伪造/劫持会话的相邻路径。
- 关联：[[web-generic-auth-logout-session-not-invalidated]]——注销不销毁会话的复用问题。
- 变体：会话 ID 传递方式可换成 URL 重写（`;PHPSESSID=`）、`session.use_trans_sid`、Cookie 注入等；参数名按目标源码调整。
- 边界：登录后强制轮换会话 ID、会话与 IP/UA 绑定、服务端拒绝客户端指定 ID 时失效。

## 检测与防御

- 检测：请求参数中出现 `session_id`/`sessionid`/`PHPSESSID` 等会话标识字段；同一会话 ID 先后出现普通用户与管理员的活动；登录前后会话 ID 未变化；同一会话在异常 UA/IP 间流转。
- 防御：禁止从请求参数设置会话 ID，只信任服务端生成并通过 Cookie 下发的值；登录成功后 `session_regenerate_id(true)` 强制轮换并销毁旧会话；会话与用户主体绑定；Cookie 设置 `HttpOnly`/`Secure`/`SameSite`。
