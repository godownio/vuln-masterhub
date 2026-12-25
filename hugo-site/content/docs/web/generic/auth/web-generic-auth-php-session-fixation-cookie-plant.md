---
id: web-generic-auth-php-session-fixation-cookie-plant
title: PHP 会话固定（Cookie 预置）：构造页面用 document.cookie 写入攻击者选定的 PHPSESSID 并诱导登录，登录后不轮换会话 ID 即复用接管会话
type: scenario
domain: web
path: web/generic/auth
technique: php-session-fixation-cookie-plant-no-regenerate
tags:
- web
- php
- session
- session-fixation
- cookie
- phpsessid
- authentication-bypass
- hijack
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1352
  verified_at: '2026-12-17T08:06:10+08:00'
  notes: '已对照原文全文与图片核对：PHP session_start() 后 Set-Cookie PHPSESSID、服务端 sess_<id> 文件存储（name|s:5:"admin";）、演示登录代码 session_start() 后校验 zhanghao/mima 写 $_SESSION[''name''] 且不调用 session_regenerate_id、Burp 抓包 Cookie: PHPSESSID=123456789、服务端新建 sess_123456789、构造页面 document.cookie=''PHPSESSID=123456789'' + 表单，均与原文及图 04/08/09/10 一致；domain=web 与 path 首段一致；原文未写受影响版本，未设 affected_versions 正确；无来源 URL/作者/比赛名。dedup 复核：与 web-generic-auth-php-session-file-read-hijack-admin（读 sess_ 文件窃取既有会话）及 web-generic-auth-php-session-id-request-param-fixation（session_id() 参数入口）触发条件与 PoC 不同，非同一利用链。未验证点：作者未贴攻击者复用 123456789 后进入管理员界面的截图，''合法登录''为原文陈述与流程推导（confidence=medium 合理）。'
url: /docs/web/generic/auth/web-generic-auth-php-session-fixation-cookie-plant/
draft: false
kb_aliases:
- PHP 会话固定
- session fixation
- PHPSESSID 固定
- document.cookie 设置 PHPSESSID
- 会话固定劫持
- 会话 ID 不轮换
---

## 一句话结论

PHP 默认用 Cookie 里的 `PHPSESSID` 关联服务端 `sess_<id>` 会话文件；如果应用登录成功后不调用 `session_regenerate_id()` 轮换会话 ID（且 PHP `session.use_strict_mode=0`，客户端带来的未知 ID 会被直接采用），攻击者先选定一个会话 ID 并设法写进受害者的浏览器（如 XSS/同源页面 JS `document.cookie='PHPSESSID=123456789'`、URL 传参、Set-Cookie 注入），诱导受害者在该会话下完成登录，认证态就落进攻击者已知的 `sess_<攻击者选定ID>`；攻击者随后携带同一 `PHPSESSID` 访问即已登录（会话有效期内）。

## 原理

- **PHP 会话机制**：`session_start()` 时 PHP 依据请求 Cookie（默认名 `PHPSESSID`）中的 ID 加载 `session.save_path` 下的 `sess_<id>` 文件，文件不存在则新建；`$_SESSION` 中的数据（登录后写入的身份信息）序列化保存在该文件里。HTTP 无状态，服务端仅凭这个 ID 识别你，ID 泄露/被预置即等于身份被控。
- **会话固定**：攻击者不窃取受害者的会话 ID，而是让受害者"使用攻击者预先知道的 ID"。流程：① 攻击者选定或持有一个 session id（如 `123456789`）；② 用某种手段让受害者浏览器带着该 ID 登录；③ 登录成功后服务端把认证信息写入该 ID 对应的会话；④ 攻击者用同一 ID 访问，服务端认其为已登录用户。
- **为什么 PHP 侧能成立**：① PHP 默认 `session.use_strict_mode=0`，客户端提交一个尚不存在的 `PHPSESSID` 时 PHP 会"采纳"它并新建同名会话文件，而不是拒收重发新 ID；② 示例应用登录逻辑只写 `$_SESSION["name"]=$username;`，未调用 `session_regenerate_id(true)`，登录前后会话 ID 不变。
- **如何把固定 ID 写进受害者浏览器**（文中给出三种重置 sessionid 的途径）：① 利用 XSS，在目标域执行 `document.cookie='PHPSESSID=123456789'`（演示中为同源 127.0.0.1 构造页面内嵌 JS 直接设置）；② URL 传递（session.use_only_cookies=0 或 use_trans_sid 时的 URL 重写，如 `?PHPSESSID=test123`）；③ 通过 `Set-Cookie` HTTP 响应头（如响应拆分/子域 Cookie 注入/攻击者控制页面绑定）。
- **演示的 PHP 认证代码**：`session_start()` 后校验 POST 的 `zhanghao`/`mima`，成功即 `$_SESSION["name"]=$username;`；未登录时 `$_SESSION['name']==""` 提示无权限。正是"登录不换 ID"的典型写法。
- **边界**：登录后调用 `session_regenerate_id(true)`、`session.use_strict_mode=1`、会话与 IP/UA 强绑定、无法在受害者浏览器植入 Cookie 时，该链不成立。

## 触发条件

- 应用用 PHP 文件会话做登录认证，且登录成功后不轮换会话 ID（无 `session_regenerate_id`）。
- PHP 未开 `session.use_strict_mode=1`（默认 0，会采用客户端提交的未知 PHPSESSID）。
- 攻击者能让受害者在目标域带上自己指定的 `PHPSESSID`：XSS、同源/子域 Cookie 写入、URL 传递（`session.use_only_cookies=0`/`use_trans_sid`）、Set-Cookie 注入等。
- 会话未与 IP/UA 等强绑定，且受害者登录后的会话在有效期内（会话在浏览器关闭后服务端并不立即失效）。

## 利用步骤

1. 确认目标用 `PHPSESSID` 做会话凭证（访问任意页面看 `Set-Cookie: PHPSESSID=...`）。
2. 攻击者选定一个固定 ID（如 `123456789`），或自己先访问目标拿一个已知 ID。
3. 构造页面/链接让受害者的浏览器带上该 ID 并登录：演示页面用 JS `document.cookie='PHPSESSID=123456789'` + 登录表单（含账号/密码输入框）提交到 `/login.php`。
4. 抓包可见提交的 `Cookie: PHPSESSID=123456789`；受害者登录成功后服务端新建/写入 `sess_123456789`（内容如 `name|s:5:"admin";`），说明认证态已挂在该固定 ID 下。
5. 攻击者携带 `Cookie: PHPSESSID=123456789` 访问目标（如 `/login.admin.php`），服务端加载该会话文件，直接以受害者身份登录。
6. 若站点支持 URL 传递会话 ID，可直接构造 `http://target/login.php?PHPSESSID=123456789` 诱导点击，更加隐蔽。

## PoC

攻击者构造的固定页面（Burp CSRF PoC 结构，含 JS 设置 PHPSESSID）：

```html
<html>
  <meta charset="utf-8" />
  <body>
  <script>history.pushState('', '', '/')</script>
    <form action="http://127.0.0.1/login.php" method="POST">
    用户名称：<input type="text" name="zhanghao"><br/><br/>
    用户密码：<input type="password" name="mima"><br/><br/>
      <input type="hidden" name="denglu" value="..." />
      <input type="submit" value="Submit request" />
      <meta http-equiv='Set-Cookie' content='PHPSESSID=22333'>
    </form>
    <script type='text/javascript'> document.cookie='PHPSESSID=123456789' </script>
  </body>
</html>
```

```php
// 服务端演示代码：登录成功后不轮换 session id
<?php session_start(); ?>
if($_POST['zhanghao'] == $username && $_POST['mima'] == $password)
{
    $_SESSION["name"]=$username;
}
if ($_SESSION['name'] == "")
{
    echo "<script>alert('对不起，你没有权限');location.href='index.php'</script>";
}
```

```http
# 受害者登录请求（Burp 抓包）
POST /login.php HTTP/1.1
Host: 127.0.0.1
Cookie: PHPSESSID=123456789
Content-Type: application/x-www-form-urlencoded

zhanghao=admin&mima=admin&denglu=...

# 登录后服务端创建 sess_123456789（内容 name|s:5:"admin";）
# 攻击者复用同一 ID：
GET /login.admin.php HTTP/1.1
Host: 127.0.0.1
Cookie: PHPSESSID=123456789
```

## 变体与关联

- 变体：固定途径换成 URL 传递（`?PHPSESSID=<id>`，session.use_only_cookies=0 / use_trans_sid）、`Set-Cookie` 响应头注入、子域 Cookie 注入（cookie tossing）或 XSS `document.cookie`。
- 变体：先让受害者访问带 `PHPSESSID=<攻击者ID>` 的正常链接（此时尚未登录，服务端创建空会话文件），受害者之后在站内正常登录即被固定。
- 关联：[[web-generic-auth-php-session-id-request-param-fixation]]——该卡是应用代码把请求参数直接交给 `session_id()` 的 CMS 级漏洞；本卡是标准 PHP 会话机制下靠预置 Cookie + 登录不轮换 ID 的通用会话固定，触发条件与 PoC 不同。
- 关联：[[web-generic-auth-session-fixation-config-param-attribute-control]]（Java `config` 参数写 session 固定 JSESSIONID）、[[web-generic-auth-php-session-file-read-hijack-admin]]（读 `sess_*` 文件获取会话 ID）、[[web-generic-auth-logout-session-not-invalidated]]（注销不销毁会话）。
- 边界：`session_regenerate_id(true)`、`session.use_strict_mode=1`、会话绑 IP/UA、无法植入 Cookie 时失效。

## 检测与防御

- 修复：登录成功后立即 `session_regenerate_id(true)` 并作废旧会话；`php.ini` 设 `session.use_strict_mode=1`（拒绝客户端提交的未知 ID）、`session.use_only_cookies=1`（禁 URL 传 ID）、`session.use_trans_sid=0`；Cookie 设 `HttpOnly`/`Secure`/`SameSite`。
- 检测：登录前后 `PHPSESSID` 未变化；登录请求的会话文件在认证前已由其他来源创建/使用；同一 `PHPSESSID` 跨不同浏览器/UA/IP 活跃；响应/页面中出现 `document.cookie` 写 `PHPSESSID` 的可疑脚本。
- 加固：会话与用户主体（登录事件）绑定，敏感操作二次认证；会话超时缩短并在浏览器关闭后服务端及时失效。
