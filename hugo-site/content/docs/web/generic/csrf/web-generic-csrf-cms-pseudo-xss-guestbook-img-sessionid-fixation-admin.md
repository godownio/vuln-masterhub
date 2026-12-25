---
id: web-generic-csrf-cms-pseudo-xss-guestbook-img-sessionid-fixation-admin
title: 某 CMS 伪 XSS（前台留言存储型 HTML 注入、后台列表原样渲染）作 CSRF 载体：<img> 指向 302 跳转脚本把已登录管理员带进带 sessionid 的后台 URL 完成会话固定，接管后台后模板编辑 getshell
type: scenario
domain: web
path: web/generic/csrf
technique: pseudo-xss-html-injection-img-redirect-sessionid-session-fixation
tags:
- php
- cms
- csrf
- html-injection
- pseudo-xss
- session-fixation
- sessionid
- img-tag
- admin-takeover
- template-editor
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1479
  verified_at: '2026-12-21T16:18:34+08:00'
  notes: 已对照原文及5张随文图片核对：伪XSS留言HTML注入、session()中REQUEST sessionid在session_starts前调用session_id、Auth::check→checkLogin→session调用链、前台模板编辑写PHP getshell、phpinfo 5.6.27等均与原文一致；affected_versions未填（原文1.4.6仅为审计版本）合理；无CVE。
url: /docs/web/generic/csrf/web-generic-csrf-cms-pseudo-xss-guestbook-img-sessionid-fixation-admin/
draft: false
kb_aliases:
- 伪XSS 到 Getshell
- 伪XSS CSRF 会话固定
- 留言 HTML 注入 管理员后台
- img 标签 CSRF 会话固定
- sessionid 会话固定 伪XSS
- 跳转脚本 监控 管理员访问
- 无可执行脚本 HTML 注入 也有危害
---

## 一句话结论

前台留言内容允许插入 HTML 标签（"伪 XSS"，构造不成 JS 执行），而后台留言列表原样渲染这些标签 → 攻击者在留言里放 `<img src="http://攻击者/跳转脚本">`，管理员在后台查看留言时浏览器自动发请求；攻击者公网的 302 跳转脚本记录访问并通知攻击者，同时把管理员跳到 `...&sessionid=<指定值>` 的后台地址；该 CMS 的 `session()` 会把 REQUEST 中的 `sessionid` 传给 `session_id()`，管理员浏览器会话 ID 因此被切到攻击者已知的值，攻击者带 `PHPSESSID=<指定值>` 即可复用管理员会话进入后台，再用后台「前台模板」编辑功能写入 PHP 代码 getshell。

## 原理

- **伪 XSS（HTML 注入）**：原文在前台留言发现可插入 HTML 标签的"伪 xss"（能插标签但构造不成可执行脚本）。后台「结构管理 → 独立表中数据」留言列表把留言内容原样输出——截图里留言内容列直接渲染出 `<img src=test>` 的坏图（admin sort/placelist 页，form action 指向 extendfield/mesdel）。虽不能执行 JS，但 `<img>`、`<iframe>`、`<link>` 等标签会自动发起请求，足以充当 CSRF 载荷。
- **CSRF 目标——会话固定**：`protected/include/lib/common.function.php` 的 `session()`：

```php
function session($name='',$value = '') { //session固定
    if(empty($name)){
        return $_SESSION;
    }
    $sessionId = request('request.sessionid');
    if(!empty($sessionId)){ //不为空，就设置session_id
        session_id($sessionId);
    }
    if(!isset($_SESSION)){
        session_starts();
    }
    if($value === ''){
        $session = $_SESSION[$name];
    }else if($value==null){
        unset($_SESSION[$name]);
    }else{
        $session = $_SESSION[$name] = $value;
    }
    return $session;
}
```

  `request('request.sessionid')` 从 REQUEST（GET/POST/COOKIE 等合并来源）取 `sessionid`，非空就在 `session_starts()` 之前调用 `session_id($sessionId)`——PHP 会话 ID 可由请求参数决定。
- **为什么每个后台请求都会走到**：后台公共控制器 `class commonController extends baseController` 的 `__construct()` 里 `$config['AUTH_LOGIN_URL']=url('admin/index/login')` 等配置后调用 `Auth::check($config)`（"登陆和权限检查"）。`Auth::check` 先 `self::init($config)`（"先调用 init，session_starts 进行 session 初始化"），再 `if(false==self::checkLogin()) self::nologin();`；`checkLogin()` 里 `$groupid=session(self::$config['AUTH_SESSION_PREFIX'].'groupid')` 又调 `session()`。所以任何带 `sessionid` 参数的后台页面请求都会强制切换 PHP 会话 ID。
- **投递与通知**：管理员在后台看留言 → `<img>` 加载攻击者公网服务器上的跳转脚本（原文建议脚本名设复杂些防扫描）→ 脚本统计/记录访问的服务器并第一时间邮件通知攻击者"管理员已触发"，同时跳转到带 `sessionid` 的后台 URL（如 `http://target/index.php?r=admin/index/index&sessionid=123test`）。原文只明说"放一个跳转脚本"并"统计访问了这个跳转脚本的服务器"，跳转目标按上下文即该会话固定 URL。
- **接管**：会话 ID 被固定为攻击者指定值后，攻击者在自己请求里设置 `PHPSESSID=<自己设置的 session_id>` 即可访问后台（原文："攻击成功之后，设置 PHPSESSID=你自己设置的 session_id，然后带着这个 cookie 请求即可访问后台"）。
- **后台 getshell**：进入后台后「前台模板」（default 模板文件列表：index_index.php 等，均有编辑按钮）可直接编辑模板文件写入 PHP 代码，访问首页即执行（原文以此验证，首页出现 phpinfo：PHP Version 5.6.27）。
- **原文另一路径（未采用）**：后台 `filesController::del` 接收 `fname` 拼路径后 `unlink/del_dir`，无过滤且该请求没有 CSRF 防护（"后台大部分请求是有 csrf 防护的，但有一些是没有"）；作者想到 CSRF 让管理员删 `install.lock` 后重装 getshell，但因"动作太大、容易被管理员发现"改为上面的伪 XSS + 会话固定链。
- **版本**：原文审计对象为某 CMS 1.4.6（原文表述为审计版本，未给受影响区间）。

## 触发条件

- 某 CMS 前台留言/自定义表单允许在内容中提交 HTML 标签，且后台留言列表（或管理页）原样渲染（未做 HTML 转义/实体化）；
- 后台公共控制器在每个后台请求都执行 `Auth::check` → `session()`，且 `session()` 接受 REQUEST 的 `sessionid` 并在 `session_start()` 前 `session_id()`；
- 管理员会打开后台留言管理页（渲染留言内容）；
- 攻击者有公网可访问的 302 跳转脚本（通知触发 + 跳转），并知道后台入口 URL；
- 登录后不轮换会话 ID、会话未强绑定 IP/UA。

## 利用步骤

1. 准备攻击者公网跳转脚本 `/r3nd0m`：记录/统计访问（邮件通知），302 到 `http://target/index.php?r=admin/index/index&sessionid=<attacker-id>`（任意自选值，如 `123test`）。
2. 在前台留言内容提交 `<img src="http://attacker.example/r3nd0m">`（伪 XSS，无需 JS）。
3. 等待管理员在后台查看留言：img 自动加载 → 攻击者脚本收到请求并通知 → 管理员浏览器被跳到带 `sessionid` 的后台 URL。
4. 该请求经过 `session()` → `session_id('<attacker-id>')`，管理员浏览器会话被切到该 ID；攻击者设置 Cookie `PHPSESSID=<attacker-id>` 访问后台，验证已拿到管理员会话。
5. 进入后台 → 前台模板（default）→ 编辑 `index_index.php` 等模板文件写入 PHP 代码 → 访问首页 getshell（原文字段写入后在首页看到 phpinfo，PHP Version 5.6.27）。

## PoC

留言内容（示意）：

```html
<img src="http://attacker.example/r3nd0m-script">
```

攻击者跳转脚本（示意，按原文"跳转脚本 + 访问统计"）：

```
记录访问 / 发邮件通知
302 Location: http://target/index.php?r=admin/index/index&sessionid=123test
```

关键源码（原文）：

```php
// protected/include/lib/common.function.php —— session 固定
$sessionId = request('request.sessionid');
if(!empty($sessionId)){ session_id($sessionId); }
if(!isset($_SESSION)){ session_starts(); }

// Auth::check → Auth::init(内含 session_starts) → checkLogin() → session(AUTH_SESSION_PREFIX.'groupid')
// commonController::__construct() → Auth::check($config)（每个后台请求）
```

## 变体与关联

- 会话固定本体（同 CMS 的 `sessionid` 请求参数）：既有卡 `web-generic-auth-php-session-id-request-param-fixation`（已含该 CMS GET `sessionid` 的 PoC）；本卡的新增点是"伪 XSS 存储型 HTML 注入 + img/302 跳转脚本自动投递 + 触发通知"，不依赖社工发送链接。
- 同产品相关：`web-generic-xss-yxcms-html-in-html-out-decode-stored-xss`（后台编辑页 `html_out` 解码导致的存储型 XSS，与本卡后台列表直接渲染的伪 XSS 不同）、`web-php-rce-yxcms-default-admin-template-file-webshell`（后台模板文件管理新建 x.php→getshell）、`web-php-yxcms-admin-files-del-photo-delpic-arbitrary-file-delete`（后台 files/del 任意文件删除，原文另一未采用路径）。
- 变体：不能自动触发时改为诱导管理员点击链接触发 CSRF；无 `img` 可用 iframe/link/prefetch 等；跳转脚本可用短链平台或 DNSLog 兼作触发通知。

## 检测与防御

- 检测：前台留言内容出现 `<img`、`<iframe`、`<script` 等标签；后台渲染页面未做输出编码；后台请求 URL 带 `sessionid` 等参数；管理员会话 ID 中途变更或同一 ID 跨 IP/UA 使用；模板文件被编辑（含 `<?php` 注入）。
- 防御：对留言等不可信内容输出统一 `htmlspecialchars()`（按 HTML 上下文编码）；`session_id()` 不接受请求参数（只信任服务端生成的 Cookie 会话 ID）；登录成功 `session_regenerate_id(true)` 轮换；会话与 UA/IP 弱绑定+异常告警；模板编辑二次认证/审计；对后台请求加 CSRF token 与同源校验。
