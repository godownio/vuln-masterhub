---
id: web-php-file-inclusion-thinkphp32-empty-display-runtime-log-include
title: ThinkPHP 3.2.3 _empty 把 URL 方法名原样传给 display：a 参数填 Runtime 日志绝对路径，包含日志执行 PHP
type: scenario
domain: web
path: web/php/file-inclusion
technique: thinkphp32-empty-method-display-arbitrary-template-include
tags:
- php
- thinkphp
- thinkphp3
- file-inclusion
- log-poisoning
- rce
- template
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V916
  verified_at: '2026-11-17T17:49:21+08:00'
  notes: 已对照原文与 10 张图片核对：THINK_VERSION=3.2.3、VueController::_empty(){display()}、Controller::__call 对不存在方法调用 _empty、案例 a=C:/xampp/htdocs/zan/runtime/logs/home/21_04_03.log 成功包含日志（图 04）、display 默认 protected（图 09）与 public display+content 直接执行（图 10）均与原文一致。修正：默认 TP3.2 日志并不记录 URI/UA，而是 INFO/SQL/错误通知（原文日志截图即此类），日志落码步骤原文未演示、需按目标实测；编码坑表述同步修正。与 TP3.2 show/fetch content eval、TP5 view 包含等卡非同一链。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-thinkphp32-empty-display-runtime-log-include/
draft: false
kb_aliases:
- TP3.2 _empty 文件包含
- display 任意文件包含
- a 参数包含日志
- ThinkPHP 3.2.3 日志包含
- VueController _empty
- 空方法自动加载模板
---

## 一句话结论

基于 ThinkPHP 3.2.3 二开的系统里，控制器若实现 `public function _empty($methed_name){ $this->display($methed_name); }`，路由中「不存在的方法名」会被原样当作模板路径交给 `display()`；攻击者先用带 PHP 代码的请求把代码写进 `Runtime/Logs/...` 运行日志，再把 `a` 参数设为该日志的绝对路径，`display()` 就会把日志文件当模板编译包含，执行其中的 PHP 代码。

## 原理

- **`_empty` 的调用时机**：ThinkPHP 3.2 的 `Controller::__call` 在请求的方法不存在时触发；若子类定义了 `_empty`（空方法），会把调用转给 `_empty($method, $args)`。因此 URL 里 `a`（或 pathinfo 的末段）填的「方法名」会原封不动成为 `_empty` 的第一个参数。
- **`display()` 接受模板文件路径**：`Controller::display($templateFile)` 委托给 `View::display()` → `View::fetch()`，`$templateFile` 可以是模板名，也可以是一个文件路径；当路径存在时，模板引擎会读取/编译并 `include` 该文件。开发者本意是「拦截空方法、自动按方法名加载同名 html 模板」，却把外部可控字符串直接当路径。
- **任意文件包含**：`_empty` 不做任何校验，传入绝对路径（案例 `C:/xampp/htdocs/zan/Runtime/Logs/home/21_04_03.log`）即可包含服务器上任意可读文件；模板引擎编译时 PHP 代码会被执行，纯文本则可能被输出。
- **为什么选日志**：TP 运行日志路径可预测（默认 `Application/Runtime/Logs/{模块名，如 home}/YY_MM_DD.log`，案例为自定义 RUNTIME_PATH 下的 `Runtime/Logs/home/`），默认内容以框架 INFO、SQL、PHP 错误/通知为主（原文日志截图即为此类内容），是否记录 URI/UA 取决应用配置。把 `<?php ... ?>` 塞进会出现在错误/通知消息里的输入（例如触发以可控字符串为键/内容的 Undefined index、SQL 报错等）让代码落入日志，再包含该日志即可把「文件包含」升级为 RCE（原文只演示了包含日志成功，落码步骤需按目标日志内容实测选择写入点）。
- **编码坑**：payload 若经 URL 编码后才被日志记录，日志里落下的是 `%3C...%3E`，包含后只是文本；需通过代理构造原始请求或选择不经解码的写入点，确保落盘的是可执行的 `<?php ... ?>`。
- **番外（同一 sink 的另一入口）**：ThinkPHP 3.2.3 `Controller::display` 默认是 `protected`；如果某个前台控制器把它改成 `public`，就可以直接请求 `a=display&content=<?php ...?>`，`display` 的 `$content` 参数会作为模板内容被渲染执行，无需文件包含。这类写法常被留作后门。

## 触发条件

- 目标为 ThinkPHP 3.2.x 二开系统（案例为 3.2.3），且某个控制器实现了把方法名直接传给 `display()` 的 `_empty`。
- 攻击者能访问该控制器（一般前台即可，无需登录）。
- 能向一个 Web 进程可读的文件写入 PHP 代码：运行日志可写且路径可预测，或存在其他可写、可读的文件。
- 知道日志日期与目录（按目标的应用目录结构调整）。

## 利用步骤

1. 探测空方法：请求该控制器下一个不存在的方法（如 `?m=Home&c=vue&a=test123`），若返回模板不存在/内容为空而非 404/方法不存在错误，说明 `_empty` 生效且把方法名传给了 `display`。
2. 写日志：发送带有 `<?php system('id'); ?>`（或 `<?=phpinfo();?>`）的请求，把代码写进当天的运行日志；注意用代理发送未编码的原始请求行，或把 payload 放在 User-Agent 等日志会记录的头中。
3. 包含日志：把 `a` 参数设为日志绝对路径，如 `?m=Home&c=vue&a=<应用根目录>/Runtime/Logs/home/YY_MM_DD.log`；页面回应中出现命令输出即 RCE。
4. 后续：读取配置/数据库凭据、写 webshell，或按需包含其他可写文件。
5. 若发现控制器把 `display` 公开，可改试 `a=display&content=<?php ...?>` 直接执行模板内容。

## PoC

探测：

```http
GET /index.php?m=Home&c=vue&a=test123 HTTP/1.1
Host: target
```

写日志（示意：默认 TP3.2 日志以 INFO/SQL/错误消息为主，需按目标实测选择会落盘的字段；原始请求行避免 URL 编码）：

```http
GET /index.php?m=Home&c=vue&a=<?=phpinfo();?> HTTP/1.1
Host: target
User-Agent: <?=phpinfo();?>
```

包含日志：

```http
GET /index.php?m=Home&c=vue&a=C:/xampp/htdocs/zan/Runtime/Logs/home/21_04_03.log HTTP/1.1
Host: target
```

（Linux 目标把 `a` 换成 `/var/www/html/Application/Runtime/Logs/Home/YY_MM_DD.log` 等实际路径。）

## 变体与关联

- **番外入口**：`display` 被改为 public 时 `a=display&content=<?php phpinfo();?>` 直接执行（案例环境验证过），见本文 PoC 最后一步；这是同一 sink 的另一种触发。
- **同框架其它包含链**：TP3.2 的 assign 数组 `_filename` 覆盖见 [[web-php-framework-thinkphp32-assign-filename-extract-overwrite-include]]；模板缓存/上传图片解析见 [[web-php-framework-thinkphp32-cache-option-template-cache-include-rce]]、[[web-php-framework-thinkphp32-parse-template-isfile-uploaded-image-rce]]。
- **日志包含通用手法**：[[web-php-file-inclusion-access-log-poisoning-webshell]]、[[web-php-framework-thinkphp-runtime-log-web-exposure-app-debug]]（日志可被 Web 直接访问的暴露面）。
- **边界**：`_empty` 若对方法名做白名单/过滤则失效；日志不可读、路径未知或不可写时需换可写文件；未编码的 `<` 写入失败时包含日志只有文本；TP3.2 已停止维护，但二开系统存量很大。

## 检测与防御

- **代码**：不要 `display($methodName)` 直接传入路由方法名；改为白名单映射模板文件名，或 `display('Index/' . $safeName)` 前做正则/目录约束；不要把 `display` 改成 public，更不要暴露带 `content` 的渲染入口。
- **部署**：`Runtime` 目录移出 Web 根或禁止外部访问；关闭不必要的 debug 日志；日志文件权限最小化；升级/替换已 EOL 的 ThinkPHP 3.2。
- **检测**：请求参数 `a` 中出现 `/`、`\`、`.log`、盘符、`Runtime` 等路径特征；访问日志/UA 中出现 `<?php`、`<?=`；同一会话先写含代码的请求再请求日志路径的时序；模板编译缓存目录出现异常文件。
- **响应**：排查 Web 目录与 Runtime 下是否有 webshell/被篡改文件，审计近期日志中的包含尝试，轮换配置中的凭据。
