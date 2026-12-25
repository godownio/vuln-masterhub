---
id: web-generic-xss-request-superglobal-sanitizer-gap
title: PHP 全局过滤只重写 $_POST/$_GET/$_COOKIE：代码从 $_REQUEST 取参仍是原始值，属性闭合绕过消毒触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: request-superglobal-sanitizer-coverage-gap
tags:
- php
- xss
- input-filter
- superglobal
- code-audit
- attribute-breakout
- addslashes
- htmlspecialchars
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1230
  verified_at: '2026-12-14T07:52:18+08:00'
  notes: 已对照原文全文与15张图核对；inc/conn.php 只重写 POST GET COOKIE 而 ad_manage.php 从 REQUEST 取 keyword、HackBar 属性闭合弹窗与图05一致；同篇其余发现（XFF 限速绕过、XFF 注入、数字型注入、uploadimg_form imgid XSS、phtml 上传、oldimg unlink、重装配置注入）均已由既有卡覆盖，跳过合理；未填 affected_versions 正确（8.2 为测试环境）；未本地复现
url: /docs/web/generic/xss/web-generic-xss-request-superglobal-sanitizer-gap/
draft: false
kb_aliases:
- $_REQUEST 绕过全局过滤
- 超全局变量过滤盲区
- zc_check 盲区
- extract 全局过滤缺口
- superglobal sanitizer gap
---

## 一句话结论

老式 PHP 应用常在入口用“重写超全局”的方式统一消毒（`$_POST=zc_check($_POST); $_GET=zc_check($_GET); $_COOKIE=zc_check($_COOKIE);` 再 `extract`），但 PHP 的 `$_REQUEST` 在请求开始时合成，重写 `$_POST`/`$_GET` 不会更新它——凡从 `$_REQUEST` 取参的代码路径拿到的仍是原始未转义值，输出点不做二次编码即可用 `"><script>alert(1)</script>` 属性闭合触发 XSS。

## 原理

- 典型入口代码（inc/conn.php）：`if($_REQUEST){ $_POST=zc_check($_POST); $_GET=zc_check($_GET); $_COOKIE=zc_check($_COOKIE); @extract($_POST); @extract($_GET); }`，`zc_check()` 对每个值做 `addslashes(htmlspecialchars(trim($v)))`，看起来 POST/GET/Cookie 都被消毒。
- PHP 语义：`$_REQUEST` 在请求启动时由 GET/POST/Cookie 合成一次；之后对 `$_POST`、`$_GET` 变量重新赋值只改变这两个数组，`$_REQUEST` 保持原始值不变。因此 `$x = $_REQUEST['x']` 是消毒体系的漏网通道。
- 案例：后台广告管理 `admin/ad_manage.php` 用 `$keyword = isset($_REQUEST["keyword"]) ? $_REQUEST["keyword"] : '';` 取值，并原样 `echo` 进搜索框：`<input name="keyword" value="<?php echo $keyword?>">`。POST/GET 提交 `keyword="><script>alert(1)</script>` 时，`$_POST`/`$_GET` 里的值已被 `htmlspecialchars` 转义，但 `$_REQUEST` 仍是原文，双引号闭合 `value` 属性、`>` 闭合标签后注入 script，管理员打开该页面即执行（原文 HackBar 实测弹窗）。
- 即使没有全局过滤，输出未编码也是直接原因；全局过滤只是纵深防御，不能替代输出编码。本手法说明的是“消毒覆盖范围”的审计盲区：攻击面取决于代码实际读取哪个超全局变量，而不是入口过滤函数看起来多严格。

## 触发条件

- 应用存在“入口重写超全局变量”的全局过滤（常见于老式 PHP CMS 的 conn.php/common.php，配合 `extract`）。
- 存在从 `$_REQUEST` 取参的代码路径（搜索、分页、排序等常见），且值被输出到 HTML（或拼进 SQL）。
- 输出点未做 `htmlspecialchars` 等上下文编码。

## 利用步骤

1. 审计入口文件：找到全局过滤函数及其重写的变量范围（是否只覆盖 `$_POST`/`$_GET`/`$_COOKIE`）。
2. `grep` 代码中的 `$_REQUEST`、`php://input`、`filter_input`、`extract`，定位读取原始值的参数与输出点。
3. 选一个输出到属性的参数，构造属性闭合 payload：`"><script>alert(1)</script>`（GET/POST 均可，二者都会进入 `$_REQUEST`）。
4. 诱导管理员访问/提交该请求，脚本在后台上下文执行；可替换为窃取 Cookie/后台操作的载荷。

## PoC

```text
POST /admin/ad_manage.php
Content-Type: application/x-www-form-urlencoded

keyword="><script>alert(1)</script>
```

页面渲染结果（属性闭合 + 标签注入）：

```html
<input name="keyword" value=""><script>alert(1)</script>">
```

说明：同一 payload 用 GET 提交（`?keyword=...`）同样有效，因为 `$_REQUEST` 同时接收 GET 与 POST；`$_POST`/`$_GET` 虽被 `htmlspecialchars` 转义，但代码读的是 `$_REQUEST`。

## 变体与关联

- 影响变体：`$_REQUEST` 的值进入 SQL 拼接时同样绕过全局 `addslashes`，需结合数字上下文/未加引号参数评估（见 [[web-generic-sqli-beescms-admin-multi-point-numeric-delete-parent-injection]]）。
- 其他漏网通道：`php://input` 读取的原始 body 不经任何超全局过滤；`extract` 顺序（先 POST 后 GET）导致 GET 覆盖 POST。
- 关联：[[web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass]]（同一后台输出点在新版本改用 stopsqlin 的 REQUEST_URI 黑名单，属另一类过滤缺口）；两者说明“过滤函数覆盖不到”是 XSS 的常见根因。
- 关联：[[web-php-request-order-post-shadow-request-filter-get-bypass]]（同属“过滤与业务读取的超全局不一致”：那张卡是过滤读 `$_REQUEST`、业务读 `$_GET` 的同名遮蔽；本卡是反向——过滤重写 `$_POST`/`$_GET`、业务读 `$_REQUEST` 拿到原始值）。
- 边界：若代码全部通过 `$_POST`/`$_GET`（或已被重写的数组）取值，本缺口不成立；输出侧有编码时也不成立。

## 检测与防御

- 防御：以输出编码为主（HTML 属性用 `htmlspecialchars($v, ENT_QUOTES)`，JS/URL 上下文分别编码）；全局过滤要覆盖 `$_REQUEST` 与 `php://input`，并停止依赖 `extract`。
- 检测：审计时对比入口过滤的变量范围与代码实际读取的超全局；关注 `$_REQUEST` 参数出现在 HTML 属性/SQL 拼接处。
- 加固：统一输入层封装（按来源取参），输出层强制编码；CSP 限制内联脚本。
