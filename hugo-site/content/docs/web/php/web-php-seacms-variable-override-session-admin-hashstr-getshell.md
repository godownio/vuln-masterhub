---
id: web-php-seacms-variable-override-session-admin-hashstr-getshell
title: SeaCMS 9.92 变量覆盖伪造管理员会话：_SESSION[sea_admin_id] 越权 + 普通用户登录写入 hashstr 过双校验，后台功能写 PHP getshell
type: scenario
domain: web
path: web/php
technique: seacms-session-overwrite-admin-hashstr-reuse-getshell
tags:
- php
- seacms
- cms
- variable-override
- session
- auth-bypass
- captcha
- getshell
cve: []
severity: high
confidence: high
affected_versions: SeaCMS 9.92（原文标题标注，文章说明该处已修复）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1273
  verified_at: '2026-12-14T21:10:04+08:00'
  notes: 已对照原文全文与 6 张截图核对：filter.inc.php 先 ${}=_FilterAll 注册再 common.php m_eregi 检查且漏 _SESSION/_FILES、config.php hashstr=md5(库口令.库名.库用户) 双校验、login.php 普通用户登录成功写同一 hashstr、EXP 中 _SESSION[sea_admin_id]=1 与 _SESSION[sea_ckstr]=xwtz、后台百度推送设置写 data/admin/ping.php 执行 phpinfo，均与卡内一致；affected_versions『SeaCMS 9.92（已修复）』与原文标题/正文相符；内部链接均存在；dedup 仅自卡重复，DuomiCMS/beescms 等候选机制不同；PoC 未复跑
url: /docs/web/php/web-php-seacms-variable-override-session-admin-hashstr-getshell/
draft: false
kb_aliases:
- SeaCMS 变量覆盖
- SeaCMS 越权登录
- _SESSION[sea_admin_id]
- sea_ckstr 验证码覆盖
- hashstr 复用
- 海洋CMS 后台 getshell
- SeaCMS session 覆盖
---

## 一句话结论

SeaCMS 9.92 的 `include/common.php` 在检查非法变量名之前就把 `$_GET/$_POST/$_COOKIE` 注册为全局变量，且黑名单漏掉 `_SESSION`；攻击者用 `_SESSION[sea_admin_id]=1` 覆盖管理员 ID，同时在 `login.php` 以普通用户身份登录，借登录流程把不可预测的 `$_SESSION['hashstr']`（= md5(库口令.库名.库用户)）写入同一会话，从而通过后台双重校验越权进入后台，再用后台“百度推送设置”把 PHP 代码写进 `data/admin/ping.php` 获取 webshell。

## 原理

- **变量注册与检查顺序颠倒**：`include/filter.inc.php` 先对 `_GET`、`_POST`、`_COOKIE` 逐层 `foreach`，以 `${$k} = _FilterAll($k, $v)` 把每个参数键注册成全局变量——键名为 `_SESSION` 时，`${'_SESSION'}` 就是 `$_SESSION`，整个会话数组被请求参数替换。随后 `include/common.php` 才用 `m_eregi('^(cfg_|GLOBALS|_GET|_POST|_COOKIE|_REQUEST|_SERVER)', $k)` 检查非法变量名并 `exit`；先注册后检查，且黑名单漏掉了 `_SESSION`、`_FILES`，覆盖已经生效。
- **后台双重校验**（`config.php`）：`$hashstr = md5($cfg_dbpwd.$cfg_dbname.$cfg_dbuser);`，随后 `if($cuserLogin->getUserID()==-1 OR $_SESSION['hashstr'] !== $hashstr) { header(...login.php...); exit(); }`。`getUserID()` 返回构造函数中从 `$_SESSION[sea_admin_id]` 取到的 `userID`，所以第一个条件用 `_SESSION[sea_admin_id]=1` 即可满足；第二个条件需要 `$_SESSION['hashstr']` 等于由数据库配置拼接的 md5，无法直接猜测。
- **hashstr 借普通用户登录写入**：`login.php` 在 `session_start()` 后 `require_once("include/common.php")`，因此请求参数里的 `_SESSION[...]` 在登录处理前已写入会话；而普通用户 `dopost=login` 登录成功时，代码执行 `$_SESSION['hashstr']=$hashstr;`——与后台校验用的是同一个值。攻击者注册一个普通用户并登录，就在同一会话里同时凑齐 `sea_admin_id=1` 与正确的 `hashstr`。
- **验证码同步覆盖**：登录流程校验 `$validate = strtolower(trim($validate))` 与 `$svali`（取自 `$_SESSION['sea_ckstr']`）；请求中同时传 `_SESSION[sea_ckstr]=<小写验证码>`，覆盖 session 里的验证码值使比对通过（原文 EXP 中为必需项）。
- **后台 getshell**：后台“百度推送设置”把表单值（如 `weburl`）写进 `data/admin/ping.php`，写入 `<?php ... phpinfo();//` 形式的 PHP 代码后访问该文件即执行；文章用文件监控在 1 分钟内定位到该写入点。后台路径为随机命名，需先获知（目录扫描/信息泄露），是前置条件而非安全边界。
- **修复边界**：后续版本过滤了 `$_SESSION`、`$_FILES`，但“先注册后检查”的顺序问题仍在——只要找到 `session_start()` 的入口仍可覆盖 `$_SESSION`，只是 `hashstr` 不可预测，需另找泄露或直接利用点。

## 触发条件

- 目标为 SeaCMS 9.92（该处已修复）；`include/filter.inc.php` 的批量变量注册与 `include/common.php` 的“先注册后检查 + 黑名单漏 `_SESSION`”同时存在。
- 存在“先 `session_start()` 再 include `common.php`”的可访问入口（如 `login.php`）。
- 站点开放普通用户注册，攻击者能以普通用户登录以取得 `hashstr`。
- 已获知随机命名的后台路径。
- 后台存在把表单内容写入 PHP 文件的管理功能（如推送设置）。

## 利用步骤

1. 注册普通用户（原文 `demo/demo`），打开登录页获取验证码（原文 `XWTZ`），保持同一 `PHPSESSID`。
2. 发送登录请求，同时用数组参数覆盖会话：`_SESSION[sea_admin_id]=1` 与 `_SESSION[sea_ckstr]=xwtz`（验证码小写）。
3. `common.php` 先完成覆盖，`login.php` 登录成功后再写入正确的 `hashstr`；此时会话同时具备管理员 ID 与后台校验哈希。
4. 携带同一 `PHPSESSID` 访问后台路径，`config.php` 双重校验通过，越权进入后台（原文截图：后台首页显示“您好-1”）。
5. 在后台“百度推送设置”等写文件功能中写入 PHP 代码到 `data/admin/ping.php`，访问该文件执行（原文以 phpinfo 验证），可进一步写入一句话/蚁剑马。

## PoC

覆盖会话并登录普通用户（原文 EXP）：

```http
POST /seacms992/login.php HTTP/1.1
Host: 0.0.0.0
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=ot3pjfmngfkugktsk9ajns5336
Connection: close
Content-Length: 97

dopost=login&userid=demo&pwd=demo&validate=XWTZ&_SESSION[sea_admin_id]=1&_SESSION[sea_ckstr]=xwtz
```

漏洞侧关键代码（原文截图）：

```php
// include/filter.inc.php：先注册
foreach (Array('_GET','_POST','_COOKIE') as $request) {
    foreach ($$request as $k => $v) { ${$k} = _FilterAll($k, $v); }
}

// include/common.php：后检查，且黑名单漏 _SESSION/_FILES
if (strlen($k) > 0 && m_eregi('^(cfg_|GLOBALS|_GET|_POST|_COOKIE|_REQUEST|_SERVER)', $k) && !isset($_COOKIE[$k])) {
    exit('Request var not allow!');
}

// config.php：后台双校验
$hashstr = md5($cfg_dbpwd.$cfg_dbname.$cfg_dbuser);
if ($cuserLogin->getUserID() == -1 OR $_SESSION['hashstr'] !== $hashstr) { header(...); exit(); }

// login.php：普通用户登录成功后写入同一个 hashstr
$_SESSION['hashstr'] = $hashstr;
```

## 变体与关联

- 关联 [[web-generic-auth-duomicms-variable-override-session-forge]]：同属 CMS 变量覆盖伪造管理员会话；DuomiCMS 只需覆盖 `admin_id/group_id/name` 三个字段，本链第二个校验字段 `hashstr` 不可猜，必须借普通用户登录写入，触发条件与 PoC 明显不同。
- 关联 [[web-generic-auth-beescms-extract-post-session-overwrite]]（extract 覆盖 POST 写会话）、[[web-php-eyoucms-get-token-session-name-intval-md5-admin-bypass]]（session 键名注入进后台）。
- 关联 [[web-php-rce-seacms-admin-ping-post-write-php-code]]：后台 `admin_ping.php` 把 `weburl`/`token` 写进 `data/admin/ping.php` 的代码执行点已有专卡，本卡负责“越权进入后台”的前半链，两卡组合即完整攻击；该卡假定已具备后台权限。
- 关联 [[web-generic-xss-seacms-member-email-superadmin-cookie-admin-write-rce]]：另一条进入 SeaCMS 后台的路径（会员资料存储型 XSS 打超管窃取会话），与本卡的变量覆盖越权互补。
- 变体：修复版过滤 `_SESSION` 后，仍可寻找 `session_start()` 入口覆盖其他会话字段；若 `hashstr` 通过配置泄露/报错/备份文件获得，可继续组合。
- 关联：文章认为该 CMS 沿用了 DedeCMS/DuomiCMS 的历史变量覆盖缺陷，同类代码可迁移审计。
- 边界：若变量注册前先做键名白名单、或后台校验使用独立随机密钥且普通用户流程不写该字段，本链失效。

## 检测与防御

- 检测：请求参数键名出现 `_SESSION`、`_FILES`、`GLOBALS` 等超全局名；登录请求同时携带 `_SESSION[...]` 数组参数；会话中出现管理员 ID 与 `hashstr` 同时存在但无对应管理员登录日志。
- 防御：注册变量前先做键名白名单校验，禁止 `_SESSION`、`_FILES` 等超全局键；不要实现 register_globals 式批量注册；后台校验哈希使用独立随机密钥且仅管理员登录时写入，普通用户会话字段与管理员校验字段分离；随机后台路径不构成安全边界。
- 根因：请求参数可写超全局数组，且管理员校验字段在普通用户流程中被赋值，两段逻辑叠加形成越权。
