---
id: web-generic-auth-php-empty-user-fallback-default-admin-salted-md5
title: PHP 认证空表回退内置默认管理员 admin/admin123（getAllUser 查询失败返回硬编码记录）+ 固定 SECRET 加盐 MD5（md5(password.SECRET)）与 raw=1 哈希直登分支
type: scenario
domain: web
path: web/generic/auth
technique: php-auth-empty-user-fallback-default-admin-salted-md5
tags:
- web
- auth
- php
- cms
- default-credentials
- weak-password
- hardcoded-secret
- salted-md5
- code-audit
- fallback
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1329
  verified_at: '2026-12-16T18:50:21+08:00'
  notes: 已对照原文全文与9张图片核对：getAllUser 回退数组(id=1,name=admin,password=encodePassword('admin123'),role=1)、encodePassword=md5($str.constant('SECRET'))、SECRET=5a689e4c8390f0e0cb65a8ad852f5fe7、check($name,$password,$raw=0) 的 raw 分支、login.php 的 User::check 与 $_SESSION['role']=User::getRoleByName、截图01 admin role=1/user role=0 均与原文一致。核对中发现并修正两处：原理段'加盐 md5 形态'改为'32 位 md5 形态哈希'；边界段改为如实记录——截图 admin 哈希 70ab8a95c45a264744444444246a9eb6 与 md5('admin123'+SECRET)=70ab8a95c45a2647a773d067246a9eb6 仅中段8位不同（疑作者打码），作者只称'应该是个admin123加盐的MD5'，未直接验证该哈希。原文未标注受影响版本，未设置；无 sources/URL/作者/文章ID，无赛事名。
url: /docs/web/generic/auth/web-generic-auth-php-empty-user-fallback-default-admin-salted-md5/
draft: false
kb_aliases:
- getAllUser 回退默认管理员
- 空用户表默认 admin/admin123
- admin123 加盐 MD5
- md5(password.SECRET) 密码算法
- 硬编码 SECRET 加盐口令
- 默认管理员弱口令 admin123
- 内置管理员回退分支
- check raw 哈希直登
---

## 一句话结论

审计 PHP 登录代码时，若 `getAllUser()` 在 `select * from user` 查询失败或返回空时回退为内存中硬编码的默认管理员记录（`id=1, name=admin, password=self::encodePassword('admin123'), role=1`），且密码算法为 `md5($password . SECRET)`、`SECRET` 常量硬编码在 lib_common.php，则可尝试默认口令 `admin/admin123`（原文称空用户表时可用）；拿到源码/哈希后可结合已知 SECRET 离线生成候选字典比对。`check($name,$password,$raw=0)` 的 `raw=1` 分支直接拿传入的 `$password` 与库内哈希比对（哈希直登，原文仅提出未展示入口）。

## 原理

- **回退分支**（原文解密 libs 后的 class_user.php）：

  ```php
  public static function getAllUser() {
      $sql = 'select * from `user`';
      $db  = new MyDB();
      if (!$users = $db->exec_sql($sql)) {
          return array(array('id' => 1, 'name' => 'admin', 'password' => self::encodePassword('admin123'), 'role' => 1));
      }
      return $users;
  }
  ```

  当查询失败/返回空（无 user 记录）时，认证链路拿到的不是数据库内容，而是函数里写死的 admin/admin123（role=1 管理员），相当于源码内置了一个默认管理员凭据。
- **密码算法与硬编码 SECRET**：`encodePassword($str)` 为 `return md5($str . constant('SECRET'));`，而 `lib_common.php` 中 `define('SECRET', '5a689e4c8390f0e0cb65a8ad852f5fe7');`——盐是源码常量而非随机私有值。因此：① 默认口令 admin123 可直接尝试；② 已知源码/哈希时可对候选口令本地计算 `md5(guess . SECRET)` 离线比对（原文 admin 记录为 32 位 md5 形态哈希，作者用默认口令 admin/admin123 登录成功）。
- **check 的 raw 分支**：`public static function check($name, $password, $raw=0)` 中，`!$raw` 时比较 `users[i].password === encodePassword($password)`；`$raw` 为真时直接比较 `users[i].password === $password`，即拿请求传入的值与库内存储的哈希比较。若某调用点把请求中的 `raw` 参数传入（或 `$raw` 为 1），攻击者无需明文口令，直接把泄露的 MD5 哈希填进 password 字段即可登录（pass-the-hash）。原文仅说“把 raw 改掉的话就可以直接通过 MD5 的值进行登录，权限维持时可能会有帮助”，未展示可控入口，属提示。
- **认证流程**：`login.php` 用 `User::check($user,$pass)` 验证，成功后 `$_SESSION['user']=User::getIDByName($user)`、`$_SESSION['role']=User::getRoleByName($user)`；`getRoleByName` 对 getAllUser() 返回的记录匹配 name 并返回 role——回退记录 role=1，默认凭据登录即管理员会话。
- **边界与不确定点（如实记录）**：回退数组只有 id/name/password/role，**没有 `status` 字段**，而所贴 `check()` 两个分支都要求 `$users[$i]['status'] == 1`；按所贴代码，空表回退记录可能在 `check()` 的 `status==1` 判断处不通过（取决于完整实现里是否有默认 status）。原文“当没有 user 的时候可以通过 admin123 登录”为作者结论；截图 01 中数据库 admin 记录的哈希为 `70ab8a95c45a264744444444246a9eb6`，与本地计算的 md5('admin123'+SECRET)=`70ab8a95c45a2647a773d067246a9eb6` 仅中段 8 位不同（疑为作者打码），作者仅称“应该是个 admin123 加盐的 MD5”并以 admin123 登录成功，未直接验证该哈希。使用此入口前应实测空表场景或查看完整 check()。
- **为何是审计点**：默认/回退管理员分支是源码里的硬编码后门特征；“固定盐 md5”看似加盐实则盐随源码泄露即可离线爆破；raw 哈希直登把存储哈希变成可重放口令。

## 触发条件

- 目标为 PHP 应用（本例为自研 CMS 的 class_user.php / lib_common.php）；用户加载函数在 `select * from user` 失败或为空时返回硬编码默认管理员（admin/admin123，role=1）。
- 或数据库中存在管理员记录且口令为常见弱口令（原文 admin/admin123），密码算法为固定 SECRET 的 `md5(password . SECRET)`。
- 登录入口使用 `User::check($user,$pass)`，且会话角色取自 getAllUser()/getRoleByName（回退记录 role=1 即管理员）。
- （哈希直登）存在把 `$raw` 传 1 或请求可控 raw 的 `check()` 调用点，且能获取库内密码哈希。
- 目标未修改默认口令；若密码为随机强口令且 SECRET 未知则不成立（SECRET 写死在源码，源码泄露后即可离线字典）。

## 利用步骤

1. 代码审计/信息收集：解密或查看 libs 的 class_user.php、lib_common.php，找 `getAllUser`、`encodePassword`、`check`、`define('SECRET', ...)`。
2. 用默认弱口令尝试登录：`admin/admin123`（原文作者由此进入后台，role=1）；登录后拿到管理员会话。
3. 若登录失败但拿到数据库哈希/源码：用硬编码 SECRET 计算 `md5(候选口令 . SECRET)` 字典（admin123、admin、123456、password、站名等）离线比对；或确认是否有调用点可令 `raw=1`，把库内哈希原样作为密码（pass-the-hash）。
4. 若目标是空用户表：确认 `select * from user` 为空时是否走回退分支（注意 status 字段问题，原文称可 admin/admin123 登录）。
5. 以管理员身份访问受 `$_SESSION['role']==1` 保护的隐藏文件/后台（如 `shell.php` 的 `eval($_POST[1])`）继续 getshell/权限维持。

## PoC

```http
# 1) 默认管理员口令尝试（原文成功）
POST /login.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

user=admin&pass=admin123

# 2) 已知 SECRET 后离线验证/生成字典（原文 SECRET 硬编码在 lib_common.php）
php -r 'define("SECRET","5a689e4c8390f0e0cb65a8ad852f5fe7"); echo md5("admin123".SECRET)."\n";'
#  → 70ab8a95c45a2647a773d067246a9eb6

# 3) 若存在 raw 可控的 check 调用：password 直接填库内哈希（pass-the-hash）
#    user=<name>&pass=<存储的32位md5>&raw=1
```

```php
// class_user.php 回退分支
if (!$users = $db->exec_sql('select * from `user`')) {
    return array(array('id'=>1, 'name'=>'admin', 'password'=>self::encodePassword('admin123'), 'role'=>1));
}
// encodePassword = md5($str . constant('SECRET'));  SECRET 定义在 lib_common.php
// check($name,$password,$raw=0): $raw=1 时直接 $users[$i]['password'] === $password（哈希直登）
```

## 变体与关联

- **同类默认凭据/硬编码口令**：[[web-generic-auth-deepaudit-default-demo-superuser-credentials]]、[[web-generic-auth-ignoreauth-resetpass-username-hardcoded-password]]、[[web-php-taocms-default-admin-credential-title-leak]]、[[web-generic-auth-uid-resetpwd-hardcoded-default-password]]。
- **哈希直登 / pass-the-hash**：[[web-generic-auth-sqli-hash-passthehash-same-cipher-transit-stored-login]]、[[web-generic-auth-password-recovery-answer-md5-hash-login]]；本卡是 `check($name,$password,$raw=1)` 的“直接比对存储哈希”分支。
- **固定盐 md5**：`md5($password . SECRET)` 的盐写死在源码，源码泄露即等同无盐；同类前端固定后缀 MD5 参考 [[web-generic-auth-frontend-md5-affix-login-dict-encrypt-bruteforce]]。
- **变体**：admin123 可换其它默认口令（admin、123456、站名+年份）；回退数组可能带 `status=1`（不同实现）决定空表是否可登录；raw 可由参数/cookie/接口传入时直接哈希直登。
- **边界**：回退分支只在查询失败/空表时生效（有库记录时不走）；回退记录缺 status 时 check 可能拒绝；实际是否命中取决于是否修改默认口令。

## 检测与防御

- **检测**：源码搜索 `getAllUser` 等“select * from user 失败/为空时 return 默认数组”的回退分支；搜索硬编码 `admin`/`admin123`/`password` 默认凭据与 `define('SECRET', ...)` 常量；登录日志对 admin 账号的弱口令尝试/空表站点异常登录；搜索 `check(` 第三参数 `raw` 来自请求或为 1 的调用点；数据库哈希是否为常见口令的固定盐 md5。
- **防御**：删除回退默认管理员分支，查询为空/失败应直接拒绝登录并告警；不在源码硬编码默认口令；改用 `password_hash`（bcrypt/argon2）每用户随机盐，不用 `md5(password . fixed secret)`；不要提供 raw hash-comparison 登录模式；登录失败限速/锁定/验证码；初始管理员首次登录强制改密；SECRET 等密钥从配置/环境变量注入并轮换；代码审计。
