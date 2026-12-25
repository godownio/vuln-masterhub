---
id: web-generic-sqli-laravel-db-select-auth-user-name-second-order
title: Laravel 注册用户名二次注入：Auth::user()->name 直接字符串拼进 DB::select 原生 SQL
type: scenario
domain: web
path: web/generic/sqli
technique: laravel-db-select-auth-user-name-second-order
tags:
- web
- sqli
- php
- laravel
- second-order-injection
- db-select
- auth
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T10:35:14+08:00'
  notes: 已对照原文核对：NoteController@index 中 DB::select 双引号插值 Auth::user()->name 的二次注入与原文代码一致；原文未给具体 payload，PoC 为通用示例；未实际复现。
url: /docs/web/generic/sqli/web-generic-sqli-laravel-db-select-auth-user-name-second-order/
draft: false
kb_aliases:
- Laravel DB::select 注入
- Auth::user()->name SQL 注入
- 注册 name 二次注入
- Laravel 原生 SQL 字符串拼接注入
- 用户名存储型 SQL 注入
---

## 一句话结论

Laravel 控制器用 `DB::select()` 执行原生 SQL，并把当前用户的 `Auth::user()->name` 用 PHP 双引号字符串插值拼进单引号内（`WHERE author='{$username}'`）；由于 `name` 在注册时由攻击者自由设定且已入库，攻击者把注入 payload 写进注册姓名，登录后访问该页面即可触发**存储型（二次）SQL 注入**——`DB::select()` 不会自动参数化插值进来的字符串，payload 里的单引号会闭合原查询。

## 原理

- **漏洞代码**（原文控制器）：
  ```php
  public function index(Note $note)
  {
      $username = Auth::user()->name;
      $notes = DB::select("SELECT * FROM `notes` WHERE `author`='{$username}'");
      return view('note', compact('notes'));
  }
  ```
- **二次注入成因**：`Auth::user()->name` 取的是注册时写入 `users.name` 的数据库值。注册路由由 `Auth::routes()` 默认提供，Laravel 默认 `RegisterController` 接受 `name` 字段并落库；攻击者注册时把 `name` 设为 `x' UNION SELECT ... -- ` 之类 payload，触发请求（登录后访问该页面）本身不带任何恶意参数，payload 是从数据库「带出来」后被拼进 SQL 的。
- **sink 特性**：`DB::select($query, $bindings = [])` 只有使用 `?` 占位符与绑定数组时才参数化；写成双引号插值 `"...'{$username}'"` 时，`{$username}` 里的单引号原样进入 SQL 文本，形成注入。
- **回显面**：查询结果 `$notes` 传入视图逐条展示，联合查询的结果会随页面渲染出来（原文用它读 `password_resets`）；若视图不回显，可改用报错/布尔/时间盲注。
- **为什么入口层难防**：该路由只要求登录（`auth` 中间件），恶意字符藏在注册阶段的 `name` 里，针对触发请求的参数过滤与 WAF 规则看不到载荷。

## 触发条件

- Laravel 应用把注册/资料可改字段（如 `name`）经模型或 `Auth::user()` 读回后，以字符串插值方式进入 `DB::select`、`DB::statement`、`DB::raw`、`whereRaw` 等原生 SQL。
- 注册或改资料接口允许自由填写 `name`（无字符白名单/转义）。
- 触发页面已登录可访问；查询结果有回显，或可通过响应差异/时间差观测。
- 底层为支持注释符与 UNION 的数据库（MySQL 等，payload 按目标语法调整）。

## 利用步骤

1. 注册账号，`name` 填注入 payload：先闭合外层单引号，用 `ORDER BY`/报错判断列数，再 `UNION SELECT` 回显（或转盲注）。
2. 登录后访问把 `name` 拼进 SQL 的页面（原文为 `/note`）。
3. 从返回列表读出联合查询结果（或按布尔/时间盲注逐字符取数）。
4. 原文用途：读出 `password_resets` 中管理员邮箱的重置 token，再走 `/password/reset` 改密接管（见关联卡）。

## PoC

```php
// 触发形态（原文控制器）
$username = Auth::user()->name; // 注册时可控，已入库
$notes = DB::select("SELECT * FROM `notes` WHERE `author`='{$username}'");
```

```text
# 注册时提交的 name（列数按目标表结构对齐，-- 注释掉残余引号）
' UNION SELECT 1,email,token,4 FROM password_resets WHERE email='admin@example.com' -- 
```

无回显时改用布尔/时间盲注（如 `x' AND SLEEP(3) -- `）。

## 变体与关联

- 变体：同一 sink 换成 `Auth::user()->email`、昵称、头像文件名等模型属性；Eloquent 的 `whereRaw("author='{$name}'")`、`DB::statement`、`orderByRaw` 同理。
- 关联：`[[web-php-framework-laravel54-password-reset-token-plaintext]]`（用本注入读出 Laravel 5.4 明文重置 token 完成接管）。
- 关联：`[[web-generic-sqli-session-username-db-value-second-order-or-one]]`（同类二次注入思路：session 里的用户名回读拼接；框架与 sink 不同）。
- 关联：`[[web-generic-sqli-register-username-second-order-grade-exp-error-oracle]]`（同为注册用户名二次注入，但用于布尔盲注 oracle）。
- 边界：原文只给出该控制器代码与「用它注入出重置 token」的说明，未贴出具体注入 payload 与回显截图；payload 需按 `notes` 表列数与目标数据库语法自行调整。

## 检测与防御

- 参数化：`DB::select('SELECT * FROM notes WHERE author = ?', [$username])`，或改用 Eloquent `Note::where('author', $username)->get()`。
- 禁止在 `DB::select`/`DB::raw`/`whereRaw` 中做字符串插值拼接变量；代码审计以这些函数搭配 `{$...}` 插值为信号。
- 对注册 `name` 做字符白名单与长度限制（纵深防御，不替代参数化）。
- 监控 `users.name` 中出现引号、`union`、`--`、注释符等异常字符，并关联监控由该字段引起的非常规 SQL。
