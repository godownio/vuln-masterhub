---
id: web-php-framework-laravel54-password-reset-token-plaintext
title: Laravel 5.4 密码重置 token 明文存 password_resets：经 SQL 注入读出 token 走 /password/reset 重置任意账号密码
type: scenario
domain: web
path: web/php/framework
technique: laravel54-password-reset-token-plaintext-sqli
tags:
- php
- laravel
- framework
- password-reset
- token
- sqli
- account-takeover
- auth
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: Laravel 5.4（原文：高于 5.4 的版本重置 token 会经 bcrypt 再存入）
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T10:35:11+08:00'
  notes: 已对照原文核对：Laravel 5.4 DatabaseTokenRepository 明文 token 入库、5.4 以上版本 token 再经 bcrypt 的版本说明与原文一致，PoC 为通用示例；未实际复现。
url: /docs/web/php/framework/web-php-framework-laravel54-password-reset-token-plaintext/
draft: false
kb_aliases:
- Laravel 密码重置 token 明文
- password_resets 表 token 直接可用
- Laravel 5.4 任意用户密码重置
- SQL 注入读取重置 token 接管管理员
- DatabaseTokenRepository 明文 token
- Laravel 重置 token 读取
---

## 一句话结论

Laravel 5.4 的 `DatabaseTokenRepository::create()` 把密码重置 token（`hash_hmac('sha256', Str::random(40), $this->hashKey)`）原样（明文）写入 `password_resets` 表，而 `users.password` 是 bcrypt 不可逆的；因此只要应用存在 SQL 注入或任意读库能力，查出目标邮箱在 `password_resets` 的 `token`，再走 `/password/reset/{token}` 表单 POST 新密码，即可重置任意账号（包括内置管理员），全程既不需要收邮件，也不需要破解 bcrypt 哈希。高于 5.4 的版本会在入库前对 token 再做 bcrypt 哈希，这条路随之失效。

## 原理

- **重置流程**：`POST /password/email` → `PasswordBroker::sendResetLink()` → `getUser($credentials)` → `$this->tokens->create($user)`，随后才把 token 放进通知邮件。参数求值先于发信，所以即使邮件发不出去，token 也已经写入数据库。
- **明文入库**：`Illuminate\Auth\Passwords\DatabaseTokenRepository::create()` 先 `deleteExisting($user)` 清掉旧记录，再 `$token = $this->createNewToken()`，然后 `insert(['email' => $email, 'token' => $token, 'created_at' => new Carbon])`；`createNewToken()` 是 `hash_hmac('sha256', Str::random(40), $this->hashKey)`（64 位十六进制），返回的 token 不再做任何哈希，直接写进 `password_resets.token` 列并拼进重置链接。
- **token 即凭证**：重置校验只比较 URL/表单里的 token 与 `password_resets` 中该邮箱对应行是否一致且未过期（默认 `auth.passwords.users.expire` = 60 分钟）。`GET /password/reset/{token}?email=<邮箱>` 渲染重置表单，`POST /password/reset` 携带 `token、email、password、password_confirmation`（Laravel 默认重置请求字段）即可设置新密码。
- **为什么是版本相关的弱点**：原文明确指出「在高于 5.4 的版本中，重置密码这个 token 会被 bcrypt 再存入，就和用户密码一样」。所以在 5.4 中，SQL 注入拿到的 `users.password`（bcrypt）没有用，但拿到的 `password_resets.token` 是**可直接使用的明文凭证**，等价于拿到重置链接。
- **易混淆点**：`users.remember_token` 是「记住我」持久登录用的值，与密码重置流程无关，不要当成重置 token 去解。
- **成立前提**：能读 `password_resets` 表（注入/任意读），且目标邮箱存在且可触发一次新的重置 token 生成。

## 触发条件

- 应用为 Laravel 5.4，且启用默认密码重置路由（`Auth::routes()` 或等价路由）；高版本 token 入库前会哈希，不适用。
- 存在可读取 `password_resets` 的 SQL 注入或任意读库通道（UNION/报错/布尔盲注均可）。
- 知道或可枚举目标账号邮箱；`password_resets` 中存在未过期 token（默认 60 分钟，可先 `POST /password/email` 让系统重新生成）。
- 目标账号是已存在/内置账号（注册该邮箱被拒可侧面确认已被占用）。

## 利用步骤

1. 确认目标为 Laravel 5.4 且 `/password/email`、`/password/reset` 路由可用（`Auth::routes()` 默认提供）。
2. 向 `POST /password/email` 提交目标邮箱，触发 `createNewToken()` 写入新 token（`deleteExisting` 会先删旧 token；发信失败不影响入库）。
3. 用已有 SQL 注入读出该邮箱在 `password_resets` 的 `token`（按 `email` 过滤，可顺带确认 `created_at` 未过期）。
4. `GET /password/reset/<token>?email=<邮箱>` 获取重置表单与 CSRF `_token`。
5. `POST /password/reset` 提交 `token、email、password、password_confirmation`，完成改密。
6. 用新密码登录目标账号（如管理员），进入其后台功能（上传/查看等）继续后续利用。

## PoC

```sql
-- 经任一注入点读出目标记录（Laravel 5.4 默认表结构 password_resets: email, token, created_at）
SELECT email, token FROM password_resets WHERE email = 'admin@example.com';
```

```http
POST /password/email HTTP/1.1
Content-Type: application/x-www-form-urlencoded

email=admin@example.com&_token=<csrf>
```

```http
POST /password/reset HTTP/1.1
Content-Type: application/x-www-form-urlencoded

token=<password_resets.token>&email=admin@example.com&password=NewPassw0rd!&password_confirmation=NewPassw0rd!&_token=<csrf>
```

Laravel 5.4 源码关键片段（明文 token 入库）：

```php
// Illuminate\Auth\Passwords\DatabaseTokenRepository
public function create(CanResetPasswordContract $user)
{
    $email = $user->getEmailForPasswordReset();
    $this->deleteExisting($user);
    $token = $this->createNewToken();
    $this->getTable()->insert($this->getPayload($email, $token));
    return $token;
}

public function createNewToken()
{
    return hash_hmac('sha256', Str::random(40), $this->hashKey);
}

protected function getPayload($email, $token)
{
    return ['email' => $email, 'token' => $token, 'created_at' => new Carbon];
}
```

## 变体与关联

- 盲注场景：token 是 64 位十六进制（sha256 HMAC），可用布尔/时间/报错盲注逐字符读出；也可先注出 `email` 列表，再对确认存在的邮箱触发重置。
- 关联：`[[web-generic-sqli-laravel-db-select-auth-user-name-second-order]]`（本例入口：注册用户名二次注入，用来读出 `password_resets.token`）。
- 关联：`[[web-php-framework-cmsms-sqli-pwreset-token-designer-smarty-function-rce]]`（同属「SQL 注入读重置 token 改密」思路，但 CMSMS 的 token 存于用户记录 `pwreset` 字段，组件与机制不同）。
- 关联：`web/generic/auth` 目录下各密码重置 token 泄露卡（Set-Cookie 回显、Host 头投毒、Referer 泄露等）——那些解决「怎么把邮件里的 token 泄给攻击者」，本卡是「Laravel 5.4 把 token 明文放数据库，读出即可直接用」。
- 边界：高于 5.4 的 Laravel 重置 token 入库前会 bcrypt，读出哈希不能直接当 token 用；原文明确说明 5.4 明文、>5.4 再哈希的版本差异，未给出修复 commit 号。`remember_token` 与重置无关。

## 检测与防御

- 升级到对重置 token 先 `Hash::make()` 再入库、校验时 `Hash::check()` 的版本（>5.4），并保持重置链接一次性与短有效期。
- 消除 SQL 注入（参数化查询/绑定），不要用 `DB::select`/`DB::raw` 拼字符串。
- 对 `/password/email`、`/password/reset` 限流并监控异常：同一邮箱高频触发、重置成功来自陌生 IP、重置请求与注入探测时间相邻。
- 日志与 WAF 侧检测 `password_resets` 相关的非常规 SELECT，以及重置接口的自动化调用特征。
