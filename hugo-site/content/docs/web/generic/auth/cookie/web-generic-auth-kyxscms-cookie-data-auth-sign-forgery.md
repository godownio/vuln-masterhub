---
id: web-generic-auth-kyxscms-cookie-data-auth-sign-forgery
title: 狂雨CMS 前台认证 Cookie 的 data_auth_sign 不含密钥：篡改 uid 重算 sha1 签名接管任意账户
type: scenario
domain: web
path: web/generic/auth/cookie
technique: keyless-data-auth-sign-cookie-forgery
tags:
- web
- auth
- cookie
- signature-forge
- sha1
- thinkphp
- keyless-hash
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V877
  verified_at: '2026-11-16T22:35:56+08:00'
  notes: 已对照原文与 6 张图核对：is_login 取 user_auth/user_auth_sign（运行时前缀 lf_）、data_auth_sign=sha1(http_build_query(ksort($data))) 无密钥、重算签名改 uid 的账户接管链一致；sha1('uid=2&username=test')=59d6601e7e8e2307a9d9f6e075b0f1341a199289 与原文 test.php 输出一致。修正：弱化原文未支持的“后台管理员/kyscms 管理员 uid”推断，DATA_AUTH_KEY 改为“部分加固版本”表述。dedup 候选（php-serialized-signature-forge 需密钥泄露、client-nonce API 签名）非同链，dup-scan 无涉及 pair。原文仅测试环境 kyxscms-v1.3.6，不设 affected_versions。未验证点：未在实机复现。
url: /docs/web/generic/auth/cookie/web-generic-auth-kyxscms-cookie-data-auth-sign-forgery/
draft: false
kb_aliases:
- 狂雨CMS cookie 伪造
- kyxscms 账户接管
- data_auth_sign 伪造
- ThinkPHP 认证 Cookie 签名
- 无密钥 Cookie 签名
---

## 一句话结论

狂雨CMS（kyxscms）前台登录态由 Cookie 中的用户数组 `lf_user_auth` 与其签名 `lf_user_auth_sign` 组成，而签名函数 `data_auth_sign()` 只是 `sha1(http_build_query(ksort($data)))`，不含任何服务端密钥；攻击者本地复刻该函数为任意 uid 重算签名，即可伪造登录态接管任意前台账户。

## 原理

- 前台控制器基类 `application/common/controller/UserBase.php` 在 `initialize()` 里 `define('UID', is_login())`，所有需要登录的页面都以 UID 判定身份。
- `is_login()`（`application/common.php`）默认 `$type='user'`，从 Cookie 取 `lf_user_auth` 与 `lf_user_auth_sign`（值为 `think:` 前缀的 ThinkPHP cookie 序列化数组）；`$user` 非空时比较 `$user_sign == data_auth_sign($user)`，相等即返回 `$user['uid']` 作为 UID。
- `data_auth_sign()` 对数组做 `ksort()` 排序，`http_build_query()` 生成 query 字符串后直接 `sha1()`。整个计算只依赖客户端提交的数据自身，没有 secret、salt、nonce、时间戳或服务端状态。
- 签名能防篡改的前提是「签名结果依赖只有服务端知道的密钥」。这里签名退化为公开校验和：攻击者可以自己算出与任意 uid 匹配的签名，因此 `$user_sign == data_auth_sign($user)` 必然成立，`is_login()` 直接把攻击者填的 uid 当作已登录身份。
- 危害落点：登录态完全由该 Cookie 决定，服务端不查会话表、不核对 username 与 uid 的对应关系，改 uid 即为前台账户接管，可逐个尝试已知/可枚举的 uid（原文实测 uid=1 的账号伪造 uid=2 的登录态）。

## 触发条件

- 目标使用复制自 ThinkPHP 示例的 `data_auth_sign`，即无密钥的 `sha1(http_build_query(ksort($data)))`；
- 前台登录态由客户端 Cookie 中的用户数组 + 签名承载，服务端无会话绑定或数据库二次核对；
- 攻击者可注册任意普通账户，以获得合法 Cookie 结构样例（或已从源码得知结构）。

## 利用步骤

1. 在前台注册并登录任意账号，抓取登录响应：`Set-Cookie: lf_user_auth=think%3A%7B%22uid%22%3A%221%22%2C%22username%22%3A%22test%22%7D`（即 `think:{"uid":"1","username":"test"}`）与 `lf_user_auth_sign=<40 位 sha1>`。
2. 读源码确认 `application/common.php` 中 `is_login()` 与 `data_auth_sign()` 的算法及 Cookie 名。
3. 本地复刻 `data_auth_sign()`，传入自定义数组（关键是 `uid` 改成目标值，`username` 与 Cookie 中保持一致）算出新签名。
4. 重新登录并拦截响应，把 `lf_user_auth` 的 uid 改为目标 uid、`lf_user_auth_sign` 改为第 3 步结果。
5. 携带这两个 Cookie 访问用户中心，服务端以目标 uid 身份处理请求，完成前台账户接管（原文实测用 uid=1 的账号伪造 uid=2 的登录态）；若站点其他模块复用同一 `is_login()`，同一方法可扩展到对应身份。

## PoC

```php
<?php
// 与目标 application/common.php 中 data_auth_sign 完全一致
function data_auth_sign($data) {
    if (!is_array($data)) {
        $data = (array)$data;
    }
    ksort($data);
    $code = http_build_query($data);
    return sha1($code);
}

echo data_auth_sign(['uid' => '2', 'username' => 'test']), PHP_EOL;
// 输出作为 lf_user_auth_sign；
// 配套 Cookie：lf_user_auth=think:{"uid":"2","username":"test"}（URL 编码后发送）
```

## 变体与关联

- 代码同源变体：该 `data_auth_sign` 是 ThinkPHP 生态里广泛复制的示例函数，凡未拼接服务端密钥的 CMS/系统都可按同一方法伪造；部分加固版本会在哈希输入中拼接服务端密钥（如 `sha1($code . C('DATA_AUTH_KEY'))`），并通常把比较改为 `hash_equals`。
- Cookie 载体变体：本例为 ThinkPHP `think:` 前缀的 Cookie 序列化数组，换成其他序列化/JSON 形式不影响结论——只要签名可离线复算即可。
- 越权面变体：除前台用户中心外，若后台或其他模块复用同一 `is_login()`，直接用管理员 uid 伪造可进一步进入后台；username/uid 一致性也通常不校验，可随意组合。
- 关联：[[web-generic-auth-cookie-php-serialized-signature-forge]]（签名有密钥但密钥泄露）、[[web-generic-auth-client-nonce-weak-sha1-signature-forgery]]（API 请求侧无密钥 SHA1 签名）。区别在于本卡签名根本不含密钥，不需要任何泄露即可复算。

## 检测与防御

- 防御：登录态使用服务端会话或不透明 token；必须自包含时用 HMAC-SHA256 加服务端独有密钥（如 `DATA_AUTH_KEY`）+ 过期时间 + nonce，并校验 uid 与 username 的对应关系。
- 防御：签名比较使用 `hash_equals()`（避免 PHP `==` 松散比较的魔术哈希/类型混淆），Cookie 设置 HttpOnly/Secure。
- 检测：同一 Cookie 中 uid 变化而 username 不变的请求；短时间用不同 uid 访问用户中心的同一来源；签名与登录接口正常签发记录不一致、无法对应任何服务端会话的请求。
