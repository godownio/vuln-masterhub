---
id: web-generic-auth-cookie-php-serialize-md5-id-username-sign-forge
title: PHP 序列化认证 Cookie 的签名只是 md5(id.username) 无分隔符拼接、不含密钥：登录普通账号看样例 cookie 即可自算，改 id=1、name=admin 并重算 md5("1admin") 伪造 admin 会话
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-serialize-md5-id-username-sign-forge
tags:
- php
- cookie
- serialization
- signature-forgery
- auth-bypass
- md5
- no-secret
- privilege-escalation
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:32:40+08:00'
  notes: 已对照原文核对序列化结构与 md5(id.username) 签名；md5('1admin')/md5('2test') 已本地复核与原文一致；未复现。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-php-serialize-md5-id-username-sign-forge/
draft: false
kb_aliases:
- 序列化 cookie md5(id.username) 伪造
- cib cookie 伪造 admin
- cookie sign=md5 id name 无密钥
- PHP serialize 登录 cookie 篡改
- md5(id+username) 签名自算
---

## 一句话结论

登录态 Cookie `cib` 的值是 PHP 序列化的数组 `array('id'=>用户id, 'name'=>用户名, 'sign'=>md5($id . $username))`；`sign` 只是把 `id` 与 `username` 直接拼接后取 MD5，不含任何服务端密钥。攻击者拿到普通账号（如源码/README 泄露的 `test`/`cib_sec`）后，看一条自己的 Cookie 就能解出结构，把 `id` 改成 1、`name` 改成 `admin`，把 `sign` 重算为 `md5("1admin") = 6c5de1b510e8bdd0bc40eff99dcd03f8`，再 URL 编码写回 `cib` Cookie，服务端就把他当管理员。

## 原理

- **服务端签发**：源码/README 给出 `$sign = array('id'=>$model->id,'name'=>$model->username,'sign'=>md5($model->id.$model->username)); $_COOKIE['cib'] = serialize($sign);`——Cookie 是 URL 编码的 PHP 序列化串，例如测试账号 `id=2,name=test` 的 `cib` 解码后为 `a:3:{s:2:"id";i:2;s:4:"name";s:4:"test";s:4:"sign";s:32:"7cbab5cea99169139e7e6d8ff74ebb77";}`，这正是 `md5("2test")` 的结果（无分隔符拼接）。
- **无密钥签名可自算**：校验只比对 `sign` 是否等于按 `md5(id.name)` 重算的值，而 `id` 与 `name` 都是 Cookie 里的公开字段——不存在服务端密钥/盐，任何人都能为任意 `(id, name)` 组合算出「合法」签名。
- **伪造步骤**：登录普通账号拿样例 Cookie → URL 解码看结构 → `i:2` 改 `i:1`、`name` 的 `test`（`s:4`）改 `admin`（`s:5`）→ `sign` 换成 `md5("1admin")` 的 32 位十六进制 → 重新 URL 编码写回 Cookie 即成为管理员（`id=1` 或 `name=admin` 任一被当管理员判断依据都成立）。
- **前置泄露**：原题在站点 HTML 注释里给出作者 github 线索，仓库 README 放了普通账号 `test/cib_sec` 与这段 Cookie 生成代码——攻击者据此同时拿到了「算法」和「观察用的普通账号 Cookie」。
- **拼接歧义**：`md5($id . $username)` 没有分隔符时，不同字段组合会撞出同一签名（如 `id=12,name=admin` 与 `id=1,name=2admin` 都哈希 `"12admin"`），可用来解释/构造其它组合；但本例直接改成 `1 + admin` 即可。
- **边界**：若签名含服务端密钥/HMAC、或校验还绑定 session/其它不可控字段，则不成立；Cookie 需保持 URL 编码后的序列化格式（长度前缀 `s:4:`/`s:5:` 必须与字符串长度一致，否则反序列化失败）。

## 触发条件

- 认证 Cookie 是 PHP `serialize(array)` 结构且含 `sign` 字段，签名算法为无密钥的 `md5(id.username)`（或等价可自算哈希）；
- 攻击者能获得一个普通账号（泄露、注册）或一份 Cookie 样例以观察序列化结构与字段；
- 源码/README/注释等泄露签名算法（或可据样例 cookie 反推验证：如 `md5("2test")` 对得上）；
- 目标以该 Cookie 的 `id`/`name` 判定是否管理员。

## 利用步骤

1. 从站点源码注释/仓库 README 找到 Cookie 生成代码与测试账号（原文：`test/cib_sec`，`sign=md5(id.username)`）。
2. 登录测试账号，用 EditThisCookie 等查看 `cib` Cookie 的 URL 编码值并解码：`a:3:{s:2:"id";i:2;s:4:"name";s:4:"test";s:4:"sign";s:32:"7cbab5...";}`，用 `md5("2test")` 验证签名公式。
3. 构造管理员 Cookie：`id=1`、`name=admin`（`s:4` 改 `s:5`）、`sign=md5("1admin")=6c5de1b510e8bdd0bc40eff99dcd03f8`。
4. 把伪造的序列化串 URL 编码后替换 `cib` Cookie，带上其它 Cookie（`_csrf`/PHPSESSID）刷新/进入后台功能（原题的上传功能）即已越权为 admin。

## PoC

```php
<?php
// 本地复刻：伪造管理员 cib cookie（公式 md5(id . username)，无分隔符无密钥）
$fake = ['id' => 1, 'name' => 'admin', 'sign' => md5('1admin')];
echo urlencode(serialize($fake));
// 输出：
// a%3A3%3A%7Bs%3A2%3A%22id%22%3Bi%3A1%3Bs%3A4%3A%22name%22%3Bs%3A5%3A%22admin%22%3Bs%3A4%3A%22sign%22%3Bs%3A32%3A%226c5de1b510e8bdd0bc40eff99dcd03f8%22%3B%7D
// 原始序列化串：a:3:{s:2:"id";i:1;s:4:"name";s:5:"admin";s:4:"sign";s:32:"6c5de1b510e8bdd0bc40eff99dcd03f8";}
```

```http
# 用伪造后的 cib Cookie 请求后台功能（示例）
POST /web/index.php?r=upload/upload HTTP/1.1
Host: <target>
Cookie: cib=a%3A3%3A%7Bs%3A2%3A%22id%22%3Bi%3A1%3Bs%3A4%3A%22name%22%3Bs%3A5%3A%22admin%22%3Bs%3A4%3A%22sign%22%3Bs%3A32%3A%226c5de1b510e8bdd0bc40eff99dcd03f8%22%3B%7D; <其它 Cookie>
```

说明：可先拿测试账号的 `sign` 对照 `md5("2test") == 7cbab5cea99169139e7e6d8ff74ebb77` 验证公式；伪造后 `sign` 必须换成新拼接串的 MD5。

## 变体与关联

- **同类「无密钥签名可复算」**：[[web-generic-auth-kyxscms-cookie-data-auth-sign-forgery]]（data_auth_sign 不含密钥改 uid 重算 sha1）、[[web-generic-auth-nested-md5-sign-reverse-forgery]]（嵌套参数 + md5(base) 签字复现）、[[web-generic-auth-miniprogram-md5-charsort-sign-forgery]]（硬编码密钥复刻签名）。
- **序列化 Cookie 签名伪造需密钥**：[[web-generic-auth-cookie-php-serialized-signature-forge]]（md5(username+key)，key 泄露后才能伪造）、[[web-generic-auth-cookie-php-serialize-md5-sprintf-key-leak-destruct-file-read]]。
- **变体**：`md5(id . username)` 无分隔符的拼接歧义（`id=12,name=admin` 与 `id=1,name=2admin` 同签名）；只改 `id` 不改 `name`、或同时改 `name=admin` 的两种伪造；若校验用 `==` 弱比较可进一步尝试。
- **边界**：签名含密钥/盐或绑定 session 时失效；PHP 序列化串的 `s:` 字节长度必须匹配；Cookie 要 URL 编码后发送。

## 检测与防御

- **签名改造**：认证 Cookie 必须用带服务端密钥的 HMAC（`hash_hmac('sha256', ...)`），不要用无密钥的 `md5(id.username)`；服务端不信任 Cookie 明文 `id`/`name`，以签名验证后的服务端会话为准。
- **防泄露**：不要把测试账号、Cookie 生成代码放公开仓库/页面注释；后台功能不能只按 Cookie 里的 id/name 判管理员，应在服务端重新查库确认角色。
- **检测**：关注 `cib` Cookie 的 `sign` 变化、`id=1`/`name=admin` 与低权 session 并存的请求；对反序列化字段做白名单与类型校验，异常序列化串告警。
- **响应**：重置密钥/签名算法、强制后台账号改密、清理泄露的测试账号。
