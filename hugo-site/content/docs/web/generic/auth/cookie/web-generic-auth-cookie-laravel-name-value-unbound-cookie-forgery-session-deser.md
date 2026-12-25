---
id: web-generic-auth-cookie-laravel-name-value-unbound-cookie-forgery-session-deser
title: Laravel Cookie 伪造：加密值未与 cookie 名绑定，任意合法密文可跨 cookie 替换；cookie session 驱动下反序列化 RCE
type: scenario
domain: web
path: web/generic/auth/cookie
technique: laravel-cookie-name-value-unbound-forgery-session-deserialization
tags:
- php
- laravel
- cookie
- forgery
- encryption
- session
- deserialization
- framework
cve: []
severity: high
confidence: medium
affected_versions: Laravel <= 7.21.0（7.22.0 起修复，7.22.4 完全修复）；Laravel <= 6.18.26（6.18.27 起修复，6.18.31 完全修复）
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V987
  verified_at: '2026-11-21T02:03:47+08:00'
  notes: 已对照原文核对：EncryptCookies 只加密 value、MAC 不含 cookie name、7.22.4/6.18.31 CookieValuePrefix 补丁与 hash_hmac sha1 name+v2、substr 41 均一致；受影响版本 7.21.0/7.22.0/7.22.4/6.18.26/6.18.27/6.18.31 与原文逐字一致。原文为补丁分析无 PoC，RCE 为通告所述条件链（cookie session + POP 链）；另注意加密时 serialized 标志按 cookie 名取值，跨名替换需两 cookie 的序列化处理一致，属原文未展开的细节，未复现
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-laravel-name-value-unbound-cookie-forgery-session-deser/
draft: false
kb_aliases:
- Laravel Cookie 伪造
- CookieValuePrefix 补丁
- 跨 cookie 密文替换
- Laravel 7.22.4 修复
- cookie session 反序列化 RCE
- 加密值未绑定 cookie 名
---

## 一句话结论

Laravel 的 `EncryptCookies` 只对 cookie 的 **value** 做加密与 MAC，不把密文与 cookie 的 **name** 绑定，导致任意一个合法的 cookie 密文可以在任意 cookie 名下通过校验；只要应用存在“把用户输入加密并把结果返回给用户”的功能，攻击者就能为自己选定的明文取得合法密文，再拿它替换其他 cookie（会话、权限标记等）造成逻辑漏洞；当 session driver 配置为 cookie 时，session 数据是序列化后加密写入 cookie 的，伪造 session 后服务端会反序列化，配合应用内 POP 链可导致远程命令执行。

## 原理

- **Laravel 的 cookie 加密格式**：`Encrypter::encrypt()` 生成随机 IV，用 `APP_KEY`/`cipher` 做 OpenSSL 加密（按需先 `serialize($value)`），再对 `base64(iv)` 与密文计算 MAC，最后把 `{"iv":…,"value":…,"mac":…}` 做 JSON+base64 写入 cookie。解密时校验 MAC、解密并按需反序列化。
- **缺失的绑定**：MAC 只覆盖 IV 与密文，**不包含 cookie name**；加密和解密都不检查“这段密文是否属于这个名字”。因此 cookie A 的合法密文放到 cookie B 下同样能通过 MAC 与解密，B 的值就变成了 A 的明文。
- **如何获得“合法密文”**：攻击者没有 APP_KEY 无法自己加密，但漏洞描述明确指出前提——**程序会对用户输入进行加密并返回加密结果**（例如某个功能把用户可控值加密后回显/写进响应）。攻击者借此让服务端为选定明文生成密文，再跨 cookie 重放。原文称这一伪造可造成逻辑漏洞。
- **RCE 路径**：Laravel 默认 session driver 为 file；当配置为 cookie 时，session 的序列化数据被加密后整段放进 cookie，每次请求解密后反序列化。可伪造 session 内容时，就能让反序列化数据中出现攻击者可控对象，配合应用/依赖中的 `__wakeup`/`__destruct` POP 链执行命令（官方通告即以此说明 cookie session 场景的 RCE 风险）。
- **补丁（7.22.x / 6.18.x）**：加密前在 value 前拼接 `CookieValuePrefix::create($cookie->getName(), $key)` = `hash_hmac('sha1', $cookieName.'v2', $key).'|'`（40 位 hex + `|`，共 41 字节）；解密后要求明文 `strpos($value, 期望前缀) === 0`，否则把该 cookie 置 null，命中则 `substr($value, 41)` 去掉前缀。前缀同时依赖 cookie name 与 key，且是 HMAC-SHA1 而 value 是 AES 密文——两次请求分别加密 name 与 value 也无法拼出合法前缀。
- 原文对补丁拼接 `v2` 的原因有猜测（cookie name 为数组时 `hash_hmac` 可能得到 `Array`），属作者推测，未验证为绕过，不作为利用点。

## 触发条件

- Laravel 版本处于受影响区间（原文：`<=7.21.0` 与 `<=6.18.26`；7.22.0/6.18.27 开始修复，7.22.4/6.18.31 完全修复）。
- 应用存在把用户可控输入加密并返回密文的功能（否则攻击者拿不到任何合法密文）。
- 目标 cookie 解密后的值会影响业务逻辑（身份、角色、偏好、会话等）。
- 要走 RCE：session driver = cookie，且应用 classpath 中存在可用反序列化 gadget；否则危害停留在逻辑漏洞。

## 利用步骤

1. **确认框架与版本**：通过报错页、`X-Powered-By`、静态资源/路由特征、composer 信息等判断 Laravel 版本是否在受影响区间。
2. **寻找“加密回显”点**：找出会把用户输入加密后返回的功能（响应体、Set-Cookie、加密参数等），构造任意明文并取得对应的合法 cookie 密文。
3. **选定目标 cookie**：确认某个 cookie 名的解密值被业务信任（如记住登录标记、权限/角色字段、会话 cookie 名）。
4. **跨名替换**：把步骤 2 得到的密文直接作为目标 cookie 的值发送；服务端只校验 MAC/解密，不校验名字，目标 cookie 的明文即为攻击者此前选定的内容。
5. **cookie session RCE（条件满足时）**：让服务端加密一段包含恶意对象的序列化 session 数据（取决于该应用“加密回显”功能能否对原始序列化串加密），作为 session cookie 发送；服务端解密后反序列化触发 POP 链。
6. **验证补丁边界**：在修复版本上重复步骤 4，会因解密明文不以 `HMAC(name.'v2', key).'|'` 开头而被置 null，跨名替换失效。

## PoC

原文为补丁分析，无 PoC/请求样例。密文结构示意（短片段）：

```text
cookieValue = base64( json_encode({ "iv": base64(iv), "value": openssl_encrypt(...), "mac": mac(iv, value) }) )
```

验证思路示意（非原文 PoC）：从“加密回显”功能取得某明文的合法 cookie 密文 → 将其填入另一个 cookie 名 → 观察该 cookie 是否被业务当作正常值使用；修复版本中该 cookie 会被置 null。

## 变体与关联

- 同框架的其它 Laravel 漏洞：[[web-php-framework-laravel-ignition-debug-phar-rce]]（Ignition 调试页 Phar 反序列化）。
- Cookie 伪造家族：[[web-generic-auth-cookie-codeigniter-encrypted-session-forge-permission-injection]]（CodeIgniter 在已知密钥下重加密伪造 session）、[[web-generic-auth-cookie-php-serialized-signature-forge]]（PHP 序列化 cookie 签名伪造）、[[web-generic-auth-cookie-serialized-object-isadmin-forgery]]（未签名序列化对象篡改）。本卡的特殊点是**不需要知道密钥**，利用的是“密文未与 cookie 名绑定 + 应用提供加密 oracle”。
- 通用模式：加密/MAC 未绑定上下文（无 AAD、无 name 绑定）时，任何“加密回显”都会变成伪造 oracle；同类问题可出现在加密 state、加密 token、加密参数等场景。
- 边界：应用没有加密回显功能时无法取得合法密文；修复版本的前缀校验阻断跨名替换；cookie session 的 RCE 还需 gadget 链与可控序列化数据。

## 检测与防御

- 升级到 Laravel 7.22.4+/6.18.31+（完整修复）；关注 7.22.0~7.22.3 的中间修复状态。
- 不要把用户输入加密后原样返回/写入可读响应；确需加密时绑定上下文（cookie name、用途）后再加密，并在解密侧强制校验。
- 敏感应用避免使用 cookie session driver；`APP_KEY` 严格保密，泄露后轮换并使旧 cookie 失效。
- 检测：同一密文出现在多个不同 cookie 名下、cookie 值在名称间被“搬运”、session cookie 解密后出现非预期序列化对象；WAF/日志对跨 cookie 重复密文告警。
- 代码审计：搜索 `encrypt(` 的输出是否返回给前端、`CookieValuePrefix` 是否缺失（旧版本），以及自定义加解密实现是否遗漏 name/context 绑定。
