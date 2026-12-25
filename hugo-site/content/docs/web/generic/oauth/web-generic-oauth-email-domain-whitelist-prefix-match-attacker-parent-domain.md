---
id: web-generic-oauth-email-domain-whitelist-prefix-match-attacker-parent-domain
title: OAuth 邮箱域名白名单只做前缀匹配未锚定结尾：注册白名单域当父级的自控子域邮箱（user@trusted.example.attacker.test）绕过域名限制
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-email-domain-whitelist-prefix-match-unanchored-attacker-parent-domain
tags:
- web
- oauth
- email-verification
- whitelist-bypass
- prefix-match
- domain-validation
- enterprise-mail
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1397
  verified_at: '2026-12-19T22:59:05+08:00'
  notes: 已对照原文与图 11 核对：邮箱检测从头匹配、匹配到白名单域为止，构造 xxxx@<白名单域>.<自控域> 三级子域邮箱绕过，并用腾讯企业邮在域名栏填 <白名单域>.<自控域> 注册（图 11 邮箱显示 admin@<白名单域>.<自控域>）均与原文一致；卡内以 trusted.example/attacker.test 泛化占位，不含题目/比赛信息。缺陷校验的 PHP 代码为通用示意（原文未贴校验源码），已按'常见写法'表述。未实测
url: /docs/web/generic/oauth/web-generic-oauth-email-domain-whitelist-prefix-match-attacker-parent-domain/
draft: false
kb_aliases:
- OAuth 邮箱域名前缀匹配绕过
- 白名单域当父域注册企业邮箱
- trusted.example.attacker.test 邮箱绕过
- 邮箱域名校验未锚定结尾
---

## 一句话结论

OAuth 第三方登录后应用拿返回的 email 做域名白名单准入（只允许白名单域的邮箱才能用正常功能），但校验是从字符串开头匹配、匹配到白名单域名即放行（正则未锚定结尾，也没按 `@` 拆出 host 校验域名边界）；攻击者只要拥有自控域名 `attacker.test`、在其下挂一个以白名单域为前缀的子域 `trusted.example.attacker.test` 并用它注册邮箱 `user@trusted.example.attacker.test`，该邮箱就通过白名单，OAuth 账号被当成白名单域可信身份。

## 原理

- 有缺陷的校验常见写法：`preg_match('/@trusted\.example/i', $email)`、`preg_match('/^[^@]+@trusted\.example/i', $email)`，或 `strpos`/`substr` 一类从头比对到白名单域为止的实现。它**没有锚定结尾**，也不解析邮箱的域名边界。
- 邮箱地址的域名是最后一个 `@` 右侧整段：`trusted.example.attacker.test` 是攻击者自有域名 `attacker.test` 下的子域，攻击者掌握其 DNS，可随意加 MX 记录并注册该域任意地址的邮箱。
- 于是 `@trusted.example` 后面还能再接 `.attacker.test` —— 字符串校验把 `user@trusted.example.attacker.test` 当成白名单域邮箱；应用据此授予登录/绑定/普通功能权限。
- 兄弟缺陷：校验若写成 `str_ends_with($host, 'trusted.example')`（结尾子串、无点边界）可被 `eviltrusted.example`、`evil-trusted.example` 绕过；若用 `strstr`/`strpos` 包含判断，还要留意本地部分里出现 `@trusted.example`（RFC 引号地址）等摆法。
- 白名单域用户在这里只是「正常功能」的准入门槛，拿到后还可继续打应用其它接口（见关联卡）。

## 触发条件

- 应用以第三方 OAuth 返回的 email 作为身份/权限依据（登录准入、账号绑定、域名白名单、管理后台）。
- 邮箱域名校验实现为未锚定结尾的正则、前缀匹配或包含匹配，而不是按 `@` 拆出域名后做精确相等/带点边界的后缀比较。
- 攻击者可注册自带域名的邮箱（企业邮箱服务允许自己填域名并按提示加 MX 记录）来收发验证信。
- 第三方 OAuth 平台会往该邮箱发验证信（MX 在攻击者手里，收得到并通过平台验证）。

## 利用步骤

1. 用任意第三方账号 OAuth 登录目标应用，观察邮箱校验失败的提示、错误信息或前端/源码线索，确认是字符串匹配而非按域名解析比较。
2. 在支持自带域名的邮箱服务（各类企业邮箱/域名邮箱）里，把「域名」填成 `trusted.example.attacker.test`（即在自有域名 `attacker.test` 下开一个以白名单域开头的子域），按提示给该子域加 MX 记录，创建邮箱如 `user@trusted.example.attacker.test`。
3. 用该邮箱注册/绑定第三方 OAuth 平台账号并完成邮箱验证（验证信投递到攻击者控制的 MX）。
4. 回到目标应用用该第三方账号 OAuth 登录或绑定：应用取回 email `user@trusted.example.attacker.test`，前缀匹配通过 → 被当作白名单域用户，获得正常功能。
5. 以此为立足点继续打其它功能（本例同一应用后续用 `domain` 参数把邮箱核验请求引到攻击者服务器并伪造响应，见关联卡）。

## PoC

```php
// 有缺陷写法：只要求 email 以「@白名单域」开头出现，未锚定结尾、未校验域名边界
if (!preg_match('/^[^@]+@trusted\.example/i', $email)) {
    die('email domain not allowed');
}
// $email = 'user@trusted.example.attacker.test' → preg_match 返回 1，绕过
```

```text
白名单域:     trusted.example
攻击者邮箱:   user@trusted.example.attacker.test
邮箱服务「域名」栏填: trusted.example.attacker.test   (attacker.test 的 DNS/MX 在攻击者手里)
```

## 变体与关联

- **同文后续**：[[web-generic-oauth-email-verify-domain-param-ssrf-self-signed-response-sign-bool-bypass]] —— 通过白名单后，应用邮箱核验接口的 `domain` 参数可指向攻击者服务器，伪造校验 JSON 并借弱类型比较绕过验签提权为管理员。
- **信任 email 当身份**：[[web-generic-oauth-implicit-flow-authenticate-email-trust]]（客户端直接信任请求体 email 登录他人账号）—— 同属「把可伪造/可绕过的 email 当身份凭据」。
- **前缀白名单绕过同族**：[[web-generic-oauth-redirect-uri-prefix-userinfo-two-step-host-bypass]]（redirect_uri 前缀白名单用 userinfo/形似域绕过）—— 同为「字符串前缀比对代替结构化解析」。
- **边界**：若应用按 `@` 拆出 host 后做 `host === 'trusted.example'` 或 `str_ends_with($host, '.trusted.example')`，本条不成立；若用 `str_ends_with($host, 'trusted.example')` 无点边界，则改打 `eviltrusted.example`。

## 检测与防御

- **结构化解析再比较**：`substr($email, strrpos($email, '@') + 1)` 取 host，`strtolower` 后严格 `$host === 'trusted.example'`；若要允许白名单子域，只放行带点边界的 `str_ends_with($host, '.trusted.example')`，并拒非法字符。
- **正则必须锚定**：`preg_match('/^[A-Za-z0-9.!#$%&\'*+\/=?^_`{|}~-]+@(?:[A-Za-z0-9-]+\.)*trusted\.example$/i', $email)`（`$` 锚定结尾并转义 `.`）。
- **别把 email 域当权限**：用 OAuth 提供方的 `email_verified` 声明与稳定 subject id 做身份；白名单域用户也只给普通权限，敏感功能不能只凭邮箱域授予。
- **检测**：审计登录/绑定/邀请处邮箱校验是否字符串前缀匹配；对注册邮箱域名形如 `whitelist-domain.*`（白名单域出现在非末段）的账号告警。
