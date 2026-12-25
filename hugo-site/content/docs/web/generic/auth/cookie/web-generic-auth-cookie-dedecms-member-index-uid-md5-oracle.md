---
id: web-generic-auth-cookie-dedecms-member-index-uid-md5-oracle
title: DedeCMS 会员 index.php 把 uid 写进 last_vid Cookie 泄露 md5(cfg_cookie_encode+uid)：伪造 DedeUserID__ckMd5 任意用户登录
type: scenario
domain: web
path: web/generic/auth/cookie
technique: dedecms-member-index-cookie-signature-oracle
tags:
- dedecms
- php
- cookie
- auth-bypass
- md5-oracle
- account-takeover
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T14:03:17+08:00'
  notes: 已对照原文DedeCMS任意用户登录一节与图41-42核对：GET member/index.php?uid=000001回显last_vid=000001与last_vid__ckMd5=b634e0931a6390e9，替换为DedeUserID/DedeUserID__ckMd5后页面显示admin(图42)；GetCookie校验substr(md5(cfg_cookie_encode.value),0,16)与intval('000001')=1描述与源码一致；会员身份不等于后台会话的边界已写明；与eyoucms intval-md5等卡不同链；未验证点：实测md5(图04安装页cookie串+'000001')不等于图41签名，说明该站cfg_cookie_encode与安装页截图不同，不影响oracle机制
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-dedecms-member-index-uid-md5-oracle/
draft: false
kb_aliases:
- DedeCMS 任意用户登录
- DedeUserID__ckMd5 伪造
- last_vid 签名泄露
- member/index.php uid
- 织梦 cookie 伪造
---

## 一句话结论

DedeCMS 会员认证用 `DedeUserID` + `DedeUserID__ckMd5 = substr(md5(cfg_cookie_encode . DedeUserID),0,16)` 作为签名 Cookie；而 `/member/index.php?uid=<任意值>` 会把该 uid 写入 `last_vid` 并用同一算法生成 `last_vid__ckMd5` 返回。攻击者对目标 mid 构造 `uid=000001` 取得签名后，把 `DedeUserID=000001` 与同一签名填进 Cookie，即可登录任意会员账号（包括默认管理员）。

## 原理

- `memberlogin.class.php` 的 `GetCookie($key)` 要求同时存在 `$key` 与 `$key__ckMd5`，且 `$_COOKIE[$key.'__ckMd5'] == substr(md5($cfg_cookie_encode.$_COOKIE[$key]),0,16)` 才认；`M_ID = intval(DedeUserID)` 决定当前会员。
- `/member/index.php` 处理 `uid` 参数：当访问者最近访客 Cookie `last_vid` 不含该 uid 时执行 `$last_vid = $uid; PutCookie('last_vid',$last_vid,...);`，服务端响应的 `Set-Cookie` 中出现 `last_vid=<uid>` 与 `last_vid__ckMd5=substr(md5(cfg_cookie_encode.<uid>),0,16)`。
- 这说明 index.php 是一个「签名 oracle」：任意输入的字符串都会被服务端用同一密钥和算法签名并回显，攻击者无需知道 `cfg_cookie_encode`。
- 由于读取时 `intval('000001')=1`，要冒充 mid=1 的管理员，只需让 oracle 对字符串 `000001` 签名（或任何 intval 后等于目标 mid 的字符串），再把 Cookie 名换成 `DedeUserID`/`DedeUserID__ckMd5`。
- 会员系统把 `matt==10` 视为管理员（isAdmin），因此被冒充的管理员在前台会员中心具备管理属性；但这是会员模块身份，不等于 /dede 后台的登录会话。

## 触发条件

- 目标 DedeCMS 会员模块可访问，`/member/index.php` 接受 uid 参数且未被加固。
- 攻击者能访问一个会触发 last_vid 写入的 uid（首次访问即可）。
- 目标会员 mid 可枚举（自增，管理员通常为 1）。

## 利用步骤

1. 请求 `GET /member/index.php?uid=000001`（想冒充 mid=1 的管理员）。
2. 从响应 `Set-Cookie` 读取 `last_vid=000001` 与 `last_vid__ckMd5=<16位>`。
3. 在自己的 Cookie 中设置 `DedeUserID=000001`、`DedeUserID__ckMd5=<16位>`（可保留原会话其他 Cookie）。
4. 访问 `/member/index.php`，页面显示已登录为目标用户；按需继续做会员侧操作。
5. 若目标不是 mid=1，构造 intval 后等于该 mid 的字符串（如 mid=2 用 `000002`）重复步骤。

## PoC

```http
GET /member/index.php?uid=000001 HTTP/1.1
Host: target

HTTP/1.1 200 OK
Set-Cookie: last_vid=000001; expires=...; path=/
Set-Cookie: last_vid__ckMd5=b634e0931a6390e9; expires=...; path=/
```

```http
GET /member/index.php HTTP/1.1
Cookie: DedeUserID=000001; DedeUserID__ckMd5=b634e0931a6390e9
```

## 变体与关联

- 变体：任何把用户可控值用站点密钥签名后回显的功能都可充当同类 oracle（访客记录、分享签名、下载校验等）。
- 关联：DedeCMS 后台管理会话与会员 Cookie 分离；会员管理员（matt=10）可在会员侧有管理属性，若进一步与后台功能打通可扩大影响。
- 边界：index.php 加固（不写入用户可控 uid 或对 last_vid 单独签名）、修改 cookie 名称/算法、会员模块关闭时失效。

## 检测与防御

- 检测：同一 IP 短时间内请求带不同 uid 的 index.php 并随后使用签名 Cookie 登录；`DedeUserID` 与登录日志来源不一致；Set-Cookie 中 last_vid 出现异常值。
- 防御：禁止把用户可控值写入带签名的 Cookie（或对 last_vid 使用独立随机值）；签名算法加入服务端随机盐/会话绑定；升级/打补丁；会员管理属性与后台权限彻底分离。
