---
id: web-generic-auth-thinkphp5-denglu-cookie-hardcoded-md5-token-otype-forge
title: ThinkPHP5 微盘后台 Cookie 伪造：denglu=think:{otype,userid,token} 中 token 为硬编码口令 MD5，改 otype=3 直接登录后台
type: scenario
domain: web
path: web/generic/auth
technique: thinkphp5-denglu-cookie-json-hardcoded-md5-token-otype-forge
tags:
- php
- thinkphp5
- auth-bypass
- cookie
- hardcoded-token
- md5
- client-side-trust
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V985
  verified_at: '2026-11-21T01:14:31+08:00'
  notes: 已对照原文核对：Base.php 读 Cookie denglu，isset(userid) 后校验 token != md5(str:nimashabi) 则登出，$this->otype=$login[otype]、$this->uid=$login[userid]，与截图03代码一致；已独立计算 md5(nimashabi)=3c341b110c44ad9e7da4160e4f865b63 与卡片 PoC 一致；截图04显示另一后台控制器以 $this->otype != 3 作权限判断，截图05数据库 admin uid=1/otype=3，截图06用该 Cookie 请求后台返回 200 管理页 HTML，证明登录成功。与 FastAdmin keeplogin、Yii withub 硬编码 token 卡机制不同，判 new。原文未标版本/CVE，affected_versions 为空。未在真实目标复测。
url: /docs/web/generic/auth/web-generic-auth-thinkphp5-denglu-cookie-hardcoded-md5-token-otype-forge/
draft: false
kb_aliases:
- 微盘后台 Cookie 伪造
- denglu Cookie 登录绕过
- 硬编码 token MD5 伪造
- otype=3 管理员
- ThinkPHP 后台认证绕过
---

## 一句话结论

ThinkPHP5 微盘应用的管理后台 `application/admin/controller/Base.php` 把认证状态放在客户端 Cookie `denglu` 中（形式为 `think:` + JSON，含 `otype`、`userid`、`token`）：只要存在 `userid` 且 `token` 等于硬编码口令 `nimashabi` 的 MD5（`3c341b110c44ad9e7da4160e4f865b63`），再把 `otype` 设为 `3` 即被认定为管理员。攻击者用数据库/枚举得到的 `userid`（如管理员 1）与这个静态 MD5 自行拼出 Cookie，即可无需账号口令登录后台。

## 原理

- **认证状态完全在客户端**：Base.php 从 Cookie `denglu` 读取 JSON，检查 `userid` 是否存在、`token` 是否等于 `md5('nimashabi')`、`otype` 是否等于 3；三项都在攻击者可控的 Cookie 里，服务端没有会话、签名或数据库随机令牌与之绑定。
- **token 是全局静态口令的 MD5**：`nimashabi` 是源码中写死的字符串，其 MD5 `3c341b110c44ad9e7da4160e4f865b63` 对全站所有用户相同；MD5 不是加盐的每用户令牌，也没有过期时间，知道源码/口令即可为任意 `userid` 伪造。
- **userid/otype 来源**：`userid` 是数据库用户表主键，管理员通常是 1 或可从其它信息泄露/枚举得到；`otype` 直接写在 Cookie 里表示角色，服务端没有重新查询角色，把它改成 3 即拿到管理员分支（后续 `Setup::editconf` 等后台功能都以 `$this->otype == 3` 作为唯一权限判断）。
- **ThinkPHP Cookie 解析**：ThinkPHP5 的 Cookie 助手按配置读取/解析 `denglu`，应用把 JSON 以 `think:` 前缀存储；构造请求时保持该格式与 JSON 字段类型（字符串）即可被同样解析。
- **根因**：把“是否管理员”做成客户端可写字段 + 全站共享的静态 token，等价于把后台口令硬编码在源码里；攻击者拿到源码（本次为源码审计场景）或口令后可批量伪造管理员会话。

## 触发条件

- 目标为存在该 Base.php 逻辑的 ThinkPHP5 微盘应用（后台控制器统一继承 Base 并做上述 Cookie 校验）。
- 攻击者已知硬编码 token（源码泄露、审计、供应链包）或其明文 `nimashabi`；能猜到/枚举到有效 `userid`（管理员通常为 1）。
- 后台入口可访问（如 `/admin.php`、`/index.php/admin/...`），且后台功能只依赖该 Cookie 的 `otype` 判断。
- 目标未额外叠加 IP 白名单、二次认证等独立校验。

## 利用步骤

1. 审计/获取源码，定位 `application/admin/controller/Base.php` 的 Cookie 校验逻辑，读出 token 常量（`md5('nimashabi')`）。
2. 确定管理员 `userid`（默认 1，或从用户表/登录响应/信息泄露枚举）。
3. 构造 Cookie：`denglu=think:{"otype":"3","userid":"1","token":"3c341b110c44ad9e7da4160e4f865b63"}`（保留站点语言 Cookie 如 `think_var=zh-cn` 可按需带上）。
4. 带着该 Cookie 访问后台首页/接口，确认返回管理员页面（原文成功进入后台）。
5. 结合后台功能进一步利用（如配置上传 getshell，见 `[[web-generic-file-upload-thinkphp5-admin-setup-editconf-no-extension-filter]]`）；授权测试后清理。

## PoC

```http
GET /admin.php HTTP/1.1
Host: target
Cookie: think_var=zh-cn;denglu=think:{"otype":"3","userid":"1","token":"3c341b110c44ad9e7da4160e4f865b63"}
Connection: close
```

说明：`3c341b110c44ad9e7da4160e4f865b63` = `md5('nimashabi')`（已按原文口令复核）；原文用该 Cookie 成功进入后台并继续做文件上传。未在真实目标执行。

## 变体与关联

- **token 变体**：若目标改了硬编码口令，可对常见弱口令做 MD5 碰撞/字典（token 无盐，离线可爆破）；若改为 `md5(userid.salt)` 等派生，需要先逆向源码中的拼接规则。
- **字段变体**：`otype` 可能叫 `role`/`is_admin`/`type`；`userid` 可能在 Cookie、Header 或 JWT claim 中；核心是“角色/身份字段客户端可写且无签名”。
- **关联卡**：`[[web-generic-auth-admin-flag-client-parameter-cookie-session]]`（客户端 admin 标记）、`[[web-generic-auth-dotnet-login-hardcoded-password-any-user]]`（硬编码口令）、`[[web-generic-auth-client-recomputable-signature-forge]]`（可重算签名伪造）等思路一致。
- **后利用**：本应用后台 `Setup::editconf` 无后缀校验上传，配合本卡可形成未授权 RCE，见 `[[web-generic-file-upload-thinkphp5-admin-setup-editconf-no-extension-filter]]`。

## 检测与防御

- **修复**：改用服务端会话（Session）保存登录态；Cookie 只放不可猜测的随机会话 ID，并对 Cookie 做 HMAC/加密；角色从服务端数据库查询，不信任客户端 `otype`。
- **代码层**：删除硬编码口令/token，改为每用户随机密钥或标准 JWT（签名密钥保密、设置过期与受众）；后台鉴权统一由中间件完成。
- **检测**：Cookie `denglu` 值出现 `think:` + JSON、`otype`、`token` 字段；同一 token 值出现在多个不同 userid 的请求；后台请求无对应登录日志；`3c341b110c44ad9e7da4160e4f865b63` 等已知常量特征。
- **加固**：后台加 IP 白名单/二次认证；源码与配置文件访问控制，避免硬编码密钥泄露；审计所有以客户端字段判定权限的代码。
