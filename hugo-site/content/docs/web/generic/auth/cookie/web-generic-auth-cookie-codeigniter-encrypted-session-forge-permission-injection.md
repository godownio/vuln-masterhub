---
id: web-generic-auth-cookie-codeigniter-encrypted-session-forge-permission-injection
title: CodeIgniter 加密 session cookie 伪造：已知配置密钥重加密注入自定义 permission 字段，经 session 表 user_data 写回被业务合并为越权权限
type: scenario
domain: web
path: web/generic/auth/cookie
technique: ci-encrypted-session-cookie-forge-permission-writeback
tags:
- php
- codeigniter
- session
- cookie-forgery
- auth-bypass
- privilege-escalation
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V931
  verified_at: '2026-11-17T22:16:25+08:00'
  notes: 已对照原文核对：ci_session=base64密文+40位hex签名、readSess 解密反序列化与 UA/IP/last_activity 校验、writeSess 自定义字段写回 session 表 user_data、findUserById 合并 permission、permissionCheck 判定与注入 permission 的 PoC 均一致；已在卡中标注原文 array_merge 行拼写/未回赋笔误。未复跑伪造 cookie。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-codeigniter-encrypted-session-forge-permission-injection/
draft: false
kb_aliases:
- ci_session 伪造
- CodeIgniter 会话伪造越权
- session user_data 权限注入
- 加密 Cookie 重签名注入字段
---

## 一句话结论

拿到 CodeIgniter 源码与配置密钥后，可以离线解密 `ci_session` cookie、在序列化会话数组中注入任意字段（如 `permission`），再用应用自身的加密/签名逻辑重新生成 cookie；当应用的会话读取把 cookie 中的自定义字段写回 session 表的 `user_data`、而权限校验又从该字段合并权限时，低权限登录会话即可被升级为访问任意控制器方法的权限。

## 原理

- CodeIgniter 会话 cookie 的形态：`ci_session=<base64(加密后的序列化数组)><尾部签名>`；密钥来自配置文件（`encryption_key` 及 session 相关配置）。`readSess()` 的流程：取 cookie → 校验尾部签名、User-Agent/IP/last_activity 等特征 → `encrypt->decode` 解密 → `_unserialize` 反序列化成 `$session`；若启用 session 数据库，再把数据库中该 session 行的 `user_data` 反序列化后逐键合并进 `$session`；最后 `$this->userdata = $session`。
- `writeSess()`：把 `$userdata` 中除特殊字段（session_id/ip_address/user_agent/last_activity 等）之外的其余字段序列化写入 session 表的 `user_data` 列，并按 `session_id` 更新。也就是说，**cookie 中额外注入的字段会被持久化到数据库**，之后每个请求都会从库中读回。
- 鉴权逻辑：`loginCheck()` 用 session 里的 `logged_in`（用户 id）调 `findUserById()` 查库（leftJoin Role/Permission/Sessions），命中 `user_data` 时 `_unserialize` 并把其中的 `permission` 合并进 `$permissions[controller][action]`；`permissionCheck()` 只判断 `$permissions[$controller][$action]` 是否设置，设置即放行。
- 因此攻击者在伪造 cookie 中加入 `permission` 键（目标 controller/action），该字段先随 `writeSess()` 落入 session 表，再在 `findUserById()` 里被当作权限来源合并，形成从“会话字段可控”到“任意接口越权”的升级。
- 前提是能获得应用的加密密钥与加解密/签名实现（源码泄露、备份、配置泄露），且持有一个合法低权限账号（提供合法 `session_id` 与 `logged_in`）。文章直接调用应用自身的 `encode()`/`cryptEncode()` 在本地生成 cookie，避免手工逆向加密算法。

## 触发条件

- 可获取应用源码/配置（加密 key、`cryptEncode`/签名算法）。
- 会话数据部分来源于客户端 cookie（加密但可伪造），且自定义字段会被应用写回 session 表并参与授权判断。
- 攻击者拥有一个可登录的低权限账号（或可注册）。

## 利用步骤

1. 用低权限账号登录，抓取 `ci_session` cookie。
2. 用配置密钥与应用的解密逻辑还原出序列化会话数组（session_id/ip_address/user_agent/last_activity）。
3. 在原数组后追加 `permission` 字段，内容为目标控制器与方法（例如 `uploadController`/`uploadMethod`），必要时同步 `last_activity` 以避免过期。
4. 调用应用自身的 `encode()` 重新加密并生成签名，替换 cookie。
5. 携带伪造 cookie 访问受限接口；登录校验、会话读取、权限合并依次通过，`permissionCheck()` 放行。
6. 后续可继续利用该接口（如上传 + 包含链）完成 RCE。

## PoC

解密后的会话结构（原文值已隐去）：

```
a:4:{s:10:"session_id";s:32:"...";s:10:"ip_address";s:13:"...";s:10:"user_agent";s:71:"...";s:13:"last_activity";i:...;}
```

注入后：

```
a:5:{s:10:"session_id";s:32:"...";s:10:"ip_address";s:13:"...";s:10:"user_agent";s:71:"...";s:13:"last_activity";i:...;s:10:"permission";a:1:{s:16:"uploadController";a:1:{s:12:"uploadMethod";s:1:"1";}}}
```

重新加密后的 cookie 形如 `ci_session=<base64 密文><40 位十六进制签名>`，请求时注意 base64 中 `+/=` 的 URL 编码。

## 变体与关联

- 变体：cookie 读取时对序列化串的 `_unserialize` 本身也是潜在 PHP 对象注入入口（原文明示但未验证，本卡不展开）；若泄露的是签名密钥而非加密密钥，可直接对序列化串重新签名。
- 关联：`web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery`（无密钥时对加密 cookie 做位翻转）；`web-generic-auth-cookie-php-serialized-signature-forge`（签名密钥泄露伪造序列化 cookie）；`web-generic-auth-php-session-file-write-forge`（直接写 session 文件伪造）；本卡的特点是**多出 session 表 user_data 写回这一持久化环节**，伪造字段不再是一次性生效。
- 原文将该越权步骤与上传、竞争包含串联为完整 RCE 链。
- 复现注意：原文 `findUserById()` 中合并自定义 permission 的语句写作 `array_merge($permisssions, $customData['permission']);`（变量拼写笔误且未回赋给权限数组），照抄该行不会生效；按其整体利用演示，业务实际会把 `user_data` 中的 permission 并入权限数组，复现时需确保合并结果真正写回 `$permissions`。

## 检测与防御

- 检测：解密后的 session 出现业务未签发的键；session 表 `user_data` 突增 permission 等授权字段；同一账号短时间访问未授权 controller/action；cookie 尾部签名与内容不匹配的解密尝试。
- 防御：权限只从服务端数据库的正式授权表读取，禁止把 session/user_data 中的自定义字段（尤其 permission）合并进权限；session 数据严格 schema 白名单；密钥不入库、不随源码/备份泄露并定期轮换；对会话数据做完整性校验（HMAC 密钥与加密密钥分离）。
