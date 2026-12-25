---
id: web-generic-auth-cookie-codeigniter-ci2-xor-session-key-recovery
title: CodeIgniter 2.1.4 及以前未装 Mcrypt 时 ci_session 用 mt_rand+XOR 弱加密：已知明文结构离线破解密钥，伪造任意会话并注入对象
type: scenario
domain: web
path: web/generic/auth/cookie
technique: codeigniter-ci2-xor-session-key-recovery-forge-object-injection
tags:
- php
- codeigniter
- session
- cookie
- weak-crypto
- xor
- key-recovery
- deserialization
- object-injection
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: CodeIgniter 2.1.4 及以前（未安装 Mcrypt 扩展时）
verification:
  verified_by: verifier-V1467
  verified_at: '2026-12-21T10:25:19+08:00'
  notes: 已对照原文 0x05 与图04核对：CI 2.1.4 及以前未装 Mcrypt 时 session 走 _xor_encode/_xor_merge（mt_rand 拼随机串再 hash、逐字节异或）弱加密，ci_session 为 PHP serialize 数据加签名，公开脚本可数秒至数分钟恢复密钥，进而篡改会话、伪造用户、注入对象，与原文一致；原文明确 CI2.1.4 及以前受影响，已据此设置 affected_versions；与已知密钥的 CI 会话伪造卡链条不同，并列保留成立。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-codeigniter-ci2-xor-session-key-recovery/
draft: false
kb_aliases:
- CodeIgniterXor
- ci_session 弱加密
- CI2 session 密钥破解
- _xor_encode 破解
- codeigniter session 伪造对象注入
---

## 一句话结论

CodeIgniter 2 的会话存在 `ci_session` cookie 中，默认是 PHP `serialize()` 数据加签名（明文可读）；当开启 `sess_encrypt_cookie` 而环境未装 Mcrypt 扩展时，CI 2.1.4 及以前会用 `_xor_encode`/`_xor_merge` 这种基于 `mt_rand` 与逐字节异或的弱加密，配合 cookie 中结构已知的序列化会话（`session_id`/`ip_address`/`user_agent`/`last_activity`/`user_data`），可利用已知明文离线恢复密钥，随后自行签名加密伪造任意用户的 session，并可向序列化数据中注入任意对象触发 PHP 对象注入。

## 原理

- **cookie 形态**：`ci_session` 值由 PHP `serialize()` 的 session 数组加尾部签名组成，URL 解码后可见 `a:5:{s:10:"session_id";s:32:"...";s:10:"ip_address";s:3:"::1";s:10:"user_agent";s:115:"...";s:13:"last_activity";i:...;s:9:"user_data";s:0:"";}` 结构；CI2 可通过 `$config['sess_encrypt_cookie'] = TRUE` 对 cookie 加密。
- **弱加密构造**：未装 Mcrypt 时 `_xor_encode($string,$key)` 用 `mt_rand()` 循环拼随机数再 hash 得 `$rand`，逐字节输出 `$rand[i] . ($rand[i] ^ $string[i])`（每字节明文后跟一个异或密文字节），再 `_xor_merge($enc,$key)` 与 `hash($key)` 循环异或。整个加密只靠异或和伪随机，不具备安全强度（文章称其为「存在大量缺陷的方法」）。
- **已知明文恢复密钥**：序列化会话的字段名、类型标记与部分值（ip、UA、时间戳格式）可预测/可控，等于攻击者已知大量明密文对，可离线分析出 `hash($key)` 进而恢复密钥（公开脚本 CodeIgniterXor，文章称 4 秒到 4 分钟即可破解 CI2 的密钥）。
- **后果**：拿到密钥后可按 CI 的序列化、签名与加密逻辑伪造 cookie——篡改会话冒充任意用户（认证绕过）；带入任意 PHP 序列化对象，在服务端 `_unserialize` 时触发对象注入/反序列化利用。

## 触发条件

- 目标为 CodeIgniter 2（≤ 2.1.4），开启 `sess_encrypt_cookie` 且 PHP 未安装 Mcrypt 扩展（走弱 XOR 分支）。
- 攻击者能取得若干 `ci_session` 样本（访问站点即可）并能发送伪造 cookie。
- 仅用于授权测试与防守研究。

## 利用步骤

1. 确认目标为 CI2：cookie 名 `ci_session`，URL 解码可见 PHP 序列化结构或加密后的编码串。
2. 开启加密时收集若干 `ci_session` 样本。
3. 用已知明文攻击脚本（如 CodeIgniterXor）离线恢复密钥（文章称数秒至数分钟）。
4. 用密钥按 CI 的序列化 + 签名 + 加密流程构造伪造 session：改用户字段冒充任意用户；或注入对象触发对象注入。
5. 携带伪造 cookie 验证。

## PoC

无 PoC（文章未给出利用脚本与复现截图，仅引用公开脚本说明可破解 CI2 密钥）。

## 变体与关联

- 已知密钥（源码/配置泄露）场景下的 CI 加密 session 伪造见 [[web-generic-auth-cookie-codeigniter-encrypted-session-forge-permission-injection]]；本卡是未知密钥时靠弱加密恢复密钥。
- CI2 session 默认还是 PHP `serialize()` 格式，本身存在对象注入面。
- 客户端 session 可读/可伪造的同类问题见 [[web-generic-auth-flask-client-session-security-answer-leak]]、[[web-generic-auth-cookie-flask-client-session-captcha-plaintext-bypass]]。

## 检测与防御

- 升级 CodeIgniter 并安装 Mcrypt（或改用 OpenSSL 等强加密）；不要使用自造 XOR 加密。
- 改用服务端 session 存储（数据库/Redis），cookie 只放随机 session id。
- 检测：大量结构异常或签名校验失败的 `ci_session` 提交；cookie 解密失败日志突增。
