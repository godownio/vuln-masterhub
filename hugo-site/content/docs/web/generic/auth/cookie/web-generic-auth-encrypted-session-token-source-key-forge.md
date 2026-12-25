---
id: web-generic-auth-encrypted-session-token-source-key-forge
title: 源码泄露对称密钥的加密会话令牌伪造：解密改 user/level（或 userid）后重加密通过管理员校验
type: scenario
domain: web
path: web/generic/auth/cookie
technique: known-key-encrypted-session-token-forgery
tags:
- web
- session
- token-forgery
- aes
- ecb
- cbc
- hardcoded-key
- source-disclosure
- auth-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1034
  verified_at: '2026-12-10T09:12:46+08:00'
  notes: 已对照原文与全部 9 张图片核对：Medium 图08 解密 sweep 得 {"user":"sweep","ex":1723620672,"level":"user","bio":"Squeeeeek"}，图10 重加密 New Token，图11 成功 Welcome administrator Sweep；High 图14 check_token_high.php、图18 解出 Decoded IV 1234567812345678 / Decrypted Token userid:2，原文给出 KEY rainbowclimbinghigh、ALGO aes-128-cbc 与重加密 userid:1 的 token JSON（最终 High 成功仅原文文字描述，无独立成功截图，图21 与图11 同为 Medium 成功页）。低难度 XOR 跳过合理（重复密钥 XOR 已有 verified ctf 卡 ctf-crypto-repeating-xor-key-known-plaintext-oracle 与 ctf-crypto-xor-keystream-reuse-known-plaintext），Impossible 无攻击面。卡内无 sources/URL/作者/文章ID；路径 web/generic/auth/cookie 合法；原文未给受影响版本，未设 affected_versions。dedup 除自身外 top 候选 related/new（前端 JS 泄露 key 的 Cookie 伪造、CBC 位翻转等不同链），dedup_review 成立。未验证点：未实机复现。
url: /docs/web/generic/auth/cookie/web-generic-auth-encrypted-session-token-source-key-forge/
draft: false
kb_aliases:
- DVWA Cryptography 令牌伪造
- AES-ECB JSON 会话令牌篡改
- AES-CBC 固定 IV 令牌重加密
- 硬编码密钥会话令牌
- 加密令牌提权
---

## 一句话结论

当应用把身份声明（JSON 的 user/level/ex 或 userid:N）用对称加密（AES-128-ECB，或 KEY/IV 均固定的 AES-128-CBC）后作为客户端令牌，而密钥硬编码在源码/配置中并可被获取、服务端解密后直接信任字段值且无 MAC/签名时，攻击者可用泄露的 key 解密任意样本令牌、改写为管理员声明并重新加密提交，直接以管理员身份登录。

## 原理

- **加密只提供机密性，不提供完整性**：AES-ECB/CBC 本身不带认证。掌握 key 的一方可以对任意明文生成能被服务端正确解密的密文，这是"已知密钥的选择明文"问题，不需要攻破 AES。
- **服务端信任解密结果**：校验逻辑只做格式与字段值检查（如 token 长度为 32 个 hex 字符的倍数、`json_decode` 成功、`user=="sweep" && ex>time() && level=="admin"`，或把解密出的 `userid:N` 当身份），没有签名、MAC、AEAD，也没有把令牌与服务端会话绑定。
- **密钥可见即失守**：靶场/真实应用中密钥常以 `$key = "..."`、`define("KEY", ...)`、`define("IV", ...)` 形式硬编码，随源码泄露、开源分发、备份或前端 JS 公开。CBC 场景里 IV 甚至随令牌 JSON 一起下发并原样复用，攻击者可保持 IV 不变完成重加密。
- **ECB 的额外特征**：确定性加密使不同令牌中相同明文块产生相同密文块（如多个令牌共享同一 `","level":"` 块），可据密文块对齐关系确认 JSON 结构；本链利用的是密钥泄露而非块拼接，但同一弱点还支持无密钥的块重排（见关联卡片）。

## 触发条件

- 会话令牌由客户端持有并提交，内容为可解析的身份声明（JSON 或 `userid:N` 等），服务端解密后直接按其中字段授权。
- 加解密密钥（及固定 IV）硬编码在源码、配置文件、前端资源或二进制中，且攻击者能够获取（源码泄露、开源部署未改默认 key、JS 下发、备份/源码包泄露等）。
- 无 MAC/签名/AEAD，无服务端会话绑定或挑战值；令牌格式已知或可从捕获样本推断。
- 攻击者可以向校验接口提交任意令牌，且编码/长度校验可满足。

## 利用步骤

1. 获取算法、模式与密钥：例如源码中的 `$key = "ik ben een aardbei";`（AES-128-ECB），或 `define("KEY", ...); define("ALGO", "aes-128-cbc"); define("IV", "1234567812345678");`。
2. 用样本令牌确认明文结构：ECB 场景 hex 解码后 `openssl_decrypt` 得到 `{"user":"sweep","ex":...,"level":"user","bio":"..."}`；CBC 场景得到 `userid:2`。
3. 构造篡改后的明文：把 `user` 改为目标账户、`level` 改为 `admin`、`ex` 改为未来时间戳（如 9999999999），或把 `userid:2` 改为 `userid:1`。
4. 用同一 KEY（CBC 使用原 IV）重新加密并按协议编码：ECB 用 `bin2hex(openssl_encrypt(..., OPENSSL_RAW_DATA))`；CBC 用 `base64_encode(openssl_encrypt(..., OPENSSL_RAW_DATA, $iv))`，令牌 JSON 中同时携带 `iv`。
5. 提交新令牌；服务端解密后字段校验通过，返回管理员会话/管理权限。

## PoC

```php
<?php
// 变体 1：AES-128-ECB + JSON 令牌（hex 提交）
$key = "ik ben een aardbei";
$payload = json_encode(["user" => "sweep", "ex" => 9999999999, "level" => "admin", "bio" => "x"]);
echo bin2hex(openssl_encrypt($payload, 'aes-128-ecb', $key, OPENSSL_RAW_DATA));
```

```php
<?php
// 变体 2：AES-128-CBC + 固定 IV，明文 userid:N（base64 提交，iv 随令牌下发）
$key = "rainbowclimbinghigh";
$iv  = "1234567812345678";
echo json_encode([
  "token" => base64_encode(openssl_encrypt("userid:1", 'aes-128-cbc', $key, OPENSSL_RAW_DATA, $iv)),
  "iv"    => base64_encode($iv),
]);
```

## 变体与关联

- 变体：AES-128-ECB + hex 编码 + 32 hex 字符倍数校验 + JSON 字段（user/ex/level）校验；AES-128-CBC + 固定 IV + `userid:N` 明文 + 随令牌提交 iv。两者同属"密钥泄露→重加密伪造"，仅模式与载荷不同。
- 无密钥变体：ECB 相同明文块产生相同密文块，可跨令牌做块拼接/裁取（[[crypto-aes-ecb-block-splice-admin-cookie-forgery]]）；CBC 无固定密钥时可通过改 IV 做首块位翻转（[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]）。
- 关联卡片：前端 JS 泄露 AES key/iv 的加密身份 Cookie 伪造（[[web-generic-auth-cookie-frontend-aes-key-cookie-forge-role-escalation]]）；MyBlog 硬编码 AES 盐值 Cookie 伪造（[[web-generic-auth-myblog-hardcoded-aes-cookie-forgery]]）；已知 AES-CBC KEY/IV 的明文条件伪造（[[crypto-aes-cbc-known-key-constraint-plaintext-forgery]]）。

## 检测与防御

- 检测：令牌长度/编码变化、解密后时间戳异常（如 9999999999）、同一账号令牌在不同时间大量变化、源码/仓库中出现 KEY/IV 常量；对同一来源的令牌解密失败率突增可作告警。
- 防御：改用 AEAD（AES-GCM）或 encrypt-then-MAC（HMAC-SHA256）提供完整性；密钥用 KMS/环境变量管理并轮换，禁止硬编码；身份会话保存在服务端（随机 session id），令牌只做引用；IV 由服务端生成且不得复用/不得由客户端控制；对令牌做签名与格式整体校验。
