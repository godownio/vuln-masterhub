---
id: web-generic-auth-password-reset-forge-config-salt-file-read
title: 任意文件读取读走找回密码加密盐（配置文件 PWDHASH）：按 encrypt(email/k/time) 公式自造重置链接，24 小时内重置任意用户密码
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-link-forge-via-config-salt-file-read
tags:
- web
- auth
- password-reset
- arbitrary-file-read
- config-leak
- salt
- link-forgery
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1502
  verified_at: '2026-12-22T03:39:45+08:00'
  notes: '已对照原文全文核对（原文约17张图均为外链未落盘，卡片未引用图中代码细节）：user_getpass 的 str=encrypt(http_build_query(e,k,t), C(''PWDHASH''))、k 为 md5(邮箱+时间) 第8位起16位、PWDHASH 存于 Application/Common/Conf/pwdhash.php（安装时随机生成、之后不变、安装完成前为空）、user_setpass 的 parse_str(decrypt(key,C(''PWDHASH'')),data) 及校验含 email 与时间+24h 不早于当前时间（24h 有效期）均与原文一致；userid 型变体（code 解密仅 is_numeric 校验 userid、正整数 X 猜他人 userid）一致；原文结论“存在任意读读走 PWDHASH 即可在 24h 内自造链接重置任意邮箱绑定账号”与卡片一致。产品名核对：原文分析对象已匿名化，卡内不含任何 CMS 产品名（仅泛称“另一套 CMS”）。未设 affected_versions 合理（原文仅给分析对象版本 4.2.26，非受影响区间）。domain=web 与 path 首段一致；cve: []。dedup 其余候选（Session 提前写入、响应码回显、Host 头投毒、savepassword、codesign-id oracle 等）均非同链，new 成立；dup-scan 无涉及本卡 pair。未实测。'
url: /docs/web/generic/auth/web-generic-auth-password-reset-forge-config-salt-file-read/
draft: false
kb_aliases:
- 任意文件读取 重置任意用户密码
- 读配置伪造密码重置链接
- PWDHASH 配置文件 重置密码
- 密码找回链接伪造
- encrypt email key time 伪造
- 任意读 接管账号
---

## 一句话结论

找回密码链接的 `key` 是站点用固定配置盐 `C('PWDHASH')`（存于 `Application/Common/Conf/pwdhash.php`）对 `email`、`md5(email+time)` 的 16 位片段和 `time` 做可逆加密得到的；只要另有一个任意文件读漏洞能读走该配置文件，攻击者就能按源码公式自算出加密前的全部字段并自行 `encrypt` 出合法 `key`，在 `user_getpass` 执行后的 24 小时有效期内打开链接，重置任意邮箱对应用户（含管理员）的密码。

## 原理

- 找回流程两段代码：`MembersController::user_getpass`（生成链接）与 `MembersController::user_setpass`（校验并改密），文件在 `Application/Home/Controller/MembersController.class.php`（MVC 目录 `Application/...`，配置用 `C()`、输入用 `I()` 助手函数）。
- 生成：`$str = encrypt(http_build_query(array('e'=>$email,'k'=>$key,'t'=>$time)), C('PWDHASH'));`
  - `e`：重置表单提交的账号邮箱，可控；
  - `k`：由输入邮箱与当前时间 `md5` 后取第 8 位起的 16 位字符串（输入邮箱可控、时间近似可控）；
  - `t`：时间戳；
  - `C('PWDHASH')`：`/Application/Common/Conf/pwdhash.php` 里的固定字符串（安装时随机生成、之后不变，安装完成前为空），充当加密盐/密钥。
- 校验：`parse_str(decrypt(I('get.key','','trim'), C('PWDHASH')), $data);` 解密成功且结果含 `email`，再校验解出的时间 + 24 小时不早于当前时间（链接有效期 24 小时），然后进入改密。
- 为什么能被利用：这是“固定配置盐的可逆对称加密”，密文里的 email、k、time 三个字段攻击者都能自己算（email 自选、t 用当前时间、k 是 email+t 的 md5 片段），唯一的秘密就是 `PWDHASH`；一旦任意文件读拿到 `pwdhash.php`，加密和校验两端就都对齐了，可离线批量造链接。
- 原文说明：只要在 `user_getpass` 执行后的 24 小时内自行构造链接即可通过校验；时间用于验证有效期，本身也近似可控。
- 第二个案例变体（另一套 CMS）：链接参数 `code` 加密的不是邮箱而是 `userid`，解密后只 `is_numeric` 校验 `userid`——不知道目标 `userid` 时随便填一个正整数 X 去生成链接，就可能命中他人的 `userid` 并重置其密码（链接未与申请邮箱绑定）。

## 触发条件

- 目标带邮箱找回密码功能，重置链接的 `key` 用“配置文件中固定盐”做可逆加密，且可自算的字段（email/userid、time 及 md5 派生）全在密文内。
- 盐文件（如 `Application/Common/Conf/pwdhash.php`）在 Web 可读路径，且存在任意文件读（路径遍历/LFI/任意文件下载等）能读到它。
- 知道目标账号邮箱（一般案）或在 userid 型变体中枚举正整数 userid。
- 在 `user_getpass` 执行后的 24 小时有效期内完成伪造与访问。

## 利用步骤

1. 找到任意文件读漏洞，读取 `/Application/Common/Conf/pwdhash.php` 拿到 `PWDHASH` 值。
2. 以目标邮箱在登录页“找回密码”提交一次，触发 `user_getpass`（原文测试：邮箱 test@test.com，用户名 test123）。
3. 按源码公式自行计算：`time` 取当前时间，`k` 取 `md5(email+time)` 第 8 位起 16 位，拼 `e/k/t` 后 `encrypt(..., C('PWDHASH'))` 得 `key`（可用站内函数或复刻 `encrypt` 实现）。
4. 把 `key` 拼进找回密码路由 URL 在浏览器打开（原文用 `U()` 生成链接）→ 出现修改密码页面。
5. 输入新密码提交，数据库中密码 hash 改变，目标账号密码被重置。

## PoC

原文 PoC 代码在截图中未随文提供；按正文公式重建的最小示意（站点目录 `Application/Home/Controller/TestController.class.php` 直接调用站内 `encrypt`/`C` 生成链接）：

```php
<?php
$email = 'test@test.com';                                   // 已触发找回的目标邮箱
$time  = time();                                            // 当前时间（24h 有效期内）
$key   = substr(md5($email . $time), 8, 16);                // 原文：md5(邮箱+时间) 第 8 位起 16 位（拼接顺序按源码确认）
$str   = encrypt(http_build_query(array('e'=>$email,'k'=>$key,'t'=>$time)), C('PWDHASH'));
// 打开：<找回密码路由>?key=urlencode($str) → 修改密码页 → 提交新密码
```

```text
已知：任意文件读 → 读 Application/Common/Conf/pwdhash.php 得到 PWDHASH
流程：user_getpass 触发 → 自行 encrypt 计算 key → 访问 ?key=... → 新密码 222222 → 入库 hash 变化
```

## 变体与关联

- `userid` 型变体：密文只含 `userid`（如 `code`），解密后仅 `is_numeric` 校验，不与申请邮箱绑定 → 用正整数 X 猜 `userid` 生成链接即可重置他人密码。
- 同族"加密令牌/链接密钥来自可读配置"：加密 Cookie/会话令牌伪造、OA skey 3DES 令牌伪造（硬编码/配置密钥）等——共同点是可逆加密的密钥泄露后即可自造合法密文。
- 与既有卡《密码找回 codesign/id 可预测且未绑定用户：用注册接口获取任意数值的站点加密值，重置任意账号密码》的区别：那张靠可预测 id + 注册接口作加密 oracle 拿密文；本卡是任意文件读直接读走加密盐，离线自算密文，不依赖 oracle。
- 其它找回密码逻辑问题（Session 提前写入、密保参数置空、username 隐藏字段篡改、Host 头投毒窃取 token）解法与触发不同。

## 检测与防御

- 重置令牌改为服务端生成的高熵随机 token（一次性、短时效、与账号/会话绑定，存数据库/缓存），不要用“配置盐 + 可逆加密”的自算字段。
- 盐/密钥文件不放在可 Web 读取的目录；出现任意文件读时立即轮换 `PWDHASH` 等密钥。
- 修复任意文件读（规范化路径、限制目录、禁止符号链接跟随）。
- 监控找回密码流程：重置链接使用一次即失效；对无前置 `user_getpass` 请求却出现合法 `user_setpass` 的异常改密做告警；评估伴随漏洞（如可读配置文件）带来的账号接管风险。
