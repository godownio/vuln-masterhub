---
id: web-generic-auth-dedecms-resetpassword-safequestion-weak-compare
title: DedeCMS 会员找回密码：未设密保时 safequestion=00 经 PHP 松散比较绕过，拿到临时密码改密链接重置任意账号
type: scenario
domain: web
path: web/generic/auth
technique: dedecms-resetpassword-safequestion-loose-comparison
tags:
- dedecms
- php
- password-reset
- loose-comparison
- type-juggling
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
  verified_at: '2026-11-17T14:03:13+08:00'
  notes: 已对照原文前台任意用户密码修改一节与图19-27核对：resetpassword.php dopost=safequestion 用==松散比较，empty('0')→''、输入00非空且==0、safeanswer=0经empty归一为''与库中空值相等(图26包 dopost=safequestion&id=1&userid=admin&safequestion=00&safeanswer=0 回显key=VqZPMHtM)；重置的是member表口令，卡片已注明不能进/dede后台；与库内PHP松散比较/DedeCMS其他卡非同一链；未验证点：原文未展示改密后登录成功截图
url: /docs/web/generic/auth/web-generic-auth-dedecms-resetpassword-safequestion-weak-compare/
draft: false
kb_aliases:
- DedeCMS 任意用户密码修改
- safequestion=00
- member/resetpassword.php
- 密保问题弱类型绕过
- 织梦密码重置漏洞
---

## 一句话结论

DedeCMS 会员找回密码的密保校验使用 `$row['safequestion'] == $safequestion && $row['safeanswer'] == $safeanswer` 松散比较：未设置密保的账号（含默认管理员）库里 safequestion 为 `'0'`、safeanswer 为空，攻击者提交 `safequestion=00`（非空且 `== '0'`）、safeanswer 留空即可通过校验，服务端随即生成临时密码并返回明文 key 的重置链接，点开后即可把该账号密码改成自己的值。

## 原理

- `/member/resetpassword.php` 在 `dopost=safequestion` 分支从 `#@__member` 表取出该会员的 safequestion/safeanswer，先对用户输入做 `empty()` 归一：`if(empty($safequestion)) $safequestion='';`。
- 未设置密保时数据库里 safequestion 为字符串 `'0'`，PHP `empty('0')` 为真，因此本地变量被置为 `''`；但 `'0' != ''`，需要构造一个「`empty()` 为假、松散等于 `'0'`」的输入，`'00'`、`'000'`、`'0.0'` 都满足（松散比较时按数字 0 比较）。
- safeanswer 在库里为空字符串，用户输入为空时同样被归一为 `''`，`'' == ''` 成立；两者同时满足即通过密保校验。
- 校验通过后调用 `sn($mid,$userid,$email,'N')`：`send='N'` 分支把 `md5($randval)` 写入 `#@__pwd_tmp`，并用 `ShowMsg` 跳转到 `resetpassword.php?dopost=getpasswd&id=<mid>&key=<randval>`，把 8 位临时密码明文放在跳转 URL 中返回给请求者。
- 攻击者访问该链接即可设置新密码；修改的是 member 表的口令，因此可接管前台会员账号（管理员账号默认不设密保，同样可被重置其会员侧口令；但不等于 /dede 管理后台口令）。

## 触发条件

- DedeCMS 会员功能开启，目标账号未设置密保问题（默认管理员即如此）。
- 攻击者可未授权访问 `/member/resetpassword.php` 并完成找回密码表单（含验证码，可手工通过）。
- 目标会员账号存在且 `mid` 可枚举（注册号连续）。

## 利用步骤

1. 前台进入会员中心「忘记密码」→「通过安全问题取回」，输入目标用户名。
2. 抓取 `dopost=safequestion` 请求，提交 `id=<目标mid>&userid=<用户名>&safequestion=00&safeanswer=0`（验证码按页面填写）。
3. 响应中的 JS 跳转给出 `resetpassword.php?dopost=getpasswd&id=<mid>&key=<randval>`。
4. 访问该链接，设置新密码；用新密码登录目标会员账号。
5. 若 safeanswer 不能为空，可尝试 `0`、`00` 等与空值松散相等的输入。

## PoC

```http
POST /member/resetpassword.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

dopost=safequestion&id=1&userid=admin&safequestion=00&safeanswer=0&vdcode=<验证码>
```

```text
# 响应跳转：
/member/resetpassword.php?dopost=getpasswd&id=1&key=<8位临时密码>
```

## 变体与关联

- 变体：`safequestion` 相同思路可换 `000`、`0.0`；`safeanswer` 若提交非空而不等时，可找库中空值相等条件。
- 关联：PHP 松散比较通用卡（token 0e 绕过）；其他 CMS 的密保/安全问题弱类型绕过属同类。
- 边界：账号已设置密保则需知道答案；member 口令与 /dede 后台管理员口令分离，重置后不能直接进管理后台；若应用改为 `===` 或强制密保则失效。

## 检测与防御

- 检测：短时间大量 `dopost=safequestion` 失败/成功请求、`safequestion=00` 等异常值；重置成功后异地登录。
- 防御：密保比较改用 `===` 并先判断是否设置密保；未设置密保时不允许走密保找回；重置 token 一次性、短时效、绑定会话；找回接口限速与人机校验。
