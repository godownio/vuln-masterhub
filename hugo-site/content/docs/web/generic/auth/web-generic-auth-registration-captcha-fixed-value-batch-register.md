---
id: web-generic-auth-registration-captcha-fixed-value-batch-register
title: 注册验证码形同虚设：固定 yzm 值与客户端校验标记 yzm2=yes 可重复提交，只改 username 即批量注册账号
type: scenario
domain: web
path: web/generic/auth
technique: registration-captcha-fixed-value-batch-register
tags:
- web
- auth
- registration
- captcha
- business-logic
- batch-registration
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:23:08+08:00'
  notes: 已对照原文与截图核对：注册请求 yzm=35&yzm2=yes 固定不变、仅改 username 连续注册 test2/test3/test4 成功并跳转登录页，username2/password2/phone2/email2 等客户端标记字段与原文一致；演示环境无版本信息，已 clear
url: /docs/web/generic/auth/web-generic-auth-registration-captcha-fixed-value-batch-register/
draft: false
kb_aliases:
- 批量注册
- 注册验证码无效
- yzm2=yes
- 固定验证码注册
- 注册无频率限制
---

## 一句话结论

注册表单把验证码答案 `yzm` 与一组客户端校验标记（`username2=yes`、`yzm2=yes` 等）一起提交，服务端没有把验证码与会话/一次性使用绑定，也没有注册频率限制；攻击者固定 `yzm`（如 `35`）与 `yzm2=yes`，每次只改 `username` 重放注册请求，即可持续批量注册账号。

## 原理

- **验证码结果由客户端字段携带**：注册请求体同时包含 `yzm=<答案>` 和 `yzm2=yes`，以及 `username2=yes`、`password2=yes`、`phone2=yes`、`email2=yes` 等成对的“客户端校验通过”标记。服务端若直接信任这些 `*2=yes` 字段，或根本不比对 `yzm` 与 session 中的验证码，验证码就只是前端交互。
- **可重复使用**：演示中同一 `yzm=35`、`yzm2=yes` 在多次注册请求中保持不变仍然成功；说明验证码既没有一次性作废，也没有与会话绑定。
- **只校验用户名唯一性**：服务端对已存在用户名会拒绝（见关联的检测接口卡），但只改 `username` 为新的值即可通过；phone/email 的 `*2=yes` 客户端标记同样被接受，未做短信/邮件真实性验证。
- **无频率限制**：连续提交多个用户名均返回成功并跳转登录页，没有验证码刷新、IP 限速或人工审核，因此可以脚本化批量注册。
- **为什么成立**：注册是公开写入口，服务端把“验证码是否通过”“字段格式是否合法”的判断交给了客户端提交的布尔字段；攻击者不执行前端 JS、直接构造请求即可绕过全部前端约束。

## 触发条件

- 注册接口把验证码答案/校验结果作为普通请求参数（如 `yzm`/`yzm2`）提交，服务端不校验或信任客户端结果。
- 注册无 IP/设备频率限制、无短信或邮箱验证码、无人工审核。
- 用户名唯一性检查是唯一服务端约束（且可被新用户名绕过）。
- 攻击者可访问注册接口并用脚本/代理重放。

## 利用步骤

1. 正常填写注册表单并抓包，记录全部字段（`usersf`、`username`、`username2`、`password`、`password2`、`PwdConfirm`、`PwdConfirm2`、`escomane`、`comane2`、`phone`、`phone2`、`email`、`email2`、`yzm`、`yzm2`、`Submit` 等）。
2. 保持 `yzm`、`yzm2=yes` 及其它 `*2=yes` 标记不变，只修改 `username` 为新的值，重放请求。
3. 观察响应是否再次跳转登录页/返回注册成功；连续更换用户名验证可重复性。
4. 用脚本或 Burp Intruder 以用户名字典批量提交，统计成功响应，得到大量可用账号。

## PoC

```http
POST /reg/userregpost.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

usersf=%E5%85%AC%E5%8F%B8&username=test2&username2=yes&password=123456&password2=yes&PwdConfirm=123456&PwdConfirm2=yes&escomane=test&comane2=yes&phone=18777777777&phone2=yes&email=11%40163.com&email2=yes&yzm=35&yzm2=yes&Submit=%E6%B3%A8%E5%86%8C
```

```text
# 下一请求仅改 username=test3（yzm=35、yzm2=yes 保持不变）仍成功
# 再改 username=test4 仍成功，响应跳转 /user/login.php?username=<新用户名>
```

说明：原文在演示环境连续注册 test2/test3/test4 均成功，截图显示同一 `yzm=35`、`yzm2=yes` 重复使用；本 worker 未复跑。

## 变体与关联

- 变体：客户端校验标记可能叫 `username2`/`phone2`/`email2` 或 `passed_captcha=true`；只要服务端信任这些字段，均可直接伪造。
- 变体：即使验证码答案字段被删除，若服务端只在“存在该字段时”校验，删除 `yzm` 也可能绕过。
- 关联：[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]（后端不校验验证码字段的通用模式，本卡为注册接口的批量注册实例）；[[web-generic-auth-captcha-two-step-client-state-parameter-bypass]]（信任客户端 step/passed_captcha 的同类缺陷）；[[web-generic-auth-registration-username-check-endpoint-enumeration]]（同一注册流程的用户名检测接口可枚举已有账号）。
- 边界：服务端把验证码答案存 session 并一次性校验、要求短信/邮箱验证码、或对注册做频率限制/人工审核时失效。

## 检测与防御

- 检测：注册请求中验证码值长期固定、出现 `yzm2`/`passed_captcha` 等客户端校验字段；同一 IP/设备短时间大量注册；新账号手机号/邮箱重复或明显伪造。
- 防御：验证码在服务端生成、服务端比对，答案存 session 且一次性销毁；不要接受客户端提交的“校验通过”布尔字段；注册接口增加频率限制、短信/邮箱验证与风险控制；对批量注册账号做清理与审计。
