---
id: web-generic-auth-registration-username-check-endpoint-enumeration
title: 注册用户名检测接口枚举已注册用户：checkusername 对存在/可用返回不同 HTML 与长度，Burp Intruder 批量判定
type: scenario
domain: web
path: web/generic/auth
technique: registration-username-check-endpoint-enumeration
tags:
- web
- auth
- enumeration
- registration
- username
- business-logic
- ajax
- information-disclosure
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:23:13+08:00'
  notes: 已对照原文与截图核对：GET /reg/userregcheck.php?action=checkusername&id= 请求、已存在提示该用户名已存在并置 no、可用返回 dui2.png 对勾并置 yes、Burp Intruder 响应长度 632/650/662 区分均与截图一致；演示环境无版本信息，已 clear
url: /docs/web/generic/auth/web-generic-auth-registration-username-check-endpoint-enumeration/
draft: false
kb_aliases:
- 注册用户探测
- checkusername 枚举
- 用户名存在检测
- 批量猜解注册用户
- 注册接口用户名枚举
---

## 一句话结论

注册页的用户名可用性检测接口（如 `GET /reg/userregcheck.php?action=checkusername&id=<name>`）对“已存在”和“可用”返回不同的 HTML/JS 内容与响应长度（已存在提示“该用户名已存在！请更换一个！”并置 `username2='no'`，可用则返回对勾图片并置 `'yes'`），且没有频率限制；攻击者用 Burp Intruder 或脚本遍历用户名字典即可批量枚举站点已注册用户。

## 原理

- **检测接口是独立的存在性 oracle**：注册页为了让用户即时知道用户名是否可用，调用独立接口做检查。接口只根据数据库里是否已有该用户名返回不同内容，本质上就是“账号是否存在”的查询接口。
- **响应可区分**：演示中已存在用户名返回 `<span class='boxuserreg'>该用户名已存在！请更换一个！</span>` 且脚本置 `window.document.userreg.username2.value='no'`；可用用户名返回 `<img src=/image/dui2.png>` 且置 `'yes'`。不同分支的响应长度也不同（Burp Intruder 结果中 632/650/662 等），无需解析语义即可按长度/关键字筛选。
- **无认证与限速**：检测接口不要求登录、不要求验证码，也不限制请求频率；`X-Requested-With: XMLHttpRequest` 只是前端 AJAX 习惯，服务端未据此做任何校验。
- **为什么有危害**：枚举出的有效用户名（演示中包括 test/test2/test3/test4/admin/admin1 等）可用于撞库、密码爆破、社工与后续越权/密码重置攻击；账号列表本身也是敏感信息。

## 触发条件

- 注册页调用独立的用户名检测接口，响应内容/状态/长度随用户名是否存在而变化。
- 接口无需登录、无验证码、无频率限制。
- 攻击者可访问该接口并准备用户名字典。

## 利用步骤

1. 在注册页输入用户名，抓取检测请求（演示为 `GET /reg/userregcheck.php?action=checkusername&id=te`，带 `X-Requested-With: XMLHttpRequest`）。
2. 发送到 Burp Intruder，把 `id` 设为 payload 位置，加载用户名字典（常见姓名、admin、test、数字后缀等）。
3. 按响应长度、状态码或关键字（“已存在”/`value='no'`/对勾图片）筛选出已注册用户名。
4. 对枚举结果做进一步利用：定向密码爆破、社工、密码重置流程探测等。

## PoC

```http
GET /reg/userregcheck.php?action=checkusername&id=test3 HTTP/1.1
Host: target
X-Requested-With: XMLHttpRequest

# 已存在响应（节选）：
# <span class='boxuserreg'>该用户名已存在！请更换一个！</span>
# <script>window.document.userreg.username2.value='no';</script>

GET /reg/userregcheck.php?action=checkusername&id=admin1 HTTP/1.1
Host: target
X-Requested-With: XMLHttpRequest

# 可用响应（节选）：
# <img src=/image/dui2.png>
# <script>window.document.userreg.username2.value='yes';</script>
```

说明：原文用 Burp Intruder 对用户名列表批量请求，按响应长度（632/650/662）区分已存在/可用/非法格式，并枚举出 test、test2、test3、test4、admin、admin1、admin2 等账号；本 worker 未复跑。

## 变体与关联

- 变体：接口可能为 POST、返回 JSON `{"exists":true}` 或布尔值；也可能通过注册提交后的错误文案（“用户名已存在”）枚举。
- 变体：检测接口可能同时校验格式，需先按长度/字符集过滤掉非法用户名（演示中 4-15 位字母数字）。
- 关联：[[web-generic-auth-error-message-username-enumeration]]（登录错误文案枚举）；[[web-generic-auth-username-enumeration-timing-lockout]]（时间/锁定状态枚举）；[[web-generic-auth-captcha-ocr-username-enum-bruteforce]]（枚举后配合验证码 OCR 爆破）；[[web-generic-auth-registration-captcha-fixed-value-batch-register]]（同注册流程的批量注册）。
- 边界：接口对不存在/已存在返回统一响应、增加验证码/频率限制、或仅在注册提交时校验且统一错误文案时失效。

## 检测与防御

- 检测：同一 IP/会话高频调用用户名检测接口；请求用户名呈现字典遍历特征；检测接口响应长度分布集中在两类。
- 防御：注册检测与注册提交使用统一模糊文案（不直接暴露“已存在”），或改为提交后异步邮件确认；对检测接口加验证码、频率限制与行为风控；返回固定长度/统一状态码，避免长度侧信道。
- 加固：注册流程整体限速与监控，异常批量检测触发封禁；对已枚举账号提示用户启用强口令/二次认证。
