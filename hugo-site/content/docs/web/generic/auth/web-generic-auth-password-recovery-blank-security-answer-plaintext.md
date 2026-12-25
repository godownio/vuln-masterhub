---
id: web-generic-auth-password-recovery-blank-security-answer-plaintext
title: 找回密码密保校验参数置空绕过并明文回显原密码：只知用户名即可拿到管理员口令
type: scenario
domain: web
path: web/generic/auth
technique: password-recovery-empty-security-answer-plaintext-echo
tags:
- web
- auth
- password-recovery
- business-logic
- security-question
- plaintext-password
- account-takeover
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V883
  verified_at: '2026-11-17T02:05:39+08:00'
  notes: 已对照原文与图37-40核对：SiteServer forgetPassword.aspx 输入 admin 进入密保页，Burp 拦截密保提交包置空后 Forward，返回“您好，admin 您的密码是：admin5566，请牢记。”与原文一致；卡内说明了对具体字段的多种尝试边界。未验证点：未复跑；原文未给受影响版本（页面 3.6.4 为目标环境），未设 versions；frontmatter 无 sources/source_url。
url: /docs/web/generic/auth/web-generic-auth-password-recovery-blank-security-answer-plaintext/
draft: false
kb_aliases:
- 密保问题抓包置空
- 找回密码置空绕过
- 密保答案空值校验缺陷
- 密码找回明文回显
- SiteServer forgetPassword
- 只知用户名获取密码
---

## 一句话结论

找回密码流程在提交密保问题时，如果把答案（或问题/校验标志）参数抓包置空、删除后再放行，服务端会把空值当作校验通过，并在结果页直接把账号原密码明文显示出来；攻击者只需知道管理员用户名即可拿到后台口令。

## 原理

- 正常的密保找回应满足：用户提交的答案与服务端保存的答案严格比对，只有匹配才进入「展示/重置密码」步骤，且密码应以不可逆方式重置或发送到已绑定联系方式，而不是回显。
- 本案的服务端校验存在空值旁路：校验逻辑对空字符串/缺失参数没有做「必须非空且必须匹配」的强制判断，空答案被当作不检查或校验成功；同时结果步骤直接读取账号密码字段并渲染到页面（明文存储或可逆加密），于是响应中出现「您的密码是：xxxx」。
- 这类缺陷常见于 `if (answer != null && !answer.equals(stored)) fail;` 一类判断：把 `answer` 置空后条件短路，直接走到成功分支；也可能出在 `isCheck`/`step` 等客户端提交的状态字段上。
- 本案目标为 SiteServer CMS 的找回密码页（forgetPassword.aspx）：输入用户名 admin → 下一步进入密保问题页（页面显示密保问题）→ Burp 拦截提交请求，将密保相关字段置空 → Forward → 页面返回「您好，admin 您的密码是：admin5566，请牢记。」

## 触发条件

- 找回密码流程使用密保问题作为验证方式，且校验在服务端但缺少非空/匹配强制判断。
- 结果页会回显原密码（明文或可逆加密后解密），而不是仅允许重置。
- 攻击者知道目标用户名（后台路径、登录报错、默认 admin 等均可枚举）。
- 密保提交请求中的字段名可通过抓包观察；置空对象可能是答案字段，也可能是问题 ID、校验标志等，需要逐个测试。

## 利用步骤

1. 打开目标找回密码入口，输入受害者用户名（如 admin），提交进入密保问题步骤。
2. 打开 Burp 拦截，填写任意密保答案并提交，捕获密保校验请求。
3. 把答案参数置为空字符串（或直接删除该参数）；若无效再尝试把问题 ID、校验标志、步骤字段置空/删除。
4. Forward 放行，观察响应：若页面直接显示「您的密码是：...」，即完成账号接管；若跳转到改密页，则说明该空值旁路可重置密码，同样可利用。
5. 用得到的密码登录后台，继续后台功能利用（如模板导入 GetShell）。

## PoC

无独立脚本，最小手工流程如下：

```text
1) GET  /siteserver/forgetPassword.aspx
2) 输入用户名 admin → 下一步
3) Burp 拦截密保校验请求：
   POST /siteserver/forgetPassword.aspx
   ...
   <密保答案字段>=            ← 置空
4) Forward → 响应页面出现：您的密码是：<明文密码>
```

字段名以目标实际请求为准；若置空答案无效，依次测试删除答案字段、置空问题 ID/校验标志/step。

## 变体与关联

- 变体：把校验响应包中的 `success=false` 改为 `true`、或把步骤字段改成最后一步，也能跳过密保；本质都是服务端信任客户端提交的校验状态。
- 变体：部分系统在密保校验前就把用户 ID 写入 Session，第二步只凭 Session 改密，可绕过密保直接重置。
- 关联：[[web-generic-auth-password-reset-auth-method-unavailable-reset-question-bypass]]（重绑密保问题后直达改密，属不同机制：本卡为提交空答案绕过校验并回显原密码）。
- 关联：[[web-generic-auth-weak-security-question-reset]]（密保答案可猜解；本卡无需猜答案）。

## 检测与防御

- 修复：服务端对答案做非空、类型、长度校验后再比对；空值/缺失一律失败；校验结果只保存在服务端会话，不信任客户端提交的步骤或标志。
- 加固：密码找回只允许重置，不得回显或发送原密码；密码以强哈希存储；对找回流程加频率限制、验证码与风险通知。
- 检测：监控同一账号短时间内「密保校验请求参数为空 + 成功响应」；监控找回接口返回内容中出现「您的密码是」等敏感文案；对管理员账号的找回操作强制二次验证。
