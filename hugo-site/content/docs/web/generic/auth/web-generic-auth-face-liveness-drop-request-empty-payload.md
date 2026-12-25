---
id: web-generic-auth-face-liveness-drop-request-empty-payload
title: App 人脸登录绕过：丢弃活体检测请求让客户端误判通过，再将认证请求中 image_best 等人脸字段置空提交完成登录
type: scenario
domain: web
path: web/generic/auth
technique: face-liveness-drop-request-empty-face-payload
tags:
- auth
- auth-bypass
- biometric
- face-recognition
- liveness
- response-tampering
- mobile-app
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V985
  verified_at: '2026-11-21T01:04:50+08:00'
  notes: 已对照原文核对：原文先用自己的脸检测并Drop活体请求，客户端显示前端检测成功/后端防hack攻击成功（截图29），点击确定后拦截大包将人脸字段置空发送（截图31可见image_best空串及opt_certnum等字段），最终成功登录（截图33欢迎页）；卡片手法与原文一致。与证件照换背景类活体对抗卡(web-generic-auth-face-liveness-background-replace-base64)手法完全不同（流程/校验缺失 vs 图像对抗），判独立保留；文章未给App版本，affected_versions为空；未在真实目标复测。
url: /docs/web/generic/auth/web-generic-auth-face-liveness-drop-request-empty-payload/
draft: false
kb_aliases:
- 人脸识别绕过
- 活体检测绕过
- 丢弃活体请求
- 空人脸数据通过认证
- App 人脸登录绕过
---

## 一句话结论

App 人脸登录分两次请求：先发活体检测请求、再发携带人脸数据的大包。攻击者用 Burp 直接丢弃手机发往服务器的第一个（活体）请求——客户端没收到失败结果便显示“前端检测成功/后端防hack攻击成功”；点击确定后拦截第二个含人脸数据的大包，把 `image_best` 等人脸字段替换为空串再发送，服务端未校验人脸数据完整性仍放行，最终成功登录。

## 原理

- **活体结果没有服务端强制校验**：正常流程应由服务端保存“本次会话活体通过 + 人脸比对通过”的一次性结果，最终登录时校验该结果。本案例中客户端在活体请求发出后仅依据“是否收到失败响应”推进 UI：把请求丢弃后，客户端收不到失败结果（或把本地计时/默认状态当成功），即展示“前端检测成功/后端防hack攻击成功”——这段文案是客户端 UI，不代表服务端确认过活体。
- **第二阶段服务端不校验人脸数据**：点击确定后 App 再发一个包含人脸相关字段的大包（`image_best`、`image_idcard`、`finger_print` 等）。攻击者把这些字段置空后服务端仍接受，说明后端没有校验人脸图像是否存在、是否与账号对应、是否通过活体，认证结论实际由客户端流程状态驱动。
- **为什么能完成登录**：文章在空数据提交后最终成功登录业务系统（可见“尊敬的 Qwe123@@@，欢迎您！”与工作证页面），证明人脸认证未构成实际服务端门槛；整条链实际依赖前置账号/绑定步骤，活体只是可绕过的客户端环节。
- **与图像伪造类活体的区别**：本手法不需要构造/替换人脸图片，也不需要目标照片，属于“流程与校验缺失”型绕过；如果目标服务端真正做 1:1 比对并要求有效图像，空数据或丢包会直接失败。

## 触发条件

- 人脸认证由客户端发起独立请求，活体结果与最终认证结果由客户端串联/展示。
- 攻击者可对 App 流量做中间人（Burp/代理，需处理证书绑定）并丢弃、修改请求。
- 服务端不校验活体凭证（无一次性 nonce/服务端状态），且最终认证接口接受空/缺失的人脸数据字段，或不对其做人脸比对。
- 已通过前置登录/绑定步骤，处于授权测试范围内。

## 利用步骤

1. 走完前置登录与 IMEI 绑定步骤，进入人脸认证/活体检测页面。
2. 开始检测（可用自己的脸），在 Burp 中抓取手机发往服务器的活体检测请求。
3. 直接 Drop 该请求，客户端会提示“前端检测成功/后端防hack攻击成功”并出现“确定”。
4. 点击确定，抓取随后发出的含人脸数据的大包（`image_best`、`image_idcard` 等字段）。
5. 将其中的人脸数据字段替换为空串（保留其它身份字段），发送。
6. 观察是否进入已登录状态；若返回“人脸数据缺失/认证失败”，说明服务端有校验，此手法不成立。
7. 成功后访问业务功能验证会话有效，记录请求/响应与登录后页面作为证据。

## PoC

第二阶段请求中把人脸字段置空：

```json
{"staffId":"<staffId>","areaId":"916","channel_nbr":"916","image_best":"","busi_type":"","opt_name":"","coNbr":"","cust_id":"","party_name":"","gender":"","nation":"","born_day":"","cert_address":"","cert_number":"","cert_org":"","eff_date":"","exp_date":"","finger_print":"","image_idcard":""}
```

说明：原文在 App 中把该大包内的人脸数据替换为空后发送即通过；前置步骤（活体请求）直接 Drop。字段名与结构按原文截图，目标路径与参数已打码；未在真实目标执行。

## 变体与关联

- **图像伪造类变体**：若服务端确实做人脸比对，可改用证件照换背景/屏幕翻拍等对抗活体模型的方式，关联 `[[web-generic-auth-face-liveness-background-replace-base64]]`；若人脸照片更新接口有 IDOR，可先换绑照片再过 1:1，关联 `[[web-generic-auth-face-photo-update-body-id-idor]]`。
- **流程变体**：不 Drop 活体请求而伪造成功响应；或在客户端 Hook 活体/人脸 SDK 的返回结果；最终都指向同一根因——服务端未把活体/人脸结果服务端化。
- **关联卡**：前置账号认证见 `[[web-generic-sqli-oracle-union-login-forge-row-type-mapped-password-probe]]`，中间绑定步骤见 `[[web-generic-auth-login-resultcode-response-tamper-imei-binding]]`。

## 检测与防御

- **修复**：活体检测与 1:1 比对全部在服务端完成并保存一次性、与账号/会话绑定、短时效的认证结果；最终登录/敏感操作校验该结果，客户端只展示。
- **数据校验**：认证接口强制要求有效人脸图像（非空、可解码、与账号照片比对通过），拒绝缺失/空字段；活体请求与结果用服务端 nonce 绑定，禁止重放/跳过。
- **检测**：活体请求缺失但人脸认证请求继续到达服务端（同一账号/设备出现“无活体记录却有认证请求”）；认证请求中人脸字段为空或图像不可解码；活体通过率异常与请求序列异常。
- **加固**：设备证明与风控评分、必要时人工复核；对敏感登录区分“无活体记录”的会话直接拒绝。
