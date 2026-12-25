---
id: web-generic-auth-security-question-osint-public-biography-reset
title: 密保问题答案来自目标公开生平资料：从维基百科等 OSINT 收集母姓、母校、爱好等答案通过账户找回
type: scenario
domain: web
path: web/generic/auth
technique: security-question-osint-public-biography-account-recovery
tags:
- web
- auth
- security-question
- password-reset
- osint
- account-takeover
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T10:54:32+08:00'
  notes: 已对照原文全文与 17 张截图核对：Account Recovery 表单的 6 个问题与截图答案（Stoney / St. Michael's / science / marathon / 1 / 两个复选框）、结合维基百科条目作答的思路均与原文/截图一致；PoC 为纯表单示例（无攻击代码）。原文未给受影响版本区间，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/来源 URL/文章 ID；未在本机复跑。
url: /docs/web/generic/auth/web-generic-auth-security-question-osint-public-biography-reset/
draft: false
kb_aliases:
- 安全问题 OSINT
- 密保问题维基百科
- account recovery security questions
- 公开资料答密保
- 密保问答 OSINT
---

## 一句话结论

账户找回（Account Recovery）用一组围绕某个人物设计的「安全问题」（母亲婚前姓、第一所就读学校、最爱的小学学科、最爱的奥运项目、简单算术 2+2-3=?、是否闰年等）来验证身份时，只要这些事实存在于目标的公开传记（如维基百科条目）里，攻击者不用任何技术手段，按公开资料逐题填写即可通过验证并接管账户。

## 原理

- **安全问题=知识因素，不是秘密因素**：这类问题考察的是「知道某个事实」而不是「持有某个秘密」；对公众人物或资料被公开的人，答案天然可从公开渠道获得。
- **题目与公开传记一一对应**：原文的找回页面（Account Recovery for Alan Turing）问题为 Mother's Maiden Name（Stoney）、First School Attended（St. Michael's）、Favorite Primary School Subject（science）、Favorite Olympic Event（marathon）、算术 2+2-3=?（1）、复选框 Is it a leap year? 等；这些答案都能在维基百科 Alan Turing 条目中查到（原文明确提示结合该条目作答）。
- **找回流程放行**：答案提交正确后即通过验证（截图直接返回结果/flag），说明该流程没有额外的二次验证或行为校验；若真实系统在此之后允许重设口令，就等价于账户接管。
- **为什么成立**：密保问题对「公开信息多」的人失去区分度；且出题者常用可公开查证的生平事实（出生姓名、学校、喜好、简单算术）当答案，等于把凭据写在了百科上。

## 触发条件

- 目标应用的账户找回/验证使用自定义的密保问题。
- 问题围绕某个人的生平或公开事实（可通过维基百科、社交媒体、官网等查到）。
- 找回流程没有尝试次数限制、额外 OTP 或人工审核。

## 利用步骤

1. 找到目标账户的找回入口（Account Recovery / Forgot Password），记录被展示的安全问题列表。
2. 搜索目标的公开资料（维基百科条目等），逐题取答案：母亲婚前姓、母校、喜欢的学科/运动、算术题、常识判断题。
3. 填入答案并提交，通过验证。
4. 通过后按流程重设口令/进入账户（原题在验证通过后直接给出最终结果）。

## PoC

无 PoC（纯网页表单问答，无攻击代码）。原文答案示例（均来自维基百科条目）：

```text
Mother's Maiden Name:              Stoney        （其母婚前姓）
First School Attended:             St. Michael's
Favorite Primary School Subject:   science
Favorite Olympic Event:            marathon
2 + 2 - 3 = ?                      1
[x] Is it a leap year?
[x] I agree Security Questions are Bad
```

## 变体与关联

- 同类密保弱设计：[[web-generic-auth-weak-security-question-reset]]（答案可为学号/幸运数字等低熵值，且无次数限制）、[[web-generic-auth-password-recovery-answer-md5-hash-login]]、[[web-generic-auth-password-recovery-blank-security-answer-plaintext]]。
- 变体：答案也可从社交媒体、公司官网团队页、旧简历、数据泄露库中收集；若数量有限且无锁定，还可直接枚举/猜测。
- 边界：找回流程只接受一次性 OTP/邮件链接、问题答案不可公开查证、或设有尝试次数限制时，该手法不成立。

## 检测与防御

- 不要用可从公开资料查证的事实（姓名、学校、喜好、生日等）作为找回凭据；改用一次性邮件/短信验证码、时间型 OTP 或硬件密钥。
- 对找回流程做尝试次数限制、风控与告警；高价值操作要求人工核验（KYC）或多因素。
- 检测：找回接口短时间多次错误提交、成功提交来自异常 IP/地理位置。
