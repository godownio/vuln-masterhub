---
id: cloud-cloud-iam-s3-forallvalues-principalarn-absent-vacuous-list-bypass
title: S3 桶策略用 ForAllValues:StringLike 限定 aws:PrincipalArn：匿名请求条件键缺失真空为真，绕过 ListBucket 限制
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: s3-policy-forallvalues-principalarn-absent-vacuous-true
tags:
- cloud
- aws
- s3
- iam
- bucket-policy
- condition-bypass
- anonymous-access
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:33:03+08:00'
  notes: 已对照原文核对：ListBucket 的 ForAllValues:StringLike 作用于 aws:PrincipalArn，匿名请求缺键真空为真，未签名列举成功，与原文实测一致；未复测。
url: /docs/cloud/cloud-iam/cloud-cloud-iam-s3-forallvalues-principalarn-absent-vacuous-list-bypass/
draft: false
kb_aliases:
- ForAllValues 条件绕过
- aws:PrincipalArn 条件
- 匿名 ListBucket 绕过
- IAM 条件集合运算符
- PrincipalArn missing key
---

## 一句话结论

当 S3 桶策略用 `ForAllValues:StringLike: {"aws:PrincipalArn": "<管理员ARN>"}` 来限制 `s3:ListBucket` 仅管理员可用时，匿名未签名请求的上下文中不存在 `aws:PrincipalArn` 键，而 `ForAllValues` 集合运算符在"请求无该键值"时按语义返回 true（真空满足），于是匿名请求反而通过了条件，可列出桶内对象；配合公开的 `s3:GetObject` 即可枚举并下载敏感文件。

## 原理

- IAM 条件中的 `ForAllValues:<运算符>` 用于多值请求键：要求请求上下文里该键的每个值都匹配策略值；AWS 明确定义，当请求上下文中**不存在**该键时条件返回 true（空集合上的全称命题为真）。
- 策略作者的意图是"只有 `arn:aws:iam::<account>:user/admin` 能 ListBucket"，但选用 `ForAllValues` 本身就是误用——`aws:PrincipalArn` 在正常情况下是单值键，应使用 `ArnLike`/`StringEquals`。
- 匿名请求（`--no-sign-request`）没有身份，自然没有 `aws:PrincipalArn`；`ForAllValues:StringLike` 因此真空为真。同一 Condition 块中的 `StringLike: {"s3:prefix": "files/*"}` 仍按前缀匹配，匿名列举顺利放行。
- 对照：若换成单值运算符 `StringLike`/`ArnLike`，键缺失时条件为 false，限制才符合直觉；或者加 `"Null": {"aws:PrincipalArn": "false"}` 强制该键必须存在，可封死匿名路径。
- 该策略通常与 `Principal: "*"` 的 `s3:GetObject` 共存（本意是对象公开可读但列表仅管理员），因此一旦绕过列表限制，对象名即暴露，读取随之完成。

## 触发条件

- 桶策略中 `s3:ListBucket` 的 Allow 语句带 `ForAllValues:StringLike`（或 `ForAllValues:StringEquals`）作用于 `aws:PrincipalArn` 等单值键；
- 攻击者可发起匿名/未签名请求；
- 桶内对象的 `GetObject` 对匿名开放，或攻击者另有对象读取途径。

## 利用步骤

1. 获取桶策略内容（配置泄露、公开文档或测试环境），确认 ListBucket 条件写法。
2. 使用 `--no-sign-request` 发送未签名请求列举目标前缀：`aws s3 ls s3://<bucket>/files/ --no-sign-request`。
3. 解析返回的对象键；对目标对象执行匿名下载或直接 URL 访问。
4. 与带签名请求对比验证：带签名时 `aws:PrincipalArn` 为攻击者身份，条件不匹配而失败；匿名请求成功，可确认是该语义缺陷。

## PoC

```bash
# 匿名请求：aws:PrincipalArn 缺失 → ForAllValues 真空为真 → ListBucket 通过
aws s3 ls s3://<bucket>/files/ --no-sign-request

# 列出的对象若 GetObject 公开，可直接下载
aws s3 cp s3://<bucket>/files/<object> /tmp --no-sign-request
```

## 变体与关联

- 变体：`ForAllValues` 作用于 `aws:SourceIp`、`aws:PrincipalTag/*` 等其他键时同样存在"缺失即通过"的语义；若攻击者能控制多值键的部分值，还可能构造"部分匹配"绕过。
- 变体：若对象不公开但存在其他读取通道（预签名 URL 泄露、应用代理），ListBucket 泄露的键名可与其组合。
- 关联：[[cloud-cloud-iam-sns-subscribe-endpoint-wildcard-path-bypass]]（同属 IAM Condition 语义误用）、[[cloud-object-storage-bucket-acl-misconfig]]（桶级公共读配置）。

## 检测与防御

- 防御：单值键限制使用 `ArnLike`/`ArnEquals`/`StringEquals`，不要用 `ForAllValues`；需要键必须存在时加 `"Null": {"aws:PrincipalArn": "false"}`；避免在同一 Allow 语句里混用 `Principal: "*"` 与按身份条件授权，拆分语句并显式 Deny 匿名。
- 检测：静态扫描桶策略/身份策略中 `ForAllValues` 与单值键（`aws:PrincipalArn`、`aws:userid`、单值场景的 `aws:SourceIp`）的组合；S3 访问日志中的匿名 ListObjects 与后续批量 GetObject。
- 响应：修正条件运算符或加 Null 守卫，收回公共 GetObject，评估已泄露对象范围。
