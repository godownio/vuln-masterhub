---
id: cloud-cloud-iam-sqs-queue-policy-anonymous-receive-message
title: SQS 队列策略对 Principal:* 开放 ReceiveMessage：匿名接收消息读取队列中的敏感数据
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: sqs-queue-policy-anonymous-receive-message
tags:
- cloud
- aws
- sqs
- iam
- queue-policy
- anonymous-access
- information-disclosure
- message-queue
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:32:58+08:00'
  notes: 已对照原文与图片核对：策略 Principal 星号开放 SQS ReceiveMessage，任意主体可接收消息读出敏感内容，与原文实测一致；未复测。
url: /docs/cloud/cloud-iam/cloud-cloud-iam-sqs-queue-policy-anonymous-receive-message/
draft: false
kb_aliases:
- SQS 未授权读取
- 公共 SQS 队列
- sqs receive-message 匿名
- 队列策略 Principal 星号
- SQS 消息泄露
---

## 一句话结论

当 SQS 队列的资源策略把 `Principal` 设为 `"*"` 并授予 `sqs:ReceiveMessage` 时，任何主体（包括匿名未签名请求）都可以通过队列 URL 直接接收消息，读出队列中的敏感内容（如带签名的对象 URL、业务数据、令牌）；接收消息不会删除消息，属于被动的数据窃取。

## 原理

- SQS 是托管消息队列，访问控制由队列资源策略（queue policy）与调用者身份策略共同决定；资源策略中的 `Principal: "*"` 等价于"所有人"，包括无法提供 AWS 身份信息的匿名请求。
- `sqs:ReceiveMessage` 允许从队列取消息；SQS 按"可见性超时"机制工作——接收后消息在一段时间内对其他消费者不可见，但不会被删除，因此攻击者接收不影响消息的最终处理，只是多了一个未授权消费者。
- 队列 URL 格式固定为 `https://sqs.<region>.amazonaws.com/<account-id>/<queue-name>`；策略中的 `Resource` ARN（`arn:aws:sqs:<region>:<account-id>:<queue-name>`）已包含构造 URL 所需的全部字段，不需要 `GetQueueUrl` 权限。
- 消息体常见为 JSON，内含回调 URL、S3 对象地址、令牌、用户数据等；一次 `ReceiveMessage` 最多返回 10 条，可重复轮询。
- 根因是跨账号/跨服务集成时图省事把队列开成公共，或从示例策略复制 `Principal: "*"` 后未收窄。

## 触发条件

- 队列策略含 `Principal: "*"`（或 `"AWS": "*"` 加较宽的 Action 集）且授予 `sqs:ReceiveMessage`；
- 攻击者能获知队列 ARN/URL（前端 JS、接口响应、公开配置、报错信息或命名枚举）；
- 队列中有待处理或积压的敏感消息。

## 利用步骤

1. 从应用代码/网络请求/策略配置中获取队列 ARN 或 URL。
2. 用任意 AWS 身份签名调用，或匿名 `--no-sign-request` 直接接收消息（`Principal: "*"` 时匿名同样通过）。
3. 解析返回 JSON 的 `Messages[].Body`，追踪其中的 URL/对象地址/凭据。
4. 需要更多消息时重复接收（受可见性超时影响），不要删除或清空消息以免影响业务。

## PoC

```bash
# URL 可由策略中的 ARN 直接构造：arn:aws:sqs:<region>:<account-id>:<queue-name>
aws sqs receive-message \
  --queue-url https://sqs.us-east-1.amazonaws.com/<account-id>/<queue-name> \
  --max-number-of-messages 10 --no-sign-request
```

（若目标策略只允许已认证主体，则需要任意一个 AWS 账号的凭证进行签名。）

## 变体与关联

- 变体：策略仅授予 `sqs:SendMessage` 时，可向队列注入伪造消息影响下游消费者（消息注入/欺骗），与本卡的读取方向相反。
- 变体：`GetQueueUrl` 未被授权时，用 `Resource` ARN 拆出账号、区域与队列名手工拼 URL。
- 关联：[[cloud-cloud-iam-sns-subscribe-endpoint-wildcard-path-bypass]]（同属消息服务资源策略缺陷）、[[cloud-serverless-sqs-lambda-second-order-sqli]]（SQS 消息作为下游注入入口的利用）。

## 检测与防御

- 防御：队列策略只允许明确的 IAM 角色/账号，禁止 `Principal: "*"`；用 `aws:SourceArn`/`aws:SourceAccount` 条件限定调用方；敏感队列单独账号隔离。
- 检测：审计队列策略（SetQueueAttributes）中含 `*` 的 ReceiveMessage 授权；开启 CloudTrail SQS 数据事件（若支持）或 CloudWatch `NumberOfMessagesReceived` 异常；关注从未知账号/IP 的 ReceiveMessage。
- 响应：收窄队列策略、轮换消息中出现过的令牌/URL、检查消息是否被未授权消费。
