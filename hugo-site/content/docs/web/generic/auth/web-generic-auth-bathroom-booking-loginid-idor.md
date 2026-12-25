---
id: web-generic-auth-bathroom-booking-loginid-idor
title: 预约系统信任客户端 loginid：改相邻自增 ID 即替他人预约（水平越权）
type: scenario
domain: web
path: web/generic/auth
technique: client-loginid-booking-idor
tags:
- web
- auth
- idor
- horizontal-privilege-escalation
- business-logic
- api
- sequential-id
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V986
  verified_at: '2026-11-21T02:13:50+08:00'
  notes: 已对照原文及全部16张图核对：登录响应回显自增loginid（20627/20626），bookOrder请求query与loginid请求头双处可控，改为20626后响应订单studentId=20626且订单号生成，受害者账号可见预约；原理/触发条件/PoC与原文一致；卡内核查无来源字段/原文链接/署名信息；原文未提及组件版本，不设affected_versions；未执行原文PoC。
url: /docs/web/generic/auth/web-generic-auth-bathroom-booking-loginid-idor/
draft: false
kb_aliases:
- 浴室预约越权
- loginid 篡改代他人预约
- 预约系统水平越权
- bookOrder IDOR
- 自增 loginid 越权
---

## 一句话结论

校园浴室预约系统的下单请求把用户标识 `loginid` 同时放在 URL 查询串和自定义请求头里，服务端只用它定位学生写入预约订单、不与当前登录会话比对；已登录任意账号的用户把 `loginid` 改成他人（相邻自增）编号并重放，就能以他人名义预约或占用浴室时段。

## 原理

- 登录成功后服务端返回的学生对象里带有自增 `id`/`loginId`（如 20627），并与账号一一对应，属于可枚举的顺序编号。
- 预约接口 `POST /api/bathRoom/bookOrder?time=...&bookstatusid=...&loginid=20627` 同时从查询参数与 `loginid` 请求头读取目标用户，业务层直接把该值当作 studentId 写入订单记录。
- 会话 Token 只能证明"请求者已登录"，并没有和 `loginid` 绑定；服务端缺少"当前会话用户 == 目标 loginid"的对象级归属校验，属于 BOLA/水平越权。
- 因为 ID 连续且登录响应回显自己的 ID，攻击者用自己和同学的账号各登录一次即可确认 ID 空间与业务含义，改一个数字就能操作他人账户下的预约。

## 触发条件

- 攻击者拥有任意一个可登录的普通账号。
- 预约/取消预约接口的目标用户来自客户端可控参数（`loginid`、`userId`、`studentId` 等），且为自增或可枚举。
- 服务端只校验登录态，不校验目标用户与会话用户一致。
- 预约业务本身有实际价值（稀缺时段、限流资源），越权操作会挤占他人名额或篡改他人订单。

## 利用步骤

1. 用自己的账号登录，抓取登录响应与预约请求，确认返回体中的 `loginid`/`student.id` 和请求中的 `loginid` 参数一致。
2. 借同学/室友账号再登录一次，比较两者 `loginid`（如 20627 与 20626），确认是全局自增且与用户一一对应。
3. 正常预约一个时段，抓取 `bookOrder` 请求：`loginid` 出现在 query 与 `loginid` 请求头两处，`token` 在请求头中。
4. 把两处 `loginid` 都改为受害者编号后重放；响应返回 200 且 `data.bookOrderList` 中 `studentId` 为受害者 ID、订单号生成，即越权成功。
5. 用受害者账号登录核对预约单，确认订单记在受害者名下；测试后取消订单、恢复数据。
6. 对取消预约、二维码、修改个人信息等同类端点用同样方法逐一测试，判断越权面。

## PoC

```http
POST /api/bathRoom/bookOrder?time=1598862560669&bookstatusid=54&loginid=20626 HTTP/1.1
Host: target.example:8082
token: <自己的有效 token>
loginid: 20626
Content-Type: application/json

{}
```

```text
响应中的 data.bookOrderList[0].studentId 为 20626、orderNo 生成，
受害者账号登录后可见该预约，说明预约被记到他人名下。
```

## 变体与关联

- 变体：`loginid` 只出现在 query、只出现在 Header、或改放在 JSON body，均是同一类"客户端身份参数被信任"的问题；两处都有时要同时改，避免一处校验一处使用造成假阴性。
- 变体：取消预约、签到二维码、订单查询等接口若同样带用户 ID，可导致代取消、读取他人订单等。
- 关联：[[web-generic-auth-profile-update-idor-email-change-reset-takeover]]（同系统修改个人信息接口按 `id` 越权改他人邮箱，进而账号接管）。
- 关联：[[web-generic-auth-bola-mechanic-report-sequential-id]]（自增对象 ID 水平越权的通用模式）。
- 影响边界：越权预约只影响业务数据，不直接泄露凭据；但同根因的身份参数若出现在改邮箱、改手机号等接口，可升级为账号接管。

## 检测与防御

- 检测：对比请求中的 `loginid`/`userId` 与会话用户是否一致；监控同一 token 对多个不同 loginid 发起写操作。
- 防御：写入订单的用户身份必须从服务端会话/Token 解析，忽略客户端提交的 loginid；如接口需要展示他人订单（管理员场景），单独接口 + 角色校验。
- 防御：对预约类接口做对象级授权与限频，订单记录审计创建者会话；敏感操作（取消他人预约）必须校验归属。
