---
id: web-generic-auth-hpp-json-duplicate-payeeid-alias-phone-idor
title: 账户别名/手机号修改接口 AcccountUpdate.do 的 JSON 体重复 PayeeId（HPP）：在自己 PayeeId 后再附受害者 PayeeId，服务端取后者处理，越权改他人别名与手机号
type: scenario
domain: web
path: web/generic/auth
technique: hpp-duplicate-json-payeeid-alias-phone-idor
tags:
- web
- auth
- hpp
- idor
- json
- duplicate-key
- payee
- alias
- phone
- banking
- bruteforce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1362
  verified_at: '2026-12-18T14:43:28+08:00'
  notes: 已对照原文全文及全部18张图片核对：图15/16 收款人列表修改功能与 Burp 请求 POST .../AcccountUpdate.do、Content-Type application/json、JSON 体含两个 PayeeId 键（20000000000101091 与 20000000000100965）、PayeeAlias 1166661test、PayeePhoneNbr 等，响应 RespCode 000000 交易成功 RespTime 20181211180650417；图17 B 账户列表别名 1166661test 且手机号变为 A 的手机号；原文 PayeeId 20 位、前 14 位不变后 4 位规律、可批量及结合存储型 XSS 的提示与卡片一致；卡片 Host 与敏感值占位，无真实单位名/域名/作者名；原文未写受影响版本，无 CVE；dedup 首候选 related 0.8675，非同场景。
url: /docs/web/generic/auth/web-generic-auth-hpp-json-duplicate-payeeid-alias-phone-idor/
draft: false
kb_aliases:
- PayeeId 重复参数
- HPP 越权修改别名
- JSON 重复 key PayeeId
- 收款人别名手机号越权修改
- AcccountUpdate.do
- PayeeId 爆破
- 再谈HPP
---

## 一句话结论

收款人/账户别名修改接口 `POST /AcccountUpdate.do` 用 JSON 请求体里的 `PayeeId` 定位要修改的收款人。把单个 `"PayeeId":"<自己的>"` 改成重复键 `"PayeeId":"<自己的>","PayeeId":"<受害者的>"`（HTTP 参数污染 / JSON 重复键），服务端取最后一个值处理且不校验归属 → 受害者的账户别名与手机号被改成攻击者提交的值。`PayeeId` 是 20 位、前 14 位固定、后 4 位规律递增或随机，可遍历/爆破批量修改；结合此处存储型 XSS 还能提升利用。

## 原理

- **HPP（HTTP Parameter Pollution）**：给同一参数赋两个或以上值，不同解析器/代码路径取值不同（取第一个、取最后一个、拼成数组），导致“校验的是一个对象、操作的是另一个对象”的越权。
- 本案例发的是 `Content-Type: application/json` 的 `POST /AcccountUpdate.do`；JSON 对象里出现两个同名 `PayeeId` 键，服务端 JSON 解析器（last-wins，如 fastjson/Jackson 默认后者覆盖）最终用最后一个 `PayeeId` 作为要更新的收款人记录，而请求会话仍是攻击者自己的账号。
- 后端按 `PayeeId` 直接 UPDATE 收款人记录（别名 `PayeeAlias`、手机号 `PayeePhoneNbr` 等字段），未校验该 `PayeeId` 是否属于当前登录用户 → 改他人别名/手机号成功，响应 `{"RespCode":"000000","ReturnMsg":"交易成功"}`。
- `PayeeId` 为 20 位字符串，前 14 位固定、后 4 位有规律（递增或随机但可枚举）→ 可以批量爆破所有账户的 `PayeeId`，逐条改别名/手机号。原文提到此处可结合存储型 XSS 提升利用程度（别名展示在列表页）。
- 应用将“收款人管理”当作电话本类辅助功能，容易低估其危害；手机号被改后可衔接短信验证码登录/找回密码等链路。

## 触发条件

- 修改账户别名/手机号/收款人等接口接受客户端提交的对象唯一标识（`PayeeId` 等）。
- 服务端不校验该对象是否属于当前登录用户；JSON 体允许重复键且解析 last-wins。
- 目标对象 ID 可获取或可预测（列表中可见 / 固定前缀 + 短随机后缀可爆破）。
- 攻击者拥有一个可登录账号。

## 利用步骤

1. 登录后进入收款人/账户别名管理列表，点“修改”，抓包 `POST /AcccountUpdate.do`（application/json）。
2. 观察请求体字段：`AssertTyp`、`PayeeAcctNbr`、`PayeeId`（自己的 20 位 ID）、`PayeeAlias`、`PayeePhoneNbr`、`DotNbr`、`DotName`、`BankName`、`_locale`、`_BankId`、`_MChannlId`、`LoginType`、`ChannelId`、`ChnlId` 等。
3. 在自己的 `"PayeeId"` 后面再追加一个同名键 `"PayeeId":"<受害者的>"`（重复键），`PayeeAlias` 设为任意值（如 `1166661test`）、`PayeePhoneNbr` 填自己的手机号，提交。
4. 响应 `RespCode 000000 / 交易成功`；登录受害者查看收款人列表，确认别名与手机号已被篡改。
5. 按 `PayeeId` 后 4 位规律（前 14 位固定）遍历/爆破，批量修改其他账户；注意测试范围与恢复。
6. 进阶：结合列表页的存储型 XSS（别名内容）提升利用。

## PoC

```http
POST /<app>/AcccountUpdate.do HTTP/1.1
Host: <target>
Content-Type: application/json
Cookie: JSESSIONID=<own_session>; GLOBALSESSIONID=<...>

{"AssertTyp":"1","PayeeAcctNbr":"<...05>","PayeeId":"<own_20digit_id>","PayeeId":"<victim_20digit_id>","PayeeAlias":"1166661test","PayeePhoneNbr":"<attacker_phone>","DotNbr":"","DotName":"","BankName":"","_locale":"zh_CN","_BankId":"<...>","_MChannlId":"<...>","LoginType":"C","ChannelId":"web","ChnlId":"17"}
```

响应：

```json
{"RespCode":"000000","ReturnCode":"000000","ReturnMsg":"交易成功","RespMessage":"交易成功","RespTime":"20181211180650417","_RejCode":"000000"}
```

## 变体与关联

- 关联：[[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]（query 层 HPP：`patient_id` 鉴权取第一个、取数取最后一个读隐藏记录）；[[web-generic-json-duplicate-key-big-number-parser-differential]]（重复键/大数解析差异）；[[web-generic-xss-hpp-duplicate-callback-param-script-reflection]]（HPP 在反射型 XSS 中的用法）。
- 变体：同名参数在 query/body 表单重复字段/JSON 重复键/Cookie/Header；数组写法 `PayeeId[]=`；分号分隔；`%26` 编码。
- 同类：改手机号/邮箱后衔接短信验证码登录或找回密码；对象 ID 可枚举时改他人资料。

## 检测与防御

- 入口层拒绝重复参数/重复 JSON 键（如 Jackson `STRICT_DUPLICATE_DETECTION`、fastjson 重复键检查）；同一请求统一使用同一个已解析值。
- 服务端做对象级授权：用会话用户校验 `PayeeId` 归属，禁止客户端提交目标对象 ID 决定操作对象。
- 对象 ID 用不可预测随机值（如 UUID），避免固定前缀+短后缀可爆破。
- 检测：同一会话对 AcccountUpdate 请求中出现重复 `PayeeId` 键；短时间 PayeeId 高频遍历；别名/手机号变更通知用户。
