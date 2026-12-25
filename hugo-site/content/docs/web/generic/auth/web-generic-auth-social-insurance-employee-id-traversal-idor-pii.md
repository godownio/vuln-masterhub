---
id: web-generic-auth-social-insurance-employee-id-traversal-idor-pii
title: 某社保代缴平台参保信息填写页 fillinfomation 凭 employee_id 定位参保人且不校验归属：已登录注册用户遍历 employee_id 越权查看他人姓名、身份证号、手机号与社保状态
type: scenario
domain: web
path: web/generic/auth
technique: insurance-employee-id-param-traversal-idor-pii
tags:
- web
- auth
- idor
- horizontal-privilege-escalation
- parameter-tampering
- enumeration
- pii
- logic-vulnerability
- insurance
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1481
  verified_at: '2026-12-21T17:07:39+08:00'
  notes: 已对照原文与截图核对：fillinfomation 接口 employee_id 可遍历、Burp Intruder 状态 200/长度 42865、响应渲染身份证号/参保人手机/当前社保状态与原文一致；平台名、厂商名与真实 IP 已匿名化；dedup 与既有 IDOR 卡均为不同应用/接口的相邻案例
url: /docs/web/generic/auth/web-generic-auth-social-insurance-employee-id-traversal-idor-pii/
draft: false
kb_aliases:
- employee_id 遍历 越权查看参保人信息
- fillinfomation 越权
- 参保信息填写页 IDOR
- employee_id 参数未过滤
- 社保平台 水平越权 查看身份证号
- 参保人手机 身份证 遍历
---

## 一句话结论

某社保代缴平台在「填写参保人信息」页面的查询接口 `fillinfomation` 用请求参数 `employee_id` 定位参保人，却不校验该参保人是否属于当前登录用户/订单：注册登录并填过个人信息的普通用户，把 `employee_id` 改成其他数值遍历即可越权查看任意参保人的个人信息——姓名、身份证号、参保人手机号、当前社保状态等（原文 Burp Intruder 截图：遍历请求均返回 200，响应页面渲染出身份证号、手机号与社保状态）。

## 原理

- 「参保人信息」是敏感个人数据，正常应校验 `employee_id` 与当前登录用户/所选订单的归属关系（或直接按会话用户过滤）。
- `GET /shebao/fillinfomation?insurance_location_id=6&employee_id=<id>&person_id=<id>&action=zr01` 中 `employee_id`（及 `person_id`）是用户可控的参保人主键，服务端未做归属校验（原文归因「参数未过滤」）→ 水平越权（IDOR）。
- `employee_id` 为自增数字，攻击者可用 Burp Intruder 批量替换（原文 payload 位置 `employee_id=***§66§`）枚举；响应是 HTML 页面，返回参保人的姓名、身份证号、参保人手机号、当前社保状态等字段。
- 与「按 userId 取数」的 IDOR 通用模式一致：数字主键 + 无归属校验 + 返回完整 PII 字段。

## 触发条件

- 平台开放前台注册/登录，普通用户可进入「参保人信息填写」页面（无需管理员权限）；
- 查询接口通过请求参数（employee_id/person_id）定位数据对象且不校验归属；
- employee_id 可预测/可枚举（自增数字）；
- 接口返回的页面包含姓名、身份证号、手机号等完整 PII 字段。

## 利用步骤

1. 注册并登录平台，进入「填写参保人信息」页，正常填写一条个人信息以进入查看/编辑页面。
2. Burp 抓包，得到 `GET /shebao/fillinfomation?insurance_location_id=6&employee_id=<自己的id>&person_id=<自己的id>&action=zr01`。
3. 把 `employee_id` 的值设为 payload 位置（如 `***§66§`），用 Burp Intruder 的数字 payload 遍历。
4. 查看响应：不同 employee_id 返回对应参保人的姓名、身份证号、参保人手机号、当前社保状态等页面。
5. 筛出有效记录（状态 200、含身份证号字段的响应），即可批量收集任意参保人个人信息。

## PoC

```http
GET /shebao/fillinfomation?insurance_location_id=6&employee_id=66&person_id=<id>&action=zr01 HTTP/1.1
Host: <target>:8015
User-Agent: Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/57.0.2987.133 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8
Referer: http://<target>:8015/insuranceGoods/InsuredCity?employee_id=20367&person_id=1906&action=zr01
Cookie: <注册用户会话>
Connection: close
```

响应为 HTML 页面，包含参保人信息字段（原文截图）：

```html
<li><span>身份证号：</span><strong>...</strong></li>
<li><span>参保人手机：</span>1...</li>
<li><span>当前社保状态：</span>...</li>
```

Intruder 遍历时大量请求返回 200（同一模板长度，原文截图为 42865），对应不同参保人的信息页。

## 变体与关联

- 同类「数字 ID 遍历看 PII」既有卡：[[web-generic-auth-recruitment-print-userid-idor-pii]]（招聘平台报名表/准考证打印页按 userId 取数）、[[web-generic-auth-edu-registration-notice-xsid-idor-enumeration]]（迎新报名系统 xsid 顺序号）、[[web-generic-auth-form-field-id-idor-pii-enumeration]]（教育系统动态表单字段 ID）、[[web-generic-auth-education-exam-studentid-dto-idor]]（考试记录 studentId 来自客户端）。
- 变体：同一 URL 里的 `person_id`、`insurance_location_id`、`action` 等参数也可能参与定位，应一起测试；employee_id 可进行区间遍历或配合其它已知 ID 交叉验证。
- 边界：接口校验 employee_id 归属于当前用户/订单、或返回内容不区分他人数据（只返回空/提示无权限）时不成立。

## 检测与防御

- 修复：查询参保人信息时以服务端会话用户/订单归属为条件（WHERE 条件包含 owner），不信任客户端 employee_id；对 employee_id 做归属校验（employee.owner_id == session.user_id）。
- 修复：返回页面只渲染必要字段，身份证号、手机号等敏感字段脱敏。
- 检测：同一会话短时间内 employee_id 参数大量变化且大量 200；查询参数与当前用户不匹配却返回他人数据。
- 审计：对以数字 ID 为查询参数的接口逐一做「改 ID」归属测试。
