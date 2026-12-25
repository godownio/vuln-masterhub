---
id: web-generic-auth-hidden-form-action-card-value-idor
title: “暂无数据”页面里隐藏 Form 的 action 未鉴权：给 hidden input 的卡号补 value 并提交，越权进入他人账单分期信息页
type: scenario
domain: web
path: web/generic/auth
technique: hidden-form-action-hidden-input-idor
tags:
- web
- auth
- idor
- hidden-form
- form-action
- hidden-input
- banking
- credit-card
- manual-testing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1362
  verified_at: '2026-12-18T14:42:29+08:00'
  notes: 已对照原文全文及全部18张图片核对：图01 暂无相关账户信息；图02 GET /pigbigman/billAgreeing.do 响应末尾隐藏 form name=inputForm action=...Input.do 含 hidden EMP_SID/CARDNBR/Type=3/cardBin；图03 DevTools 给 CARDNBR 补 value 199；图04 页面底部出现 199；图05 第一步填写账单分期信息显示他人卡号尾号 199、账单年月 2018年12月、本期/可分期金额，与卡片一致；卡片 PoC 将 action 前缀与敏感值打码占位，无真实单位名/域名/作者名；原文未写受影响版本，无 CVE；dedup 首位为另一新增卡（不同 sink），其余 new。
url: /docs/web/generic/auth/web-generic-auth-hidden-form-action-card-value-idor/
draft: false
kb_aliases:
- 隐藏的 Form 表单
- hidden form action 越权
- 给 hidden input 补 value
- 暂无相关账户信息 隐藏表单
- formSubmit 隐藏接口
- 账单分期 越权
- 躲起来的 Form 表单
---

## 一句话结论

功能入口用当前账号查询返回“暂无相关账户信息/无记录”时不要就此放弃：检查响应 HTML 末尾“躲起来的”隐藏 `<form>`，其 `action` 指向下一步业务接口、hidden input 里带着客户端可改的对象标识（如 `CARDNBR`/`EMP_SID`/`Type`/`cardBin`）。给 hidden input 补上一个 value 后直接提交（回车或调用 `formSubmit`），若后端只按该值查询、不校验这个卡号/账号是否属于当前登录用户，就会返回他人的账户或账单数据。

## 原理

- “下一步”按钮一般用 `onClick="formSubmit(this)"` 提交一个随页面下发的表格（`form name="inputForm"`）。即使当前用户名下查不到任何账户，这个隐藏 form、它的 `action` 与 hidden 字段仍完整出现在响应 HTML 里，等于把未在界面上露面的接口地址和参数结构直接交给浏览器。
- 前端显示“暂无相关账户信息”只是按当前会话查列表为空；但隐藏 form 的 action（账单分期输入页）按客户端提交的 `CARDNBR` 等参数去查开卡信息/账单，没有做“该卡是否属于当前登录用户”的对象级授权。
- 攻击者只需在 DOM 里给 hidden 的 `CARDNBR` 输入框加一个 value（或在 DevTools 里临时渲染成下拉/可填控件），回车提交，或直接向 action 发 POST，就能让接口按别人的卡号返回下一页（“第一步填写账单分期信息”：信用卡卡号、账单年月、本期账单金额、可分期金额等）。
- 该思路也适用于其他“空结果页面仍带隐藏表单/注释/隐藏 div 提示接口或字段”的场景：界面上没有入口，不代表接口不存在或做了鉴权。

## 触发条件

- 某个功能入口在当前账号下返回空列表/“暂无记录”，但响应 HTML 中残留指向下一步接口的隐藏 `<form>`（含 `action` 与 hidden inputs）。
- 该 action 接口按 hidden input 携带的对象标识（卡号、账号、客户号等）查询数据，且不校验对象是否属于当前登录用户。
- 前端 hidden input 可在浏览器 DevTools 中补 value 后提交（或可直接构造 POST 到 action 地址）。

## 利用步骤

1. 用当前账号进入业务入口（信用卡 > 账单分期），页面显示“暂无相关账户信息！”与“下一步”按钮。
2. 查看 Burp 中 `GET .../billAgreeing.do` 的响应 HTML，找到紧随“温馨提示”之后的隐藏 `<form name="inputForm" action=".../...Input.do" method="post">` 及 hidden input（`EMP_SID`、`CARDNBR`、`Type=3`、`cardBin`）。
3. 在浏览器 DevTools 里编辑 DOM，给 hidden 的 `CARDNBR` 加上 `value`（填目标卡号/猜测值），也可顺手把它改为可见下拉框；或直接用 Burp 重放到 action 接口。
4. 按回车（触发 `formSubmit`）提交，观察响应：若返回“第一步填写账单分期信息”并显示该卡号对应的账单年月、本期账单金额、可分期金额，说明接口未鉴权、越权成立。
5. 遍历/枚举 `CARDNBR`（卡号有规律可循）验证可批量查看他人账单分期信息；注意只读取、不实际提交分期申请。

## PoC

```html
<!-- 响应 HTML 中的隐藏表单（值来自截图，敏感部分打码） -->
<form name="inputForm" action="<masked>/pigbigman/billInput.do" method="post">
  <input type="hidden" name="EMP_SID" value="COZBOCRDEDAA...">
  <input type="hidden" name="CARDNBR" value="<在 DevTools 里补上目标卡号>">
  <input type="hidden" name="Type" value="3">
  <input type="hidden" name="cardBin" value="">
</form>
```

```http
POST /pigbigman/billInput.do HTTP/1.1 Host: <target>
Content-Type: application/x-www-form-urlencoded

EMP_SID=COZBOCRDEDAA...&CARDNBR=<victim_card_no>&Type=3&cardBin=
```

返回页面（第一步填写账单分期信息）显示他人信用卡卡号（尾号 199）、账单年月 2018 年 12 月、本期账单金额、可分期金额等。

## 变体与关联

- 同思路：隐藏 form 的 action 也可能直指查询、修改、删除接口；HTML 注释里的“温馨提示/接口说明”、隐藏 div、禁用按钮旁的 onclick 都是接口线索。
- 关联：[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]（前端 JS 挖接口）、[[web-generic-auth-frontend-js-key-param-userinfo-unauth]]（前端路由参数越权）、[[web-generic-auth-detail-key-and-teamid-idor-enumeration]]（数值参数遍历）、[[web-generic-auth-idor-current-path-replacement-sibling-crud]]（同类 sibling 接口替换思路）。
- 边界：若服务端从会话取当前用户再查其名下账户、或校验 `CARDNBR` 归属，则改值无效。

## 检测与防御

- 服务端：所有按对象标识查询的接口一律校验“该对象是否属于当前会话用户”，不要信任客户端传入的卡号/账号；查不到数据时不渲染可提交的隐藏 form，或让 action 仅作为页面跳转而不携带业务参数。
- 前端：无记录状态下不要下发含业务接口地址的隐藏表单。
- 检测：同一账号在空列表状态下直接向下一步接口 POST 非本人卡号；同一账号对 `CARDNBR` 类参数高频变更（遍历）告警。
