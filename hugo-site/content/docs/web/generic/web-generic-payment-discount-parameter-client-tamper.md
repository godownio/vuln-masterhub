---
id: web-generic-payment-discount-parameter-client-tamper
title: 小程序支付预下单 discount 参数客户端可控：服务端按客户端提交的折扣值扣减，压到 1 角支付成功并触发自助售货机出货
type: scenario
domain: web
path: web/generic
technique: payment-discount-parameter-client-controlled-tamper
tags:
- payment
- business-logic
- amount-tamper
- discount
- miniprogram
- api
- e-commerce
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:31:12+08:00'
  notes: 已对照原文与全部 7 张图片核对：01 小程序商品列表；02 getgoods {"id":744} 响应（price 49、retail_price 48）；03 改响应价后前端显示 ¥1；04 实际支付仍拉起 ¥49.00；05 getpreorder {"id":744,"discount":0}；06 discount 改 1 后支付 ¥48.00；07 ¥0.10 支付成功与售货机出货商品实拍。卡片对流程、discount 减固定金额语义（0→1 实付减 1 元）、压到 1 角支付并出货、改响应价无效、id 可遍历、固定 token 的描述均与原文一致。原文未声明版本、无 CVE，未设 affected_versions、cve 留空正确；路径 web/generic 合法。dedup：推荐 new，唯一 related 的 web-generic-payment-amount-tamper-no-order-binding（cos 0.8747）为 totalAmount 直传+订单未绑定，与本卡 discount 预下单扣减参数/接口不同，非同一条链，dedup_review 理由成立。
url: /docs/web/generic/web-generic-payment-discount-parameter-client-tamper/
draft: false
kb_aliases:
- discount 参数改价
- 支付折扣参数篡改
- 小程序支付逻辑漏洞
- 预下单接口改价
- getpreorder discount
- 1 角支付
- 售货机支付漏洞
---

## 一句话结论

自助售货机小程序的购买流程分「取商品信息」与「支付预下单」两步，预下单请求 `/api/v1/getpreorder` 的 body 中除商品 `id` 外还带一个默认值为 0 的 `discount` 参数；服务端直接用该值扣减应付金额，把 `discount` 改成 1 后实付金额减少 1 元，继续调大即可把商品压到 1 角完成支付，且支付成功后售货机柜门实际打开——客户端可写的折扣/价格字段如果不在服务端重新计算或校验，就成了完整的改价漏洞。

## 原理

- 购买流程：点击商品 → `POST /api/v1/getgoods {"id": <商品id>}` 获取商品详情与价格；点击支付 → `POST /api/v1/getpreorder {"id": <商品id>, "discount": 0}` 生成支付订单。
- 商品详情响应里的 `price`/`retail_price` 等字段只是前端展示数据：原文先尝试修改响应包中的价格字段，页面显示确实变了，但真正拉起支付时仍按原价扣款，说明支付金额不是取自这份可篡改的响应。
- 真正的金额计算发生在预下单接口：服务端把客户端提交的 `discount` 当作折扣额直接从售价中扣减，没有与商品库价格、活动配置或服务端订单绑定做校验。`discount` 默认为 0，说明它本应是内部/活动字段，却暴露在客户端请求中。
- 把 `discount` 从 0 改为 1，支付金额减少 1（原文验证）；把 `discount` 设为使应付为 0.1 的值，微信支付拉起 0.10 元并支付成功，售货机收到支付回调后开柜出货（原文实拍 0.10 元支付成功与商品）。
- 同类缺陷的判定要点：凡是客户端请求中可以影响金额的字段（总价、单价、折扣、优惠、运费、积分抵扣等），只要服务端没有以「服务端订单 + 商品库价格 + 活动规则」重新计算并做边界校验（不小于 0、不超过原价、绑定订单/用户），就可被改成任意值。
- 附带发现：`getgoods` 的 `id` 可遍历，能读取各房间售货机的商品信息（信息泄露面）；全程无 Cookie、仅一个固定 token，会话与权限校验较弱。这些不是本卡主链，但说明接口的鉴权/对象归属校验同样薄弱。

## 触发条件

- 目标小程序/APP 的支付预下单接口接受客户端提交的价格相关参数（如 discount），且服务端直接信任该值。
- 能对小程序抓包并改包（安卓 7.0+ 需把 Burp 证书装为系统证书或使用其他抓包方案）。
- 支付渠道按服务端下发的金额拉起收银台，且业务侧在支付回调后不核对应付金额与实际支付金额（原文售货机据此开柜）。

## 利用步骤

1. 抓取商品详情请求 `POST /api/v1/getgoods {"id":744}`，记录商品价格与 `id`。
2. 抓取支付请求 `POST /api/v1/getpreorder {"id":..., "discount":0}`，确认金额相关参数只有 `discount`。
3. 先将 `discount` 改为 1 验证金额减少 1 元（确认服务端信任该参数）。
4. 计算使应付为 0.1 元的 `discount` 值（售价减去 0.1），改包提交，收银台显示 ¥0.10。
5. 完成支付，业务侧回调触发售货机开柜出货；确认商品实际可得（原文实拍）。
6. 结论固化：支付前修改请求中的折扣字段即可改价，无需改响应或前端展示。

## PoC

```http
POST /api/v1/getgoods HTTP/1.1
Host: <target>
Content-Type: application/json
token: <token>

{"id":744}
```

```http
POST /api/v1/getpreorder HTTP/1.1
Host: <target>
Content-Type: application/json
token: <token>

{"id":744,"discount":0}
```

改为（`discount` 取值使应付为 0.1 元：

```json
{"id":744,"discount":<原价-0.1>}
```

实测：`discount` 0→1 时支付金额减少 1 元；修改后可拉起 ¥0.10 的支付并成功出货（原文截图）。具体商品价格与 discount 语义（减固定金额还是百分比）需按目标接口实测确认。

## 变体与关联

- 同类的客户端价格字段信任：支付金额 `totalAmount` 直传、隐藏域 `ticket_price` 改 0 元购，分别见 [[web-generic-payment-amount-tamper-no-order-binding]]、[[web-generic-order-ticket-price-client-hidden-zero]]；本卡是「折扣参数 discount 被服务端直接扣减」的变体。
- 商品 id 遍历造成的对象归属/信息泄露问题可参考 [[web-generic-auth-coupon-id-parameter-tampering-idor]] 等 IDOR 卡。
- 优惠券/订单类的支付逻辑漏洞可组合：优惠券重复使用、取消订单复用等见 [[web-generic-payment-coupon-cancel-pending-order-reuse]]、竞态类优惠券卡。

## 检测与防御

- 服务端定价：支付金额必须由服务端根据商品库价格与已生成的业务订单计算；客户端只传商品/数量/订单号，任何折扣、优惠字段都要校验来源（活动配置、服务端发放的券）与边界（不小于 0、不超过原价、单次可用）。
- 支付回调核对：回调金额必须与订单应付金额一致，不一致拒绝履约；售货机开柜等履约动作以核对后的订单状态为准。
- 接口鉴权：校验 token 对应的用户与商品/房间归属，修复 id 可遍历导致的信息泄露。
- 检测：同一用户/设备短时间内多次修改预下单参数、支付金额显著低于商品价格、折扣字段非 0 且无对应活动、支付回调金额与订单金额不符；业务侧对账发现应收与实收差异。
