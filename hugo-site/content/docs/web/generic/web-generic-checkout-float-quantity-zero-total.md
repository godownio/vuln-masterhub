---
id: web-generic-checkout-float-quantity-zero-total
title: 结算数量以浮点形式提交使订单金额计为 $0：零元购买高价值商品并触发数量阈值奖励
type: scenario
domain: web
path: web/generic
technique: checkout-float-quantity-zero-total
tags:
- web
- business-logic
- e-commerce
- quantity
- type-confusion
- checkout
- zero-price
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1165
  verified_at: '2026-12-13T15:05:02+08:00'
  notes: 已对照原文及全部 34 张图片核对：图 28/29 显示 POST 结算 qty 由 1 改为 1.0 后订单详情为 0 元、qty 101.0 返回 flag，请求体 orderId 1/cart id 9 与卡内 PoC 一致；原文未给服务端源码，卡对计价路径缺陷按推断记录且 confidence=low 合理；已去除题目专属路由并改用静态占位，已确认卡内无出处/活动名称残留；PoC 未本机复跑
url: /docs/web/generic/web-generic-checkout-float-quantity-zero-total/
draft: false
kb_aliases:
- qty 1.0 零元购
- 浮点数量 0 元订单
- 数量参数类型混淆
- checkout qty float bypass
- 订单金额归零
---

## 一句话结论

商城结算接口期望整数数量，但 JSON 体接受浮点表示：把购物车条目的 `qty` 从 `1` 改成 `1.0` 后，响应仍回显该数量与单价，但"订单详情"金额计为 `$0`，余额校验因总价为 0 而通过；把数量提到 `101.0`（超过业务奖励阈值）即完成零元下单并直接返回 flag。

## 原理

- **同一个数量参数在两条路径上被以不同类型语义处理**：价格计算路径中，浮点 `qty` 未按预期参与"单价 × 数量"（表现为订单详情 `$0`，等于按 0 件/解析失败计费）；业务奖励路径中，数量仍按数值比较，达到"买满 100 件以上送 flag"的阈值即发放奖励。于是"金额 0 + 数量达标"同时成立。
- **原文未提供服务端源码，具体缺陷点无法确认**：可能是后端把数量按整数解析失败后默认 0 参与计价，或计价与阈值判断分别使用 `int()` 与浮点/字符串比较；本卡按实测行为记录（`qty=1.0` 订单 $0、`qty=101.0` 返回 flag，均有响应截图），机制部分为推断。
- **可迁移的测试输入类**：凡是"数量/件数/金额"由客户端 JSON 提交的结算接口，整数之外的表示（`1.0`、`1.5`、`1e2`、字符串 `"1"`、`null`、数组、负零等）都应逐一尝试——类型混淆常使"计费路径"与"校验/阈值路径"得出不同结果。

## 触发条件

- 下单/结算接口的数量字段接受 JSON number（浮点）或字符串，且计价由后端以该字段直接参与；
- 业务存在"购买数量达到阈值即发放高价值商品/奖励"的逻辑，奖励判断与计价对数量的解析不一致；
- 前端限制数量或金额时可直接改请求体（本例前端购物车只做展示，checkout 走 `POST /cart/checkout`）；
- 本例目标路由还被 nginx 精确路径封禁，需先做路径绕过（见关联卡）。

## 利用步骤

1. 正常加购高价商品（单价 $10000）并结算：`qty=1` 时订单 $10000、余额 $500 不足，校验失败（返回"余额不足"）。
2. 将 `qty` 改为浮点 `1.0` 重放结算请求：响应回显 `1.0 x 商品 @ $10000/unit`，但"订单详情: $0"，校验通过。
3. 按业务奖励阈值把数量提高到 `101.0`（"至少买 100 个以上"）：响应仍为订单详情 $0，并附带返回 flag。
4. 同一思路在其它系统可测 `1.5`、`1e3`、`"1.0"`（字符串）、`null`、布尔等类型，观察计价与阈值是否分叉。

## PoC

```http
POST /cart/checkout HTTP/1.1
Content-Type: application/json

{"orderId":1,"cart":[{"id":9,"qty":101.0}]}
```

```text
响应（示意，来自原题实测）：
宝贝这是：101.0x FFFFF...J @ $10000/unit
订单详情：$0
flag{...}
```

## 变体与关联

- 数量超大打整数溢出回绕使总价变小/为负，见 [[web-generic-purchase-quantity-integer-overflow-price-wrap]]；负数数量抵消金额见 [[web-generic-payment-negative-quantity-offset]]；只有客户端数量限制见 [[web-generic-purchase-quantity-limit-client-side-only-bypass]]。
- 本卡的区别：不靠数值大小，而靠"浮点表示"触发计价路径的类型/解析缺陷，使金额直接变 0。
- 本例结算路由 `/shop-path/cart/checkout` 被 nginx 精确 location deny 时，需先用空白字符解析差异绕过（`/shop-path\x85/...`），见 [[web-generic-auth-nginx-exact-location-deny-trim-bypass]]。
- 金额相关同类测试面：优惠券、折扣参数、客户端隐藏价格字段等，见 [[web-generic-payment-discount-parameter-client-tamper]] 与 [[web-generic-order-ticket-price-client-hidden-zero]]。

## 检测与防御

- 服务端对数量做严格整数解析（JSON Schema `integer` + 上下限），拒绝一切浮点/字符串/空值；解析失败直接报错而非按 0 处理。
- 金额统一用最小货币单位整数或 Decimal 计算，计价、余额校验、奖励阈值共用同一个已校验的数量值，避免多路径解析。
- 下单事务中复核"应付金额 > 0 且与单价×数量一致"，对 0 元订单告警；日志记录原始 qty 类型与解析结果。
