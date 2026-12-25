---
id: web-generic-race-condition-purchase-balance-stock-check-negative
title: 商城购买接口「余额/库存判断后扣减」非原子：多线程并发下单同时通过校验，余额扣成负数、库存买成负数
type: scenario
domain: web
path: web/generic/race-condition
technique: race-condition-purchase-balance-stock-negative
tags:
- web
- race-condition
- business-logic
- concurrency
- toctou
- balance
- stock
- e-commerce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1525
  verified_at: '2026-12-22T10:57:28+08:00'
  notes: 已对照原文核对：余额判断后扣减、库存数量判断后扣减两处非原子条件竞争，10 金币/8 金币商品/10 线程得 -70 示例、select_for_update 修复均与原文一致；原文为风险点分析，未提供实测 PoC，confidence=medium 恰当。
url: /docs/web/generic/race-condition/web-generic-race-condition-purchase-balance-stock-check-negative/
draft: false
kb_aliases:
- 商城余额条件竞争
- 并发购买 负余额
- 库存并发 超卖 负数
- 余额判断 竞态
- 购买接口 TOCTOU
- select_for_update 条件竞争
- 并发下单 透支
---

## 一句话结论

商城购买接口在「用户余额是否足够」或「商品剩余数量是否足够」的校验通过后才扣款、扣库存；当校验与更新不在同一原子操作（无事务行锁、无原子条件更新）时，攻击者用多线程并发提交多个购买请求，让它们都读到扣减前的余额/库存并同时通过校验，最终余额被扣成负数（用不存在的钱下单）、库存被买成负数（超卖）。

## 原理

- 典型下单流程（原文示意）：读取用户与商品 → 校验用户余额 ≥ 商品价格、商品剩余数量 ≥ 购买数量 → 创建订单 → 扣用户余额 → 扣商品数量。
- 「先查后写」不是原子操作：多个并发请求可以在数据库更新前都读到相同的旧余额/旧库存，于是都通过校验，然后各自扣款、下单。
- 原文示例：A 用户有 10 金币，商品 B 价值 8 金币；A 同时开 10 个线程发送购买请求，10 个请求都发现余额足够，各自扣 8 金币并下单成功 → 余额 10 - 8×10 = -70，10 个订单均已支付。
- 原文列出的两种攻击方式：① 同一用户同一时间对不同商品发多次购买请求，都通过「用户余额判断」→ 余额被扣成负数；② 不同用户同一时间对同一商品发多次购买请求，都通过「商品剩余数量判断」→ 商品数量被买成负数（买到无货商品）。
- 修复（原文）：在事务中对要修改的记录加行锁（数据库 `SELECT ... FOR UPDATE`，Django ORM 用 `transaction.atomic()` + `select_for_update()`），再校验并扣减，使并发请求串行化。

## 触发条件

- 商城/交易接口存在「余额判断后扣款」或「商品数量判断后扣减」的逻辑；
- 校验与扣减之间没有原子性保证（无事务行锁、无原子条件更新如 `UPDATE ... WHERE stock >= n`、无串行化/幂等控制）；
- 攻击者持有有效账号，可并发发送多个购买请求；
- 服务端能并发处理同一账号/同一商品的多个请求。

## 利用步骤

1. 抓取购买/下单请求（含会话凭证与商品、数量等参数）。
2. 用多线程或并发请求工具同时发送多个购买请求（原文示例：10 个线程同时购买价值 8 金币的商品，而账户只有 10 金币）。
3. 观察订单与余额/库存变化：多个请求都成功，余额为负（如 -70），订单均已支付。
4. 多账号并发购买同一件库存有限的商品，可使库存变成负数。

## PoC

无 PoC（原文为开发者对自家商城逻辑的风险点分析，未给出请求脚本与实测结果；攻击逻辑示例：余额 10、商品 8 金币、10 线程并发购买 → 余额 -70、10 单成功）。

## 变体与关联

- 关联：[[web-generic-race-condition-tip-reputation-role-escalation]]（打赏接口余额判断后扣款非原子，并发 40 请求把余额扣成负数）、[[web-generic-race-condition-purchase-limit-concurrency-bypass]]（并发绕过限购上限）、[[web-generic-race-condition-coupon-concurrent-claim-stack]]、[[web-generic-race-condition-transaction-status-toctou-limit-bypass]]（同属业务逻辑竞态）。
- 边界：原文表述为「可能出现条件竞争漏洞的地方有两处」，属安全编码阶段的风险分析，未提供实测 PoC；若接口使用了行锁/事务串行化或原子条件更新，则不复现。
- 修复：`with transaction.atomic(): user = User.objects.select_for_update().get(pk=...); gift = Gift.objects.select_for_update().get(pk=...)` 后再校验与扣减（原文代码）。

## 检测与防御

- 在事务中对用户余额、商品库存记录加行锁（`select_for_update()` / `SELECT ... FOR UPDATE`），或使用原子条件更新（`UPDATE ... SET stock = stock - n WHERE stock >= n` 并检查影响行数）。
- 校验与扣减放在同一事务；订单做幂等/串行化；对同一账号/商品的并发下单限流。
- 检测：同一账号短时间大量并发下单；余额/库存出现负值；并发下单成功数超过库存或余额可支撑的数量。
