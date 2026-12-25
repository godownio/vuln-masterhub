---
id: web-generic-race-condition-retired-activity-award-concurrent-claim
title: 已下线活动领奖接口残留 + 并发重复领取：同一领奖请求并发重放刷出大量游戏金币
type: scenario
domain: web
path: web/generic/race-condition
technique: retired-activity-award-concurrent-claim
tags:
- web
- race-condition
- business-logic
- api
- gaming
- idempotency
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1140
  verified_at: '2026-12-13T09:27:19+08:00'
  notes: 已对照原文与图片核对：share-fudai-award接口、Turbo Intruder并发、coin余额增长截图一致；与优惠券并发卡为不同业务面，保留
url: /docs/web/generic/race-condition/web-generic-race-condition-retired-activity-award-concurrent-claim/
draft: false
kb_aliases:
- 活动接口下线未清理
- 福袋领奖并发
- share-fudai-award 并发
- 重复领奖
- 游戏金币并发领取
---

## 一句话结论

游戏运营活动下架后接口常未同步下线，且领奖接口无幂等/次数校验；对历史活动领奖接口（如 `/share/share-fudai-award`）并发重放同一请求，可在领取记录落库前让多个请求同时通过资格校验，重复领取奖励（本例刷出大量金币）。

## 原理

- 运营活动生命周期短，前端活动页下线后，后端接口为兼容或复用往往保留，形成“页面不可见、接口仍在线”的隐藏攻击面；这类接口通常也失去了现行安全评审。
- 领奖逻辑若为“查询资格 → 发奖 → 记录领取”的非原子流程，且没有唯一约束、幂等键或分布式锁，并发请求会在记录落库前同时看到“未领取”，各自触发一次发奖。
- 请求本身携带 uid/session 等身份凭据与活动 id/档位参数，攻击者只需并发重放同一 URL，无需伪造任何状态。
- 为什么成立：服务端把“是否已领取”的判断与发奖记录拆成两步且无并发保护，并发窗口内所有请求都通过校验。

## 触发条件

- 目标游戏存在历史/下架活动接口且仍可访问（可由客户端接口清单枚举得到）。
- 领奖接口无幂等键、无唯一索引、无并发锁，或校验与发奖不在同一事务。
- 攻击者持有有效账号会话。

## 利用步骤

1. 从客户端恢复的接口清单（IL2CPP 元数据/JS/Lua 等途径）中筛出活动领奖类接口（award/claim/free-coin/share-fudai 等）。
2. 正常触发一次，确认响应包含奖励结算字段（如 coin 余额变化）。
3. 用 Burp Intruder/Turbo Intruder 对同一请求并发重放（数十并发），观察状态码与返回体。
4. 对比余额变化与领取记录，确认重复到账；控制频率避免触发风控。

## PoC

无 PoC（原文未提供完整请求）。请求形态：

```
GET /share/share-fudai-award?uid=<uid>&id=<活动id>&level=<等级>&session=<会话> HTTP/1.1
```

并发重放后所有请求均返回 200，返回 JSON 中的 coin 字段随成功次数增长。

## 变体与关联

- 优惠券领取并发叠加（见关联卡）：同一原语（领取无幂等）在不同业务上的表现。
- 若接口同时缺少“活动已结束”校验，单次请求即可重复领取，无需并发。
- 马甲包跨包接口碰撞可扩大隐藏活动接口面（见关联卡）。

## 检测与防御

- 下架活动时同步下线接口；对历史接口统一鉴权并保留开关。
- 领奖使用幂等键/唯一索引（uid+活动id+档位）或数据库原子更新（`UPDATE ... WHERE claimed=0`），必要时加分布式锁。
- 发奖与领取记录置于同一事务；对单账号领奖次数与并发做限流与告警。
