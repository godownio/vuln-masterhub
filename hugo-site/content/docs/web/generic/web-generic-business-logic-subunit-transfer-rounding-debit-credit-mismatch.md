---
id: web-generic-business-logic-subunit-transfer-rounding-debit-credit-mismatch
title: 转账金额小于最小记账单位（1e-8）时舍入不一致：扣款方截断为 0、入账方进位 1 单位凭空增发余额，自转账（source=target）同样成立
type: scenario
domain: web
path: web/generic
technique: subunit-transfer-rounding-debit-zero-credit-one-inflation
tags:
- web
- business-logic
- finance
- rounding
- precision
- transfer
- balance-inflation
- self-transfer
- crypto-exchange
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:48:47+08:00'
  notes: 已对照原文全文与 img01-08 核对：img02 初始 account1=100000.00000006、account2=0，img03/04 正常转 0.00000001 后 100000.00000005 / 0.00000001，img05/06 转 0.000000005 后源不变、目标 0.00000002，img07/08 转 0.00000002 回源后 100000.00000007 / 0 且净增 0.00000001，均与卡一致；正文自转账变体（source==target、amount=0.000000005 使 100000.00000007→100000.00000008）与无频率限制/免密码的放大条件照录原文；原文「四舍五入成0.000000001」为笔误（实际入账 0.00000001），卡内按实测数据写 1e-8 正确；「条件竞争绕每日限额」原文明确为理论说法，卡内已标注未演示且未建卡。未验证点：未复跑接口；扣款/入账具体取整函数原文未给，截断/进位为据实测的推断。dedup 与 web-generic-payment-rounding-differential-recharge 为充值渠道 vs 站内转账两侧取整，非同链；候选均 related/new。
url: /docs/web/generic/web-generic-business-logic-subunit-transfer-rounding-debit-credit-mismatch/
draft: false
kb_aliases:
- 转账舍入凭空增发
- 0.000000005 转账余额增加
- 小于最小单位的转账
- 自转账舍入漏洞
- sourceaccount targetaccount 舍入不一致
- satoshi 精度舍入
- 转账四舍五入逻辑漏洞
---

## 一句话结论

加密货币交易所的账户转账接口按小数记账，但转账金额可以小于最小记账单位（0.00000001，1e-8）：一笔 0.000000005 的转账在扣款侧被截断成 0.00000000（源账户余额不变）、在入账侧被四舍五入进位成 0.00000001（目标账户 +1e-8）；两个受控账户来回转一笔再转回主账户，就把凭空多出的 0.00000001 洗进主账户（内部转账还无每日次数限制、无需密码，可无限重复）。修复后作者又发现变体：`sourceaccount == targetaccount` 的自转账不做校验，用同样的 0.000000005 自转账直接让余额 +0.00000001。

## 原理

- **账本精度与亚精度输入**：XBT 记账精度 1e-8（8 位小数，1 satoshi）。金额 `0.000000005`（5e-9）低于最小单位，接口未校验小数位数便接受。
- **两侧舍入方向不一致**：扣款逻辑对源账户做减法时把 5e-9 截断/向下取整为 0.00000000 → 源余额不变；入账逻辑对目标账户做加法时把同一笔 5e-9 round half-up 成 0.00000001 → 目标 +1e-8。两边对同一金额用了不同的取整方式，守恒被打破，净增 1 个最小单位。
- **文章实测数据**：
  - 初始：account1 = 100000.00000006，account2 = 0
  - 正常转 0.00000001：account1 = 100000.00000005，account2 = 0.00000001
  - 转 0.000000005：account1 仍为 100000.00000005（不变），account2 = 0.00000002（+0.00000001）
  - account2 转 0.00000002 回 account1：account1 = 100000.00000007，account2 = 0 → 净增 0.00000001 XBT
- **放大条件**：内部账户间转账无每日次数上限、不需要密码/二次确认，可反复执行无限增发。
- **自转账变体**：`sourceaccount` 与 `targetaccount` 填同一个账户没有任何限制；0.00000001 自转无变化，但 0.000000005 自转时"源扣 0、目标加 1e-8" → 余额直接 +0.00000001（示例 100000.00000007 → 100000.00000008），不需要第二个账户。

## 触发条件

- 转账接口接受高于记账精度的小数金额（无最小金额/小数位校验）。
- 扣款与入账分别对金额取整且方向不一致（一侧截断/floor，另一侧 round/ceil）。
- 允许自己给自己转账（或可自建两个账户互转）。
- 内部转账缺少频率限制、密码等二次校验（放大；文章另提"条件竞争绕每日限额"仅为理论说法，未演示）。

## 利用步骤

1. 准备两个受控账户，至少一个有余额；先正常转一笔 0.00000001 确认金额单位与落账行为。
2. 从 account1 转 0.000000005 到 account2：源账户余额不变，目标账户 +0.00000001。
3. 把 account2 累积的金额转回 account1：主账户净增 0.00000001。
4. 重复步骤 2–3，无次数限制地持续增发（文章提醒若提现时有反欺诈可能失败）。
5. 修复后变体：对同一账户自转账（source = target = 自己的 uuid）amount=0.000000005，余额直接 +0.00000001。

## PoC

```http
PUT /api/user/accounts/transfer HTTP/1.1
Host: <target>
Content-Type: application/json

{"name":"Default Wallet Name","bitcoinAddress":"","allBitcoinAddresses":[],"id":"transfer","sourceaccount":"<account1-uuid>","sourcepwd":"","targetaccount":"<account2-uuid>","targetpwd":"","currency":"XBT","amount":"0.000000005"}
```

```http
GET /api/user/accounts HTTP/1.1
Host: <target>

# 转账前: {"currencyCode":"XBT","balance":100000.00000007,"available":100000.00000007,"onDeposit":0}
# 自转账变体（sourceaccount = targetaccount = 同一 uuid，amount=0.000000005）后:
#         {"currencyCode":"XBT","balance":100000.00000008,"available":100000.00000008,"onDeposit":0}
```

## 变体与关联

- 关联：[[web-generic-payment-rounding-differential-recharge]]（充值场景：支付渠道与后台取整差异，实付 0.01 入账 0.02；本卡是站内转账扣/入两侧取整不一致，无需真实支付即可凭空增发）；[[web-generic-checkout-float-quantity-zero-total]]（浮点数量使订单金额归零，同属精度/类型导致的金融逻辑缺陷）；[[web-generic-business-logic-ticket-price-2pow32-truncation-free-ticket]]（整数截断价格归零）；[[blockchain-defi-batchswap-rounding-direction-inconsistency-arbitrage]]（链上 AMM 舍入方向不一致套利）。
- 变体：亚精度金额出现在手续费计算、汇率换算（RUB→USD）、多币种兑换等不同环节；同账户划转/自转账未校验 source≠target。
- 边界：若接口校验金额小数位 ≤ 账本精度、有最低转账金额、或扣/入使用同一舍入函数（守恒），则不成。

## 检测与防御

- 防御：金额内部一律用整数最小单位（satoshi）表示并在解析入口拒绝超过精度的输入；扣款与入账使用同一舍入规则并保证守恒（先扣后加、差额为 0）；禁止 sourceaccount == targetaccount；给内部转账加频率限制与二次确认。
- 检测：金额字符串小数位超过账本精度的请求；高频小额内部转账与自转账；对账时总余额与流水/发币总量不符。
- 响应：对账回滚异常增发、冻结相关账户并修复舍入逻辑。
