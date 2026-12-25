---
id: web-generic-payment-transfer-negative-amount-balance-check-bypass
title: 转账二维码 amount 改为负数绕过余额校验：发送方余额反向增加、收款方余额变负
type: scenario
domain: web
path: web/generic
technique: transfer-negative-amount-balance-check-bypass
tags:
- web
- business-logic
- payment
- transfer
- negative-amount
- qr-code
- balance
- parameter-tampering
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:35:34+08:00'
  notes: 已对照原文与9张图片核对；二维码amount明文可改、发送1000与收款1000000均被Don t cheat拦截、改-1000000后收款方-999500发送方1000500与图片一致；proof/hash未绑定金额
url: /docs/web/generic/web-generic-payment-transfer-negative-amount-balance-check-bypass/
draft: false
kb_aliases:
- 负数转账
- 负金额转账
- 二维码金额篡改
- 余额校验负数绕过
- 收款方余额变负
---

## 一句话结论

转账/收款二维码里的 `amount` 明文由客户端携带且可编辑，服务端只用"当前余额 >= 转账金额"做校验；把 `amount` 改成负数后该条件恒成立，记账时 `发送方余额 -= amount` 变成加钱、`收款方余额 += amount` 变成扣钱，发送方余额即可无成本反向增加（原文从 500 涨到 1000500 达成领取条件）。

## 原理

- **金额随二维码在客户端流转**：二维码内容形如 `username=<收款人>&amount=100&proof=<base64>&hash=<hex>`，`amount` 是明文字段，扫码端/中间人可直接改写。
- **校验是带符号比较**：服务端检查"发送方当前余额是否大于（等于）转账金额"。金额为负时 `balance >= amount` 对任何非负余额恒真，校验被绕过；原文在发送端输入超过余额的 1000 会被 `Don't cheat!` 拦截，但把二维码里的 amount 改为 -1000000 后接收端成功。
- **记账沿用同一个带符号数**：转账逻辑对发送方做 `balance -= amount`、对收款方做 `balance += amount`。`amount` 为负时，发送方扣负数等于加钱，收款方加负数等于扣钱——原文收款方余额变为 -999500，发送方变为 1000500。
- **proof/hash 未绑定金额**：原文把 `amount` 改动后，`proof` 与 `hash` 保持原值仍能成功收款，说明防篡改字段没有覆盖金额或在收款侧未校验；即使有签名，签名不覆盖 amount 时同样可改。
- **危害**：可无成本增加自己余额，再经提现/兑换/达标领奖变现；收款方余额为负可能引发对账错误或债务转移。

## 触发条件

- 存在转账/收款（P2P 或商户）功能，金额由客户端二维码或请求参数携带。
- 服务端以"余额 >= 金额"一类带符号比较作为唯一校验，未要求金额为正整数/未做上下限。
- 记账使用客户端提交的带符号金额，而非服务端计算的绝对值。
- 金额签名字段（proof/hash/sign）未绑定 amount 或未在收款侧校验。

## 利用步骤

1. 注册两个账号（发送方 A、收款方 B）。
2. 用 A 生成一笔小额转账二维码，解码得到 `username=B&amount=100&proof=...&hash=...`。
3. 把 `amount` 改为负数（如 `-1000000`），`proof`/`hash` 保持不变，重新生成二维码图片。
4. 用 B 的账号扫码收款；服务端校验通过后，A 余额增加、B 余额变为负数。
5. 回到 A 的账户确认余额达到目标（如 >1000000），领取奖励/提现。

## PoC

```text
# 原始二维码内容
username=bob001&amount=100&proof=MHp0dPkn...&hash=a7dc02e0...

# 篡改后：amount 改为负数，proof/hash 不变
username=bob001&amount=-1000000&proof=MHp0dPkn...&hash=a7dc02e0...
```

原文结果：收款方提示 `You received $-1000000 from bob001. $-999500 is in your account now.`，发送方余额 1000500 并显示奖励。

## 变体与关联

- 购物车负数量抵消订单金额：负数商品行抵消高价商品，见 [[web-generic-payment-negative-quantity-offset]]。
- APP 接口金额正负号翻转（需先复刻硬编码签名）：见 [[web-generic-auth-app-hardcoded-sign-amount-sign-flip-coin]]；本卡无需签名复刻，问题出在余额比较与记账符号。
- 其他变体：金额改为 0 或小数精度差、转账给自己、并发重放同一笔负数交易、收款方余额不校验下限。
- 边界：服务端强制 `amount > 0`、使用无符号类型/定点数、按服务端订单金额记账、签名覆盖金额并校验时，本链不成立。

## 检测与防御

- **服务端**：金额只接受正整数（含上限与精度校验）；收付方向与金额由服务端计算或从已签名订单读取，不信任客户端二维码内容。
- **签名**：proof/hash/sign 必须覆盖 amount 等全部业务字段并在使用前校验；使用服务端密钥。
- **记账**：双录/对账校验，余额变更前后做不变量检查（余额不得为负、总额守恒）；对负数金额、余额异常跳变告警。
- **检测**：二维码/请求中出现负 amount；收款方余额变为负数；同一账号短时间内余额大幅增加。
