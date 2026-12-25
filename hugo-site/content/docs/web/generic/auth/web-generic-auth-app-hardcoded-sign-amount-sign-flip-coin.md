---
id: web-generic-auth-app-hardcoded-sign-amount-sign-flip-coin
title: APP 硬编码签名密钥复刻后篡改金币/转账 amt 正负号：支出参数改正数刷余额
type: scenario
domain: web
path: web/generic/auth
technique: app-hardcoded-sign-amount-sign-flip-balance-inflate
tags:
- web
- api
- android
- signature
- business-logic
- parameter-tampering
- amount
- balance
- client-side-secret
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1232
  verified_at: '2026-12-14T08:10:11+08:00'
  notes: 已对照原文全文与截图核对：SignUtils.sortMapByKey后SignUtils.sign硬编码密钥（图07）、amt=100000&batchNo&coinType=1&friendId=-1&type=8&userId=15改包（图08）、响应goldenCoin=2100300与APP余额2,100,300,114（图08/09）均一致；原文称金币可兑换RMB或购物，危害成立
url: /docs/web/generic/auth/web-generic-auth-app-hardcoded-sign-amount-sign-flip-coin/
draft: false
kb_aliases:
- 金币刷取
- amt 参数篡改
- 转账金额正负号
- SignUtils 硬编码签名
- APP 签名复刻
- 余额增加逻辑漏洞
---

## 一句话结论

金币/转账类接口把金额 `amt` 的正负号交给客户端决定且不做范围校验；攻击者用 jadx 反编译 APP 找到硬编码签名密钥与签名算法（参数按 key 排序后调用 `SignUtils.sign(params, 密钥)`），离线复刻签名后，把正常"支出"对应的负值 `amt` 改为同值正数发送，服务端按正数给账户加金币，余额可从个位数刷到十亿级。

## 原理

- **签名可复算**：APP 的请求签名由客户端本地计算（案例中 `SignUtils.sortMapByKey(params)` 后 `SignUtils.sign(params, "<硬编码密钥>")`，签名放入请求参数 `sign`）。密钥内置在 APK 中，反编译即可拿到，签名因此不构成服务端信任根——任何人都能为任意篡改后的参数重算合法签名。
- **金额方向由客户端参数决定**：转账/金币操作接口同时接收 `amt`（金额）、`type`、`coinType`、`friendId`、`batchNo`、`userId` 等参数。正常转账 100 时客户端发送 `amt=-100`（支出），服务端直接把该值累加到余额；把 `amt` 改为 `+100000` 后，服务端按"收入"处理，余额反向增加。
- **为什么成立**：服务端业务层没有强制"操作类型/收付方向由服务端固定"、没有校验 `amt` 必须为负（支出）或必须为正（充值），也没有单笔/日累计上限与余额变更审计，导致客户端可以自选符号与数值。
- **危害**：金币可直接兑换 RMB 或购买商品（原文环境），等价于无成本造币，造成直接资金损失。

## 触发条件

- 目标 APP 的请求签名密钥硬编码在客户端，且签名算法可离线复刻（无服务端独有秘密参与）。
- 已注册登录账号，能抓包观察金币/转账接口参数。
- 服务端信任客户端提交的金额符号/大小，无正负校验、范围校验与风控。

## 利用步骤

1. 用 jadx/jd-gui 反编译 APK，全局搜索 `sign`、`SignUtils`、`md5`、`hmac`，定位签名函数与硬编码密钥。
2. 抓包观察业务接口参数（案例：`amt`、`batchNo`、`coinType`、`friendId`、`type`、`userId`、`sign`）。
3. 用 Python/Java 复刻签名：参数按 key 排序、拼接、按同样算法计算 `sign`。
4. 构造 `amt` 为正数的请求（如 `amt=100000`），重算签名后发送；观察响应中 `goldenCoin` 等余额字段增加。
5. 在 APP 个人中心确认余额变化，按业务规则兑换或消费。

## PoC

```python
# 结构示意：签名密钥来自客户端逆向，占位符；仅在授权环境验证
params = {
    "amt": "100000",       # 正常支出为负数，这里改为正数
    "batchNo": "<batch>",
    "coinType": "1",
    "friendId": "-1",
    "type": "8",
    "userId": "<uid>",
}
sorted_kv = "&".join(f"{k}={params[k]}" for k in sorted(params))
sign = sign_like_client(sorted_kv, HARDCODED_KEY)  # 与 APP 内 SignUtils 相同的算法
params["sign"] = sign
# POST /api/.../coinOperator -> {"data":{"goldenCoin":2100300,...},"code":"000"}
```

## 变体与关联

- 签名复刻的通用手法见 [[web-generic-auth-client-recomputable-signature-forge]]、[[web-generic-auth-miniprogram-md5-charsort-sign-forgery]]；本卡的独立点在于签名只是前置，核心是金额符号/数值未做服务端校验。
- 变体：改数量/单价/积分字段（负数数量退货套现、单价改 0）；把 `type` 从消费改为充值；并发重放同一笔正数 `amt`。
- 关联：[[web-generic-auth-transfer-fromaccount-idor-balance-theft]]（另一类余额盗取：改 fromAccountId 越权扣款，与本卡改符号不同）。

## 检测与防御

- 服务端固定收付方向与操作类型，金额只接受服务端计算出的值；校验 `amt` 符号与上下限、单笔/日累计限额。
- 签名使用服务端独有密钥（HMAC-SHA256）并绑定设备/会话，客户端不得内置密钥；加时间戳 + nonce 防重放。
- 风控：监控余额突增、异常 `amt`、同账号高频金币操作；对兑换/提现加人工或二次校验。
