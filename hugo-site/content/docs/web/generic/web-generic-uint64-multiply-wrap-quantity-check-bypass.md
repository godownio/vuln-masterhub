---
id: web-generic-uint64-multiply-wrap-quantity-check-bypass
title: 批量兑换用 uint64 校验 num*5<=持有数：num=2^64/5+1 使乘积回绕为 4 通过检查，一次换得 3.68e18 个高价值物品
type: scenario
domain: web
path: web/generic
technique: uint64-multiply-wrap-quantity-check-bypass
tags:
- web
- business-logic
- integer-overflow
- uint64
- multiply-overflow
- purchase
- wrap-around
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:42:26+08:00'
  notes: 已对照原文核对：num*5<=持有数 的推测逻辑、num=3689348814741910324 使 num*5 回绕为 4、前置 1000 线程并发抢购 buylt 与 go_iris_cookie 端点均来自原文；PoC 请求体字段名原文未给已注明按实际调整；未独立复现。
url: /docs/web/generic/web-generic-uint64-multiply-wrap-quantity-check-bypass/
draft: false
kb_aliases:
- uint64 乘法上溢绕过数量校验
- num*5 回绕为 4
- 2^64/5+1
- 无符号整数溢出兑换
- 批量购买数量溢出
---

## 一句话结论

批量兑换接口以无符号 64 位整数计算 `num * 5 <= 持有低阶物品数` 作为校验，通过后直接 `高阶物品 += num`；取 `num = 2^64 // 5 + 1 = 3689348814741910324`，`num * 5` 在 uint64 中回绕为 `4`，`4 <= 5` 成立，于是用 4 个低阶物品换到 3.68×10^18 个高阶物品，足以购买 flag。

## 原理

- **无符号定长整数乘法回绕**：`num = 2^64 // 5 + 1` 时 `num * 5 = 2^64 + 4`，在 uint64 中按模 2^64 截断为 `4`。
- **校验只看回绕后的乘积**：若逻辑为 `if (num * price <= held) { high += num; }`，比较的是回绕后的 4 与持有数（≥5），检查通过，而奖励累加用的是原始 `num`（回绕不影响加法直接赋值），一次得到约 3.68e18 个高阶物品。
- **类型推断**：逐个测试数量反馈——买 2 个提示“低阶物品不足”，买 -1 或 99999999999999999999（超过 2^64-1）提示“数量非法”，符合 uint64 的取值范围与负值拒绝特征（原文据此推测代码为 `var num uint`，Go 风格）。
- **前置条件**：需要持有 ≥5 个低阶物品；正常限购 5 个时先用并发请求（条件竞争）买超限，见关联卡。
- 与“单价×数量使总价溢出变小”的经典店铺溢出不同：这里的乘法结果是与「持有数量」比较的门槛条件，回绕目标是让条件成立而非让金额变小。

## 触发条件

- 兑换/合成/批量购买接口的数量参数为无符号定长整数（uint32/uint64），且以 `数量 * 单价(或倍率) <= 持有数` 形式校验。
- 乘法结果无溢出检查，校验用回绕值，而后续发放/扣减使用原始数量。
- 数量上限只检查类型范围（如拒绝负数、拒绝 > uint64 的数），没有业务上限。
- 攻击者持有少量低阶物品与普通账号。

## 利用步骤

1. 观察批量兑换接口对不同数量的反馈：负数/超大数（超 2^64-1）报“数量非法”，超持有量报“物品不足”，推断 uint64 与 `num * 5 <= 持有` 逻辑。
2. 正常限购时先用多线程并发提交换/买请求，凑到至少 5 个低阶物品。
3. 计算 `num = 2^64 // 5 + 1 = 3689348814741910324`，此时 `num * 5 mod 2^64 = 4`。
4. 提交 `num = 3689348814741910324`，校验通过，获得 `num` 个高阶物品。
5. 用高阶物品兑换/购买 flag。

## PoC

```python
i = 2**64 // 5 + 1          # 3689348814741910324
j = i * 5 % 2**64           # 4
assert j == 4 and j <= 5
```

```http
POST /buylt HTTP/1.1
Cookie: go_iris_cookie=<会话>
Content-Type: application/x-www-form-urlencoded

num=3689348814741910324
```

（`buylt` 端点与 Cookie 名来自原文；数量参数名与校验公式 `num * 5 <= 持有数` 为原文对反馈的推测，原文未给服务端源码，请求体字段名按实际抓包调整。）

前置的条件竞争（多线程同时提交购买，突破 5 个的限购）脚本（原文）：

```python
import requests, threading
url = "http://target/"
s = requests.Session()
def post(qs):
    s.post(url + qs, headers={'Cookie': '<会话>', 'Content-Type': 'application/x-www-form-urlencoded'})
ts = [threading.Thread(target=post, args=('buylt',)) for _ in range(1000)]
[t.start() for t in ts]; [t.join() for t in ts]
```

## 变体与关联

- 前置条件竞争：[[web-generic-race-condition-purchase-limit-concurrency-bypass]]（并发绕过购买数量上限，凑足 5 个低阶物品）。
- 同类整数溢出业务逻辑：[[web-generic-purchase-quantity-integer-overflow-price-wrap]]（单价×数量回绕使总价变小）、[[ctf-pwn-store-price-multiply-int32-overflow-negative-balance]]（32 位有符号乘法上溢为负）、[[web-generic-business-logic-ticket-price-2pow32-truncation-free-ticket]]（取值低位截断）。
- 变体：倍率为 p 时取 `num = 2^64 // p + (1 若整除…)`，使 `num * p mod 2^64` 为最小满足校验的值；32 位无符号同理用 2^32。
- 边界：服务端做乘法溢出检查/用大数（Python Decimal）/限制数量上限后失效。

## 检测与防御

- 检测：数量字段出现接近 2^64/2^32 边界的值（如 3689348814741910324、4294967296）；同一账号短时间内大量并发兑换请求；单次兑换发放数量异常巨大。
- 防御：数量做业务上限校验（如 ≤ 1000）；乘法用防溢出算术（检查 `num > UINT64_MAX / price`）；校验用除法或高精度计算；对限购做原子扣减与行锁。
