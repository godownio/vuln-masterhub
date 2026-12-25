---
id: ctf-pwn-store-price-multiply-int32-overflow-negative-balance
title: 商店结算 32 位有符号 int 乘法上溢为负：total_cost 回绕成负数，余额扣减变增加后买下高价商品
type: scenario
domain: ctf
path: ctf/pwn
technique: store-price-multiply-int32-overflow-negative-total
tags:
- ctf
- pwn
- integer-overflow
- signed-int
- two-complement
- business-logic
- c
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T08:57:33+08:00'
  notes: 按原文核对：源码片段与 exp 一致（4294868→int total_cost=-99296→余额 1100→100396>100000）；已将解区间上限 4295068 更正为 4294868（修正卡内算式）。与 web-generic-purchase-quantity-integer-overflow-price-wrap 同 sink 但入口/环境/PoC 不同，并列保留。原文无版本标注。
url: /docs/ctf/pwn/ctf-pwn-store-price-multiply-int32-overflow-negative-balance/
draft: false
kb_aliases:
- 购买乘积溢出
- 有符号 int 乘法回绕
- 补码溢出购物
- 商店整数溢出
- 总价变负余额增加
- two's complement 溢出
---

## 一句话结论

商店程序用 32 位有符号 `int` 结算仿制品购买：`int total_cost = 1000 * number_flags; if (total_cost <= account_balance) account_balance -= total_cost;`。把数量填成 `4294868`，乘积 `4,294,868,000` 超过 `INT_MAX` 按补码回绕为负数 `-99296`；负数总价总是 `<= account_balance`，且 `account_balance - (-99296)` 使余额从 1100 涨到 100396，足以买下 100000 的真 flag。

## 原理

- 32 位有符号 `int` 的范围是 `[-2147483648, 2147483647]`；`1000 * 4294868 = 4294868000 = 2^32 - 99296`，按 32 位补码回绕为 `-99296`。
- 判断 `total_cost <= account_balance`（`-99296 <= 1100`）恒真，于是走扣款分支；`account_balance -= total_cost` 等价于 `account_balance + 99296`（1100 → 100396），余额不减反增。
- 该值需满足两个条件：① `1000 * n > 2^31`（结果落在负数区间）；② `1100 - (1000n - 2^32) > 100000`。解不等式得 `2147484 <= n <= 4294868`，原文取 `4294868`。
- 漏洞成立依赖 C 有符号整数溢出的默认行为（x86 上回绕、未被编译器优化掉）与数量输入没有上限/正数校验。

## 触发条件

- 价格 × 数量用 32 位有符号 `int` 计算且未做溢出/上限检查。
- 数量由用户直接输入（`scanf("%d")` 等），无范围限制。
- 用同一 `int` 余额做 `balance - total_cost` 扣减，且存在需要更高余额才能购买的目标商品。
- 原文环境为交互式远端服务（`nc`），exp 已实际拿到 flag；原文仅给出关键源码片段与 exp。

## 利用步骤

1. 审计源码：找 `total_cost = 单价 * number_flags` 的乘法与 `account_balance = account_balance - total_cost`。
2. 列不等式：`n > 2^31/1000 ≈ 2147483.648` 且 `1100 - (1000n - 2^32) > 100000`，解得 `2147484 <= n <= 4294868`，选 `n = 4294868`（回绕为 -99296，余额变 100396）。
3. 交互：选购买仿制品（数量项），输入 `4294868`，观察余额上升。
4. 用新余额购买标价 100000 的真商品，服务端返回 flag。

## PoC

```c
/* 脆弱点（原文片段） */
if (auction_choice == 1) {
    int number_flags = 0;
    scanf("%d", &number_flags);
    if (number_flags > 0) {
        int total_cost = 0;
        total_cost = 1000 * number_flags;          /* 4294868*1000 = 4294868000 -> -99296 */
        printf("\nYour total cost is: %d\n", total_cost);
        if (total_cost <= account_balance) {       /* -99296 <= 1100 恒真 */
            account_balance = account_balance - total_cost;   /* 1100 - (-99296) = 100396 */
            printf("\nYour new balance: %d\n\n", account_balance);
        }
    }
}
```

```text
n = 4294868
1000 * n = 4294868000 = 2^32 - 99296  ->  int total_cost = -99296
account_balance = 1100 - (-99296) = 100396  (> 100000，可买真 flag)
```

## 变体与关联

- 同模式：Web 端购买数量金额回绕 [[web-generic-purchase-quantity-integer-overflow-price-wrap]]；手游内存改数量使单价×数量 32 位回绕 [[mobile-android-game-purchase-quantity-memory-edit-int32-overflow-currency]]；有符号加法溢出绕过校验 [[binary-pwn-signed-int-add-overflow-negative-check-bypass]]。
- 同文其他场景：十进制解析溢出 [[ctf-pwn-getlong-check-before-multiply-overflow]]、srand 种子泄漏 [[ctf-pwn-srand-seed-returned-as-cash-predict-rand]]。
- 边界：64 位 `long`/`uint64_t` 不成立；若乘法后检查 `total_cost < 0` 或使用 `unsigned` 比较则失效；编译器带 `-fwrapv`/无优化差异可能影响有符号溢出表现。

## 检测与防御

- 金额计算用 64 位或 BigInt，或使用 `__builtin_mul_overflow` 检查；对数量做上下限校验（`n > 0 && n <= max`）。
- 扣款前检查 `total_cost > 0 && total_cost <= account_balance`；余额与价格使用无符号类型并检查回绕。
- 检测：审计 `price * quantity` 形式的 32 位乘法、`%d` 接收无上限数量、`balance - cost` 扣减；对边界输入（2^31/单价 附近）做测试。
