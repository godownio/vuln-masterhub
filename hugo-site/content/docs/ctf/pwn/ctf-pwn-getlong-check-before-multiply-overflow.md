---
id: ctf-pwn-getlong-check-before-multiply-overflow
title: 十进制输入解析溢出检查写在乘 10 之前：末位可越界，32 位 long 输入 3294967296 回绕为负数使余额反增
type: scenario
domain: ctf
path: ctf/pwn
technique: getlong-check-before-multiply-overflow
tags:
- ctf
- pwn
- integer-overflow
- parsing
- signed-wrap
- c
- business-logic
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T08:57:29+08:00'
  notes: 按原文核对：get_long 的 l>=LONG_MAX 检查在 l*=10 之前，输入 3294967296 在 32 位 long 下回绕为 -1000000000，与原文 exp 一致；32 位 long 系按 2^32-10^9 常量推断（卡内已注明 64 位 long 需另行构造）。原文无版本标注。
url: /docs/ctf/pwn/ctf-pwn-getlong-check-before-multiply-overflow/
draft: false
kb_aliases:
- get_long 溢出
- 解析整数溢出
- LONG_MAX 检查位置错误
- 末位溢出
- 十进制转换溢出
- 长整型溢出绕过
---

## 一句话结论

自定义输入函数 `get_long()` 形如 `while(is_digit(c)) { if(l >= LONG_MAX) { l = LONG_MAX; break; } l *= 10; l += c - '0'; c = getchar(); }`——溢出检查在“乘 10 加新位”之前：只要前缀（去掉最后一位）未达 LONG_MAX，最后一位仍会被乘进去而越界；在 long 为 32 位的目标上输入 `3294967296`（= 2^32 − 1000000000）会在最后一步变成 3294967296，返回 long 时回绕为 −1000000000，被当作负数时使 `cash -= bet` 变成加 10 亿，越过 `cash > 10^9` 的获胜阈值并拿 flag。

## 原理

- **检查时序错位（check-then-act 顺序错误）**：`if (l >= LONG_MAX)` 每次循环只在乘法开始前判断一次；当 `l` 还没到 LONG_MAX 时继续执行 `l = l*10 + digit`，这一步本身没有溢出保护，最后一位可以让结果越过 LONG_MAX。
- **宽度问题**：该漏洞依赖目标平台的 `long` 宽度。32 位 long 的 `LONG_MAX = 2147483647`：输入 `3294967296` 时前 9 位 `l = 329496729 < LONG_MAX` 通过检查，第 10 位执行 `329496729*10 + 6 = 3294967296`，已超 32 位有符号范围；无论 `l` 用 `uint64_t` 暂存后 `return (long)l` 截断，还是直接按 32 位 long 溢出，都得到 `-1000000000`。
- **为何能变有利**：业务把用户输入当“下注/扣款额”为负时，`cash = cash - bet` 反而增加（1100 − (−10^9) 量级）；配合猜数获胜或阈值判定（如 `cash > 1000000000`）即可满足获胜条件。原文 exp 在 3 次 PRNG 预测获胜后发送 `3294967296`，再猜中最后一轮拿到 flag。
- 若平台 long 为 64 位，同样思路需构造前缀 < 2^63−1、乘 10 后越过 2^63 的 19~20 位十进制数。

## 触发条件

- 程序把用户输入的十进制字符串转成定长整数（long/int），溢出检查写在乘法之前（或只检查前一位）。
- 目标平台 long 为 32 位（或输入足够长能超过 64 位 LONG_MAX）。
- 解析结果参与符号敏感计算：扣款/余额/数量/长度等，负值会带来有利结果。
- 原文服务端仅暴露交互接口，未给完整 main；exp 已实际拿到 flag。

## 利用步骤

1. 反编译/读源码定位 `get_long()`，确认 `l >= LONG_MAX` 检查在 `l *= 10; l += c - '0';` 之前。
2. 确定 long 宽度：32 位则 `LONG_MAX=2147483647`，构造 `n ∈ (2^31, 2^32)` 的十进制串；取 `n = 2^32 − 10^9 = 3294967296`（返回 −1000000000）。
3. 确认前缀 `< LONG_MAX`：`329496729 < 2147483647`，满足绕过条件。
4. 在游戏中把该值作为下注/扣款数额输入，使 `cash - bet = cash + 1000000000` 超过获胜阈值。
5. 结合 PRNG 预测（见关联卡）完成最后一次猜数，取回 flag。

## PoC

```c
/* 脆弱点（原文片段） */
long get_long() {
    printf("> ");
    uint64_t l = 0; char c = 0;
    while(!is_digit(c)) c = getchar();
    while(is_digit(c)) {
        if(l >= LONG_MAX) { l = LONG_MAX; break; }   /* 检查在乘之前 */
        l *= 10; l += c - '0';                       /* 最后一位可越界 */
        c = getchar();
    }
    while(c != '\n') c = getchar();
    return l;                                        /* 32 位 long: 3294967296 -> -1000000000 */
}
```

```text
输入: 3294967296
计算: 前 9 位 329496729 < LONG_MAX(2147483647) 通过检查
      第 10 位 329496729*10+6 = 3294967296 -> (long) 截断/溢出 = -1000000000
效果: cash - (-1000000000) = cash + 1000000000 > 10^9
```

## 变体与关联

- 同类整数溢出利用见 [[binary-pwn-signed-int-add-overflow-negative-check-bypass]]、[[web-generic-purchase-quantity-integer-overflow-price-wrap]]、[[ctf-pwn-store-price-multiply-int32-overflow-negative-balance]]。
- 同题第一处 bug（srand 种子随返回值泄漏）见 [[ctf-pwn-srand-seed-returned-as-cash-predict-rand]]。
- 变体：`atoi`/`strtol` 不检查 `errno == ERANGE`；用 `int` 暂存长度再与无符号比较；检查写成 `l > LONG_MAX/10` 但仍允许末位相等时越界。
- 边界：64 位 long 下 10 位串不溢出；若程序把返回值强转 `unsigned long` 或做范围校验则不成立。

## 检测与防御

- 使用 `strtoll`/`strtoull` 并检查 `errno == ERANGE` 与 `endptr`；或安全累加：`if (l > (LONG_MAX - digit) / 10) { 溢出处理 }` 再 `l = l * 10 + digit`。
- 业务层对金额/数量做范围校验（如 `0 < n <= 上限`），拒绝负数并检查乘法/加法溢出（`__builtin_mul_overflow` 等）。
- 检测：审计自定义 `get_long`/`read_int` 函数的检查位置、`LONG_MAX`/`INT_MAX` 与乘法顺序；fuzz 边界长度与 `2^31`/`2^32` 邻近输入。
