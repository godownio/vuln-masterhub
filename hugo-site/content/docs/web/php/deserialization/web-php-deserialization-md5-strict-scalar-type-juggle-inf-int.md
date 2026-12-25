---
id: web-php-deserialization-md5-strict-scalar-type-juggle-inf-int
title: PHP 反序列化 __destruct 校验"值严格不等但 md5 相等"：用 INF/整数让字符串与非字符串的 md5 输入同形
type: scenario
domain: web
path: web/php/deserialization
technique: php-md5-strict-compare-scalar-string-coercion-bypass
tags:
- web
- php
- deserialization
- md5
- type-juggling
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:39:20+08:00'
  notes: 已对照原文核对；INF/123 与字符串拼接串严格不等但 md5 相等、序列化 d:INF;、NAN 字符重复不可用均与原文一致，标题别名正文无比赛名
url: /docs/web/php/deserialization/web-php-deserialization-md5-strict-scalar-type-juggle-inf-int/
draft: false
kb_aliases:
- md5 强比较 INF 绕过
- md5 数字字符串同形绕过
- PHP 类型混淆 md5 ===
- strlen 长度限制下的 md5 绕过
---

## 一句话结论

当 `__destruct`/`__wakeup` 要求两个值"严格不等（`!==`）但 `md5()` 结果全等"，且其中一侧被固定为字符串（如三段拼接串 `$dsb`）时，让另一侧取**非字符串标量** `INF`（或整数）：`md5()` 会把 float/int 隐式转成字符串再哈希，`md5("INF")` 与 `md5(INF)` 相同，而 `"INF" !== INF` 因类型不同恒真；在"三段字符互异且总长 ≤3"的约束下，`INF` 恰好满足（`NAN` 有重复字符不可用），整数 `123` 对 `"123"` 同理。

## 原理

- **PHP 松散类型下的隐式转换**：`md5()`、`strlen()` 等字符串函数接受任意标量，会先把 int/float 转成其字符串形式再处理。`md5(123)` 等价于 `md5("123")`，`md5(INF)` 等价于 `md5("INF")`（`strlen(INF)` 同样按 `"INF"` 计为 3）。
- **严格比较只看类型与值**：`"123" !== 123`、`"INF" !== INF` 均为 true（类型不同），因此"值不相等"的前置条件与"哈希相等"可以同时满足——这正是弱比较 `==` 之外的另一条绕过路径：不靠 `0e` 碰撞、不靠数组 null，而靠**同一字符串形态的两种类型**。
- **为什么必须是标量而不是数组/对象**：本场景中另一侧是拼接出的字符串，`md5($dsb)` 是正常哈希值而非 null；若把 `$ctf` 设为数组，`md5()` 得到 null 且不会等于字符串哈希（PHP 8 还会直接抛 TypeError），所以数组绕过在此不成立。
- **长度与互异约束**：校验常同时要求 `strlen($dsb) <= 3`、`strlen($ctf) <= 3`，且 `$dsb` 由三个互不相同的单字符组成。`NAN` 由 N、A、N 组成（N 重复）不满足互异；`INF` 三字符互异且长度为 3，并可序列化为 `d:INF;`（`serialize(INF)` 即如此），是天然选择。整数如 `123` 与字符串 `"123"` 也可，但不受互异限制约束。

## 触发条件

- 存在 `unserialize($_GET[...])` 之类的反序列化入口，魔术方法（`__destruct`/`__wakeup`）中做校验后读 flag/执行动作。
- 校验条件同时包含：`$a !== $b`（严格不等）与 `md5($a) === md5($b)`（严格相等），其中至少一侧是字符串。
- PHP 版本不限（标量隐式转字符串在各版本一致）；若两侧都是对象则需换 `__toString` 思路。

## 利用步骤

1. 审计魔术方法：确认 `d/s/b` 被 `(string)` 强转后拼接成 `$dsb`，且 `$dsb !== $ctf` 为严格比较、`md5($dsb) === md5($ctf)` 为严格相等，另有 `strlen($dsb) <= 3`、`strlen($ctf) <= 3` 与三字符互异约束。
2. 选择标量：`$dsb = "INF"`（由 `d='I'`、`s='N'`、`b='F'` 拼出，互异且长度 3），`$ctf = INF`；或无互异约束时用 `$dsb="123"`、`$ctf=123`。
3. 用 PHP 生成序列化串：`serialize()` 会把 float INF 写成 `d:INF;`，`urlencode` 后作为参数提交。
4. 反序列化触发 `__destruct`，条件全部满足后读取 flag。

## PoC

```php
<?php
class Demo {
    private $d = 'I';
    private $s = 'N';
    private $b = 'F';
    private $ctf = INF;      // 或 $ctf = 123; 配 d/s/b = '1','2','3'
}
echo urlencode(serialize(new Demo()));
// 生成的串中 $ctf 为 d:INF;，提交到 unserialize 入口即可
```

校验等价的本地验证：

```php
var_dump("INF" !== INF);          // true
var_dump(md5("INF") === md5(INF)); // true
```

## 变体与关联

- **数组 null 绕过**：`a[]=1&b[]=2` 让两侧 `md5()` 都得 null，但要求两侧都可被传成数组、且没有"一侧固定为字符串"的限制，见 [[web-generic-auth-php-md5-array-strict-comparison-bypass]]。
- **对象 `__toString` 绕过**：两侧传同行构造的 `Error`/`Exception`，字符串形态相同而对象不相等，见 [[web-php-deserialization-error-exception-tostring-hash-bypass]]。
- **弱比较 0e 碰撞**：`md5(...)==md5(...)` 用 `0e` 数字串，属 `==` 场景；本卡针对 `===` 与固定字符串一侧。
- **边界**：若校验用 `is_string()` 强制类型或 `hash_equals()` 比较哈希，则本手法失效；若 `md5($ctf)` 前先做了 `(string)` 强转且比较用 `!==`，`"INF" !== "INF"` 为假，也不再成立——必须确认另一侧保持非字符串类型。

## 检测与防御

- **检测**：反序列化参数中出现 `d:INF;`、`d:NAN;` 或数字型字段被放进期望字符串的位置；代码审计关注 `md5()` 与 `===`/`!==` 混用。
- **防御**：校验前对类型做强制约束（`is_string`）或统一转字符串后再比较；哈希比较用 `hash_equals()`；反序列化入口使用签名/白名单，禁止用户直接控制 `unserialize` 输入；不要把 `md5` 当安全比较。
