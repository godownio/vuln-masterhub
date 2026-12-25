---
id: ctf-misc-restricted-charset-boolean-arithmetic-integer-construction
title: 受限字符集表达式构造整数：用元组比较 `((),()).__ge__(())` 得到布尔 1，加法串联与因数分解拼出任意目标数
type: scenario
domain: ctf
path: ctf/misc
technique: restricted-charset-boolean-arithmetic-integer
tags:
- ctf
- misc
- python
- expression
- restricted-charset
- boolean
- arithmetic
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:39:58+08:00'
  notes: 已对照原文与截图核对；白名单字符集与元组比较得True的技巧与原文一致；本地Python复现transform 9872生成表达式eval结果9872且字符全在白名单；属于受限字符集构造整数的原语卡
url: /docs/ctf/misc/ctf-misc-restricted-charset-boolean-arithmetic-integer-construction/
draft: false
kb_aliases:
- 布尔当 1 构造数字
- 元组比较构造整数
- __ge__ 布尔技巧
- 字符集受限算式
- 无数字表达式构造大整数
---

## 一句话结论

当交互式题目只允许用有限字符集（如 `+ - * / _ g e l t ( ) . ,`，没有数字、引号、字母 n）的表达式求值时，可以用 `((),()).__ge__(())` 得到布尔 `True`（元组比较，空元组不大于非空元组的大小关系恒成立），而 `bool` 是 `int` 的子类、`True` 可直接当 1 参与算术；把 n 个该表达式用 `+` 串联即得整数 n，再按因数分解用 `*`/`+` 组合，就能构造出任意目标整数。

## 原理

- **只靠允许字符即可得到布尔值**：`((),())` 是非空元组，`()` 是空元组；Python 元组比较按元素字典序，任一非空元组 > 空元组，因此 `((),()).__ge__(())` 恒为 `True`。表达式只用到 `( ) , . _ g e`，全部在题目白名单内。
- **布尔值就是整数**：`True == 1`、`False == 0`，且 `True + True == 2`；用 `+` 连接 k 个 `True` 即得 k，无需数字字面量。
- **用乘加控制长度**：把目标数 x 分解为 `a*b+c`（a 取 √x 附近的因子），分别用加法串表示 a、b、c，再拼成 `(a串)*(b串)+(c串)`，表达式长度约为 O(√x·len(单元)) 而不是 O(x)；对形如 99×100^60 的目标可继续分解为乘积形式（如 99 × (100^60) 用重复相乘构造）。
- **为什么成立**：求值方把用户表达式交给 Python `eval`；白名单只检查参数字符，不禁止属性访问与元组字面量，于是「比较运算 → 布尔 → 整数」这条类型转换链不在过滤者的威胁模型内。

## 触发条件

- 存在交互式表达式求值（`eval`/计算器服务/NC 交互题），对输入做字符白名单或黑名单，但允许 `(` `)` `,` `.` `_` 与字母 `g`、`e`（或等价的其它可拼出比较方法名的字符）。
- 目标要求提交某个（可能很大的）整数结果，或需要构造数字用于后续步骤。
- 求值环境未禁用属性访问/元组比较，且未对 `__ge__` 等 dunder 做关键字过滤。

## 利用步骤

1. 确认白名单字符，检查能否拼出某个返回布尔的方法调用（`((),()).__ge__(())`、`((),()).__lt__(())`、`().__str__()==()` 的等价比较等，按可用字符选择）。
2. 在本地验证该表达式确实求值为 `True`，且 `True+True` 为 2。
3. 用生成脚本把目标数 n 转换为「加法串」：`'+'.join(['((),()).__ge__(())']*n)`；较大目标先取因数 a≈√n，写成 `(a串)*(b串)+余数串`。
4. 把生成的表达式提交给交互服务；注意服务端可能有长度上限，先因数分解压缩长度，必要时把目标写成多因子乘积。
5. 若白名单含 `*` 与指数等价写法（`**`）可进一步缩短，但 `**` 需要两个 `*`，按白名单实测。

## PoC

```python
# 目标：仅用 + - * / _ g e l t ( ) . , 构造整数
def transform(x: int) -> str:
    f = lambda x: "+".join(["((),()).__ge__(())"] * x)
    a = int(x ** 0.5)
    b = x // a
    c = x - a * b
    a, b = f(a), f(b)
    if c == 0:
        return "({})*({})".format(a, b)
    return "({})*({})+({})".format(a, b, f(c))

expr = transform(9872)
assert eval(expr) == 9872
assert set(expr) <= set("+-*/_gelt(),.")   # 只含白名单字符
```

本地验证：`9872` 生成的表达式全部字符在白名单内且 `eval` 等于目标；`((),()).__ge__(())` 求值为 `True`，`True+True` 为 `2`。

## 变体与关联

- 变体：白名单不同可用其它比较方法（`__lt__`/`__le__`/`__eq__`/`__ne__`），或用 `len(str())`、`len(())` 等直接得到 0/1。
- 变体：需要负数时用 `-True`；需要除法/浮点时注意 Python 3 的 `/` 结果为 float，可配合 `//`（若白名单可用）。
- 变体：在 pyjail 场景中该原语常用于构造数字/索引参数；同类「比较得布尔再变整数」的写法还有 `~([]<[])`（False 取反得 -1，再配合 `abs` 得 1），见 [[binary-pwn-sandbox-escape-pyjail-short-builtins-chr-open-whitelist]]（chr 构串）、[[web-python-ssti-jinja2-length-arithmetic-number-construction]]（Jinja 长度算术构数）。
- 边界：求值方禁用属性访问、只接受纯数字结果、对表达式长度有严格上限，或白名单缺少 `.`,`_` 等必需字符时失效。

## 检测与防御

- 检测：提交内容全为括号/运算符/少量字母的异常表达式；出现 `__ge__`、`__lt__` 等 dunder 与元组字面量组合；响应中出现通过比较运算产生的大数结果。
- 防御：表达式求值改为只接受十进制整数正则（`^\d{1,N}$`）；禁用属性访问与下划线标识符；用 AST 白名单而非字符白名单；对交互提交加长度与结构限制。
