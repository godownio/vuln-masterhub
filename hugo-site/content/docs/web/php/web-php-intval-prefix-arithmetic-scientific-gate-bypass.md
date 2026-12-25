---
id: web-php-intval-prefix-arithmetic-scientific-gate-bypass
title: PHP 复合数值边界绕过：intval("2023e1") 按前缀得 2023，而 "2023e1"+1 按科学计数法得 20231，两处口径不一致
type: scenario
domain: web
path: web/php
technique: php-intval-prefix-vs-arithmetic-scientific-notation
tags:
- php
- type-juggling
- intval
- scientific-notation
- numeric-gate
- php5
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:34:39+08:00'
  notes: 已对照原文核对；已修正科学计数法数值为20230加1得20231；本地PHP7.3.4实测intval 2023e1 返回20230与卡一致；PHP5前缀语义依据原文环境响应头PHP5.5.38未本地复现属未验证点
url: /docs/web/php/web-php-intval-prefix-arithmetic-scientific-gate-bypass/
draft: false
kb_aliases:
- intval 科学计数法绕过
- year=2023e1
- intval 与算术转换不一致
- 复合数值边界绕过
- intval 前缀截断
---

## 一句话结论

当 PHP 门禁对同一个字符串做两次不同口径的整数判断（如 `intval($year) < 2024 && intval($year + 1) > 2025`）时，在 PHP 5 下提交 `year=2023e1` 可同时通过：`intval()` 按 C 的 `strtol` 语义只取数字前缀得到 2023，而 `+` 运算符把 `2023e1` 当完整科学计数法数值 20230、加 1 后 `intval` 得到 20231——同一输入在两处被解释成两个相差一个数量级的数。

## 原理

- **PHP 5 的字符串转整数有两套语义**：`intval($s)`（及 `(int)$s` 强转）对字符串使用 `strtol` 风格的前缀解析，遇到第一个非数字字符（这里是 `e`）就停止，`"2023e1"` → `2023`；而算术运算符 `+` 在转换数字字符串时使用完整的数值语义（`is_numeric_string` 支持指数），`"2023e1"` → `20230.0`。
- **门禁把两套语义拼在一个条件里**：`intval($year) < 2024` 看到 2023（通过上界）；`intval($year + 1)` 先做算术得到 20231 再取整（通过下界）。只要输入是「整数前缀 + e + 数字」的形态，且 `前缀 < 下界`、`前缀×10^位数 + 1 > 上界`，就能同时满足两个本应互相矛盾的条件。
- **PHP 7+ 已统一语义，此 payload 失效**：本地 PHP 7.3.4 实测 `intval('2023e1')` 返回 20230（完整数值转换），上述条件不再成立；原文利用环境的 HTTP 响应头显示 `X-Powered-By: PHP/5.5.38`，与该机制吻合。使用前必须确认目标 PHP 主版本。
- **为什么值得单列**：它不同于 0e 魔数（哈希弱比较）、`intval($x,0)` 八进制（进制前缀）和浮点长尾数（ulp 舍入）——这里利用的是「同一字符串在 intval 与算术/强转两条路径上的解析终点不同」，只要代码同时出现 `intval($x)` 和 `intval($x + n)` 这类复合条件就可能有同类空隙。

## 触发条件

- 目标运行 PHP 5.x（`intval` 采用前缀截断语义）。
- 门禁对同一用户输入分别做 `intval($x)` 与 `intval($x + n)`（或 `(int)$x` 与 `$x + n` 混用）的两段判断，中间隐含单调关系假设。
- 输入以字符串形式进入（GET/POST 参数），且未被强制规范化（如 `filter_var(..., FILTER_VALIDATE_INT)`、正则 `^\d+$`）。
- 目标 PHP 7+ 时该具体 payload 不成立，需要另找解析口径差异（如 `intval($x,0)` 与前导 0、浮点 ulp 等）。

## 利用步骤

1. 阅读门禁条件，找同一变量被两种方式转成数字参与比较的位置，列出两侧的期望区间（如左侧 <2024、右侧 >2025）。
2. 选择「整数前缀 + 科学计数法」写法：`<前缀>e<指数>`，使 `strtol` 只看前缀满足左侧区间，而完整数值 `前缀×10^指数 + n` 折回整数后满足右侧区间。
3. 在原题中 `2023e1` 即：`strtol`→2023<2024，算术 20230+1=20231>2025。
4. 提交参数进入 eval/敏感分支；PHP 7+ 环境下先用 `intval('2023e1')` 的小实验确认语义（返回 2023 才可用）。
5. 若被 `is_numeric`/正则拦截，可改用等价的指数写法变体（不同指数位数、尾随小数）并逐次验证两侧取值。

## PoC

门禁示例：

```php
if (intval($year) < 2024 && intval($year + 1) > 2025) {
    // 敏感分支
}
```

请求（PHP 5.x）：

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 11

year=2023e1
```

本地验证（PHP 7.3.4 为反例，说明版本边界）：

```text
php -r "var_dump(intval('2023e1'), intval('2023e1'+1));"
// PHP 7.3.4 输出 int(20230) int(20231) —— 左侧不再 <2024，payload 失效
// PHP 5.x 预期 int(2023) int(20231) —— 通过
```

## 变体与关联

- 变体：任意 `<整数前缀>e<数字>`；例如门禁 `intval($n)<100 && intval($n+1)>1000` 用 `n=99e2`（前缀 99<100，99×10²+1=9901>1000）。
- 变体：`intval($x)` 与 `(int)$x`、`$x|0`、`floor($x)` 等不同转换函数混用时，先确定各自对 `e` 的处理再构造。
- 关联：[[web-php-intval-base0-octal-numeric-gate-bypass]]（`intval(...,0)` 进制前缀差异）、[[web-php-scientific-notation-numeric-gate-bypass]]（浮点 ulp 舍入通过松散比较）同属 PHP 数值解析口径不一致家族；[[web-php-param-name-unclosed-bracket-dotted-key]] 为同批另一类解析差异（参数名规范化）。
- 边界：PHP 7+、键入前统一 `filter_var`/正则白名单、使用严格比较且只解析一次时失效。

## 检测与防御

- 检测：参数值出现科学计数法、十六进制/八进制前缀等非规范数字写法，而业务参数理应只有十进制整数；同一请求中门禁判断与业务使用对同一参数做多次不同转换的代码模式。
- 防御：只解析一次并以解析结果参与所有后续判断与业务逻辑；用 `filter_var($v, FILTER_VALIDATE_INT)` 或 `^\d{1,N}$` 白名单拒绝非规范写法；避免 `intval($x + n)` 这类「先算术再取整」的边界判断；升级 PHP 7+ 并回归测试数值门禁。
