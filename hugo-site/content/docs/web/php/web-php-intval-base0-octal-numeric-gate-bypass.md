---
id: web-php-intval-base0-octal-numeric-gate-bypass
title: PHP intval($num,0) 八进制解析绕过数字门禁：?num=010574 同时满足松散比较 !=4476 与 intval(...,0)==4476
type: scenario
domain: web
path: web/php
technique: php-intval-base0-octal-numeric-gate-bypass
tags:
- php
- type-juggling
- loose-comparison
- intval
- octal
- numeric-gate
- blacklist-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1097
  verified_at: '2026-12-12T23:30:11+08:00'
  notes: 已对照原文与9张截图核对；原文 PHP 代码 intval($num,0)==4476、$num==4476 拦截、[a-z]i 黑名单与 ?num=010574 一致；八进制 010574=4476、十进制语义 10574 过弱比较推算正确；标题/别名/正文无比赛名（原文标题含比赛名但未带入卡）；无版本未填 affected_versions；与科学计数法卡为不同机制
url: /docs/web/php/web-php-intval-base0-octal-numeric-gate-bypass/
draft: false
kb_aliases:
- intval base 0 八进制
- num=010574
- PHP 八进制绕过
- intval($num,0) 绕过
- 数值门禁八进制绕过
- 010574 = 4476
---

## 一句话结论

当入口先用 `$num == 4476` 拦住直接传目标值、再用 `intval($num, 0)` 与目标值比较放行时，提交 `num=010574` 即可绕过：`"010574"` 作为十进制数值是 10574，不等于 4476；而 `intval("010574", 0)` 看到前导 0 按八进制解析，得到 4476，从而进入放行分支。

## 原理

- **intval 的第二个参数是进制**：`intval($str, 0)` 会根据字符串前缀自动识别进制——`0x` 开头按十六进制、`0b` 开头按二进制、`0` 开头按八进制，其余按十进制。`010574` 前导 0 触发八进制解析，`1*8^4 + 0 + 5*8^2 + 7*8 + 4 = 4476`。
- **松散比较用的是十进制语义**：`"010574" == 4476` 中字符串是纯数字串，PHP 按十进制数值 10574 比较，结果为 false，因此第一个 `die()` 不触发。
- **字母黑名单进一步排除其他进制写法**：正则 `/[a-z]/i` 拦截字母，`0x117C`（十六进制）和 `0b1000101111100`（二进制）都因含 x/b 被拒；八进制只用数字 0-7，可安全通过。
- **为什么成立**：同一份输入在「比较」与「解析」两处走了不同的进制语义——比较按十进制字符串，解析按前导 0 的八进制。只要代码同时使用宽松比较和 `intval(...,0)`，这两个语义就出现可被利用的差异。

## 触发条件

- PHP 代码用 `intval($input, 0)`（或等价的前缀自动进制解析）把用户输入转成整数，并与目标值比较后进入敏感分支。
- 在此之前存在 `$input == <目标值>`、`in_array($input, ...)` 等非严格比较，或对目标值本身的字面黑名单。
- 输入以字符串形式进入（GET/POST 参数），且黑名单未拦截数字与前导 0。

## 利用步骤

1. 阅读入口逻辑：确认「拦住直接目标值」的比较是宽松比较（`==`），放行判断使用 `intval($num, 0)`。
2. 将目标值转换为八进制字面量：以 PHP 为例 `4476` → `010574`（可用 `decoct(4476)` 快速求得）。
3. 提交 `?num=010574`：宽松比较按十进制 10574 判定不相等，黑名单无字母可拦，`intval(...,0)` 按八进制得到 4476，进入成功分支。
4. 若黑名单拦字母但允许其他字符，可测试变体：多补前导 0（`0010574`）、八进制范围内的其他写法；若允许字母则测试 `0x117C`/`0b...` 等 base-0 其他进制。

## PoC

脆弱代码模式：

```php
<?php
include("flag.php");
highlight_file(__FILE__);
if(isset($_GET['num'])){
    $num = $_GET['num'];
    if($num==4476){ die("no no no!"); }          // 十进制语义：010574 != 4476
    if(preg_match("/[a-z]/i", $num)){ die("no no no!"); } // 无字母
    if(intval($num,0)==4476){ echo $flag; }       // 八进制语义：010574 == 4476
}
```

请求：

```http
GET /?num=010574 HTTP/1.1
Host: target
```

`intval("010574", 0) === 4476`；同时 `"010574" == 4476` 为 false，正则 `/[a-z]/i` 不匹配。

## 变体与关联

- 同族数值门禁绕过：`web-php-scientific-notation-numeric-gate-bypass`（科学计数法长尾数同时过 is_numeric/松散比较/数字黑名单）、`web-php-loose-numeric-prefix-score-bypass`（`300abc` 数值前缀）、`web-php-strpos-eq-zero-false-compare-waf-gate-bypass`（strpos 返回值与 0 的弱比较）等，均利用 PHP 比较/解析语义差异。
- 变体：base-0 的十六进制 `0x117C`、二进制 `0b1000101111100` 同样等于 4476，但会被字母黑名单拦截；字母黑名单缺失时可直接使用。
- 变体：`intval` 省略第二参数或写死 10 时按十进制，`010574` 会得到 10574，不能绕过；漏洞前提是显式传 0。
- 关联：`web-php-json-encode-inf-false-jsondecode-null-strict-bypass` 等 PHP 类型语义差异类卡片。

## 检测与防御

- 不要对不可信输入使用 `intval($x, 0)`；统一用 `intval($x, 10)` 或 `(int)$x` 按十进制解析，并在规范化后再做严格比较（`===`）。
- 用 `ctype_digit((string)$x)` 或正则 `^[0-9]+$` 校验输入只含十进制数字；比较目标值时使用严格类型比较，避免宽松比较与解析语义不一致。
- 审计特征：搜索代码中的 `intval(` 第二参数为 0 的调用、与其配套的 `==` 目标值比较、数字/字母黑名单；对业务中的金额、ID、权限位等数值门禁重点检查。
- 检测请求：参数值以 0 开头且长度异常、十六进制/二进制前缀、与业务值不同的字面量却能进入成功分支的访问日志。
