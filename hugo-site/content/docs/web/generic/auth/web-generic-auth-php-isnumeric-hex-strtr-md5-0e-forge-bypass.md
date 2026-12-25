---
id: web-generic-auth-php-isnumeric-hex-strtr-md5-0e-forge-bypass
title: PHP 弱比较绕过：a=QNKCDZO（全大写 0e 魔数哈希）+ b=0x6156（is_numeric 认十六进制）+ strtr(≤4 字符) 把 md5 字母替换成数字，凑出两个 0e 数字串相等
type: scenario
domain: web
path: web/generic/auth
technique: php-isnumeric-hex-strtr-md5-0e-forge-bypass
tags:
- web
- php
- type-juggling
- md5
- magic-hash
- is-numeric
- strtr
- hex
- weak-comparison
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1335
  verified_at: '2026-12-16T22:33:11+08:00'
  notes: 已对照原文全文与21/22号截图核对：ctype_upper/is_numeric(0x 十六进制)/strlen===6 条件、QNKCDZO md5 值、0x6156 md5=0ec4899c94ada8d08a6ada8623c6ff01、strtr(cadf->1111)=0e148991941118108161118623161101（Python 复算一致）、最终请求参数 a=QNKCDZO&b=0x6156&m=cadf&n=1111 与原文截图一致；修正“md5 只含 c/a/d/f”表述为“除 0e 前缀外”，并修正循环范围表述；无 CTF 名称。
url: /docs/web/generic/auth/web-generic-auth-php-isnumeric-hex-strtr-md5-0e-forge-bypass/
draft: false
kb_aliases:
- is_numeric 十六进制 0x md5 绕过
- strtr 替换 md5 字母 0e
- 0x6156 弱比较
- QNKCDZO ctype_upper
- m=cadf n=1111
- PHP md5 strtr 0e 构造
- 六位数字 b 0e md5 爆破
---

## 一句话结论

当代码要求 `ctype_upper($a)`、`is_numeric($b)`、`strlen($b) <= 6`，再做 `md5($a) == strtr(md5($b), $m, $n)`（`|$m|,|$n| <= 4`）且 `$a !== $b`、`strlen($b) === 6` 时：取全大写魔法哈希串 `a=QNKCDZO`（md5 以 `0e` 开头且为纯数字），`b` 用 PHP 5 `is_numeric` 认可的十六进制串 `0x6156`（6 字符），它的 md5 `0ec4899c94ada8d08a6ada8623c6ff01` 除 `0e` 前缀外只含 c/a/d/f 四种字母，令 `m=cadf`、`n=1111` 用 `strtr` 把这些字母逐个替换成数字 1，得到另一个 `0e` 开头的纯数字串；两个 `0e...` 数字串在 PHP `==` 下都按科学计数法算作 0，比较成立，全部条件同时满足。

## 原理

- **0e 魔数哈希**：PHP 宽松比较 `==` 中，形如 `0e` 后跟纯数字的字符串会被当作浮点数 `0eN = 0`；`md5('QNKCDZO') = 0e830400451993494058024219903391`。`QNKCDZO` 全为大写字母（不含数字），因此也满足 `ctype_upper($a)`。
- **is_numeric 接受十六进制**：PHP 5.x 的 `is_numeric()` 对 `0x` 开头的十六进制数字串返回 true（PHP 7.0 起不再接受，本题环境需 PHP 5.x）；`0x6156` 长度正好 6，同时满足 `is_numeric($b)`、`strlen($b)<=6` 与最后的 `strlen($b)===6`。
- **难点与 strtr 的用法**：找 6 位、`is_numeric` 为真、且 md5 本身就是 `0e` 纯数字的 `b` 并不存在/很难；但 `$str9 = strtr(hash('md5', $b, false), $m, $n)` 允许攻击者用 `m`/`n`（各不超过 4 字符）做**按字符位置的一一替换**（strtr 三参形式：取 `m` 第 i 个字符替换成 `n` 第 i 个字符，等价于 charset 映射）。只要 `md5($b)` 以 `0e` 开头、其后 30 位中不同字母的种类 ≤ 4，就能把字母全部换成数字，把 `0e<含字母>` 改造成纯数字的 `0e<数字>`。
- **爆破候选**：用 PHP 枚举 `$b = "0x".$i`（$i 取 1000..9998，循环条件 `$i<9999`，总长 6），筛 `preg_match('/^0e/', md5($b))`；输出候选如 `0x1556→0e8cee...`、`0x1692→0e368dd...`、`0x6156→0ec4899c94ada8d08a6ada8623c6ff01` 等。选 `0x6156`：其 md5 除 `0e` 前缀外的字母只有 `c、a、d、f` 四种 → `m=cadf`、`n=1111`（长度相等且 ≤4）。
- **比较成立**：`strtr` 后 `$str9` 形如 `0e148991...101`（0e 后全数字）；`$str8 = md5('QNKCDZO') = 0e8304...`；两者都按科学计数法为 0，`$str8 == $str9` 为真；`$a===$b` 为假（`QNKCDZO` vs `0x6156`）；`strlen($b)===6` 为真。
- **同题其余关卡（已有卡覆盖）**：`$str1 == $str2` 但 `md5($str1) != md5($str2)` 为假 → `QNKCDZO`/`s878926199a` 的 0e 对；`md5 !== md5` 严格比较 → 数组 `str3[]=1&str4[]=0` 让 `md5(array)=null` 相等；三个 `str5/6/7` 严格相等 md5 → fastcoll 三碰撞并把碰撞文件 URL 编码提交。

## 触发条件

- PHP 5.x 环境（`is_numeric('0x...')` 为 true；PHP 7+ 开始十六进制串不算数字）。
- 代码要求 `a` 全大写、`b` 为数字且长度受限（如 ≤6 且最终要求 ===6），随后把 `md5($a)` 与 `strtr(md5($b), $m, $n)` 用 `==` 比较，且 `m/n` 长度 ≤4 由用户可控。
- 存在 `==` 松比较与 `0e` 数字串判定，且最终要求 `$a !== $b`（非同一字符串）。

## 利用步骤

1. 选 `a`：全大写且 md5 为 `0e` 数字串的字符串，如 `QNKCDZO`（md5=`0e830400451993494058024219903391`）。
2. 写脚本枚举 `"0x".$i`（1000..9999）求 md5，筛 `^0e` 开头的候选。
3. 在候选中找 md5 后 30 位里不同字母种类 ≤4 的，例如 `0x6156` → `0ec4899c94ada8d08a6ada8623c6ff01`（字母 c/a/d/f）。
4. 令 `m` = 这些字母（去重，如 `cadf`），`n` = 等长的数字串（如 `1111`，可全映射到 1）使替换结果只剩数字。
5. 提交全部参数（`str1..str7` 的其它关卡按既有卡解法配合，`a=QNKCDZO&b=0x6156&m=cadf&n=1111`），页面回显 `str8`/`str9` 均为 `0e...` 数字串，条件满足得到 flag。

## PoC

```php
// 枚举 6 位十六进制 b 中 md5 以 0e 开头的候选
for($i=1000;$i<9999;$i++){
    $b = "0x".$i;
    $c = md5($b);
    if(preg_match('/^0e/', $c)){
        echo $b."=====>>".$c."<br/>";
    }
}
// 0x6156 => 0ec4899c94ada8d08a6ada8623c6ff01     （除 0e 前缀外字母仅 c/a/d/f）
```

```text
请求参数（原文最终请求行 + POST 体）：
GET  ?str1=QNKCDZO&str2=s878926199a&str3[]=1&str4[]=0&str5=...&str6=...&str7=...&m=cadf&n=1111
POST a=QNKCDZO&b=0x6156
（str5/str6/str7 为 fastcoll 生成的三份 MD5 相同字符串的 URL 编码）
```

`str8 = md5('QNKCDZO') = 0e830400451993494058024219903391`
`str9 = strtr('0ec4899c94ada8d08a6ada8623c6ff01', 'cadf', '1111')` → `0e` 开头纯数字串
`str8 == str9`（0e 科学计数法比较为 0==0）且 `a !== b`、`strlen(b)===6` → 输出 flag。

## 变体与关联

- 0e 魔数哈希对与 0e 弱比较：[[web-generic-auth-php-md5-magic-hash-pair-double-verify]]。
- md5 数组严格比较绕过：[[web-generic-auth-php-md5-array-strict-comparison-bypass]]。
- 严格比较的 MD5 碰撞：[[crypto-hash-md5-identical-prefix-collision-pair-strict-compare]]、[[crypto-hash-md5-three-way-collision-nested-fastcoll]]。
- 其它 is_numeric 数值门禁绕过（科学计数法等）：[[web-php-scientific-notation-numeric-gate-bypass]]。
- 变体：`m/n` 可把字母映射到不同数字而不必全是 1；也可挑字母种类 ≤3 的候选；无 strtr 时只能硬找完整的 0e 数字 6 位输入。
- 边界：PHP 7+ `is_numeric('0x...')` 为 false 时本链不成立；`strtr` 三参形式要求 `m` 与 `n` 等长（长度不同时多余字符按空串处理不映射），长度超限（>4）会被源码拦截。

## 检测与防御

- **防御**：哈希比较一律用 `===` 并配合 `hash_equals()`；数值校验用 `ctype_digit()`/严格正则替代 `is_numeric()`，拒绝十六进制与空白；不要用 `strtr` 对哈希结果做用户可控的替换；不同用途不要复用可被 `==` 绕过的裸 md5。
- **检测**：请求中出现 `a`/`b` 形如 `0e...`、`0x...` 十六进制字面量，`m`/`n` 为短字符映射串等弱比较题典型特征；对敏感校验接口记录并告警异常参数。
- **说明**：本卡为 CTF/代码审计场景下的类型混淆手法，不涉及真实口令哈希（真实口令应使用 password_hash/password_verify）。
