---
id: web-generic-auth-php-strcmp-array-argument-return-zero-password-bypass
title: PHP strcmp 数组参数绕过密码校验：strcmp() 收到数组时告警并返回 0（PHP 5.3 前）或 NULL，if(strcmp('*****',$password)) 判假走 else，POST password[]=admin 直接通过
type: scenario
domain: web
path: web/generic/auth
technique: php-strcmp-array-argument-return-zero-password-bypass
tags:
- web
- php
- type-juggling
- array-parameter
- strcmp
- auth-bypass
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1405
  verified_at: '2026-12-20T05:12:38+08:00'
  notes: 已对照原文与图 01（strpos var_dump 输出）核对：strcmp 收到数组在 5.3 前报错后 return 0 的原文表述、源码形态与 password[]=admin 请求均与原文一致；卡内补充的 PHP 5.3-7.x 返回 NULL 与 PHP 8 TypeError 版本边界为通用事实（原文未展开）；已将变体段落里指向不存在草稿 id 的引用改为既有卡 web-generic-auth-php-md5-magic-hash-pair-double-verify。dedup 仅命中自身。
url: /docs/web/generic/auth/web-generic-auth-php-strcmp-array-argument-return-zero-password-bypass/
draft: false
kb_aliases:
- strcmp 数组绕过
- password[]=admin
- strcmp 返回 0
- strcmp 数组 类型混淆
- PHP strcmp array
- strcmp 密码比较 绕过
---

## 一句话结论

当校验代码把用户输入直接交给 `strcmp()` 做密码比较、且只对返回值做真假判断（`if(strcmp('*****',$password)){ NO } else { YES }`）时，把参数写成数组形式提交（`password[]=admin`，PHP 会把 `$_POST['password']`/`$_GET['password']` 解析成数组 `['admin']`）即可：`strcmp()` 收到数组会报类型警告，按原文所述在 PHP 5.3 之前的版本里报错后仍 `return 0`（等于判定“相等”），于是 `if(0)` 为假走 else 输出 YES，密码校验被绕过。

## 原理

- 正常语义：`strcmp(str1, str2)` 在 str1<str2 时返回 <0、>0 时返回 >0、**相等时返回 0**。校验代码写作 `if (strcmp('*****',$password)) { echo 'NO!'; } else { echo 'YES!'; }` 时，只有“不相等（返回非零）”才会进 NO，返回 0 进 else 即通过。
- 类型错误行为：`strcmp()` 期望 string 参数。传入数组时 PHP 报 Warning（`strcmp() expects parameter 2 to be string, array given`）。原文指出：在 PHP 5.3 之前，显示警告后函数仍 `return 0` —— 虽然报错却判定相等；官方后续版本改为报错时不返回正常值（原文表述）。
- 版本边界（使用前按目标版本验证）：PHP 5.3–7.x 对数组参数报 Warning 并返回 NULL，`if(NULL)` 同样为假、`NULL == 0` 也成立，对上述 code 形态仍可绕过；PHP 8 起对数组参数直接抛 `TypeError`（fatal），不再成立。
- 怎样把参数变成数组：PHP 会把结尾带一对中括号的变量名（`password[]`）解析成数组，即 `$_POST['password'] = ['admin']`。
  ```
  POST /login HTTP/1.1
  Content-Type: application/x-www-form-urlencoded

  password[]=admin
  ```
  文章特别说明：即使页面只有一个普通字符串输入框，攻击者也可以直接构造请求、把参数名改成 `password[]` 来上传数组；`$password = $_GET['password']` 的 GET 形态同理（`?password[]=admin`）。
- 也可传 object 触发同样的类型错误（原文提到数组或 object 均可），但通过 HTTP 最简单的是 `[]` 数组语法。

## 触发条件

- PHP 版本 < 8（原文强调 5.3 之前 return 0；5.3–7.x 返回 NULL，在真假判断下同样可绕）。
- 校验对用户可控参数直接调用 `strcmp()`，且以 `if (strcmp(...))` 真假判断或 `strcmp(...) == 0` 松散比较作为通过条件。
- 没有 `is_string()`/`is_array()` 类型校验，参数可从 GET/POST 用 `name[]` 语法提交为数组。
- 数组导致判断转折后能进入通过/敏感分支。

## 利用步骤

1. 读源码，确认密码判断形如 `$password=$_GET['password']; if (strcmp('*****',$password)) { echo 'NO!'; } else { echo 'YES!'; }`。
2. 把参数传成数组：POST 体 `password[]=admin`（或 query `?password[]=admin`）。
3. `$_POST['password']` 为数组 → `strcmp('*****', array)` 报 Warning 并返回 0（旧版）/NULL（5.3+，falsy）→ `if` 为假 → 走 else 输出 YES / 进入后续逻辑。
4. 若报错被显示可看到 Warning；关闭 display_errors 时直接看是否进了 else 分支。

## PoC

```
POST /login HTTP/1.1
Host: xxx.com
Content-Type: application/x-www-form-urlencoded; charset=UTF-8

password[]=admin
```

```php
<?php
    $password=$_GET['password'];
    if (strcmp('*****',$password)) { echo 'NO!'; }
    else { echo 'YES!'; }
?>
// 请求 ?password[]=admin → 输出 YES!
```

## 变体与关联

- 关联 web-generic-auth-php-md5-array-strict-comparison-bypass（md5(array) 返回 null，`a[]=1&b[]=2` 让 `md5($a) === md5($b)`）——同为“字符串函数收到数组/非字符串类型”的类型混淆家族，本卡是 strcmp 的返回值语义版本；md5 部分已由该卡覆盖，不在此重复。
- 关联 web-generic-auth-php-md5-magic-hash-pair-double-verify（`==` 0e 魔术哈希判等）、web-php-array-gt-int-empty-array-param-gate-bypass（数组与整数比较恒“更大”）。
- 变体：同样传数组可影响其它“期望 string、返回值被当真假用”的函数（`strpos`/`strlen`/`sha1` 等）；`strcmp(...) == 0` 松散比较在 PHP 7 下 `NULL == 0` 为真同样成立；PHP 8 起类型错误变 TypeError 不再绕过。
- 防御：`is_string` 校验输入类型；改用 `hash_equals()` 或 `===`；不要用 `strcmp()` 返回值做真假判断。

## 检测与防御

- 检测：请求体/查询串参数名带 `[]`（`password[]=`）；PHP 日志出现 `strcmp() expects parameter ... string, array given`；WAF 匹配 `\[\]=`。
- 防御：对输入先做 `is_string()` 类型检查并拒绝数组/对象；比较用 `hash_equals()`（常量时间）或严格比较；升级 PHP 8 并关闭错误回显、保留错误日志。
