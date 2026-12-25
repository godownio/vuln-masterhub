---
id: web-generic-auth-php-return-flase-typo-truthy-string-bypass
title: PHP 拼写错误 return flase 变成真值字符串：strlen=32 且 trim 后为空的空白/NUL shared_key 绕过 checkSharedKey 的 if (!$logres) 校验
type: scenario
domain: web
path: web/generic/auth
technique: php-return-flase-undefined-constant-truthy-auth-bypass
tags:
- php
- auth-bypass
- typo
- undefined-constant
- truthy-string
- trim
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:47:07+08:00'
  notes: 已对照原文全文与4张图片核对：checkSharedKey 的 return flase; 笔误、strlen==32 前置与 trim 默认字符集（空格/\t/\n/\r/\0/\x0B，图01 PHP 手册）、图02 32 个 A 返回 NULL/bool(false)/BAD SHARED KEY、图03 %00×32 返回 string(5) flase/bool(true)/Auth Bypassed，均与原文一致；PHP 8 未定义常量抛 Error 属通用语言行为。无 CVE，原文未给组件版本，未设 affected_versions。
url: /docs/web/generic/auth/web-generic-auth-php-return-flase-typo-truthy-string-bypass/
draft: false
kb_aliases:
- return flase 拼写错误
- PHP 未定义常量字符串为真
- 错别字绕过认证
- shared_key 32 空白绕过
- trim 空白绕过 shared_key
- flase 真值绕过
---

## 一句话结论

PHP 认证函数里把 `return false;` 拼成 `return flase;`：在 PHP 5/7 中未定义常量 `flase` 被当作字符串 `"flase"`（非空字符串为真），调用方 `if (!$logres) { exit; }` 因此不会退出；只要先满足 `strlen($shared_key) == 32` 再让 `trim($shared_key) == ""`（默认字符集含空格、`\t`、`\n`、`\r`、NUL、`\x0B`），就能拿 32 个空白/NUL 字符绕过共享密钥校验。

## 原理

- **代码形态**（Xceedium Xsuite `activeActiveCmd.php`）：
  ```php
  function checkSharedKey($shared_key) {
      if (strlen($shared_key) != 32) { return false; }
      if (trim($shared_key) == "") { return flase; }   // 笔误：应为 false
      // ... 之后才读 failover.cfg 比对 SHARED_KEY
  }
  $logres = checkSharedKey($get["shared_key"]);
  if (!$logres) { echo "BAD SHARED KEY"; exit(0); }
  ```
- **为什么 `flase` 为真**：PHP 8 之前，未定义常量在表达式里被当作同名字符串（并产生 `Use of undefined constant` 通知），所以 `return flase;` 实际返回字符串 `"flase"`；非空字符串在布尔上下文为 `true`，`!$logres` 为 `false`，认证检查被绕过。原文本地测试回显 `Raw Returned Value: string(5) "flase"`、`Boolen returned Value: bool(true)`、`Auth Bypassed`。
- **为什么用 32 个空白/NUL**：`strlen($shared_key) != 32` 先卡长度；`trim()` 默认删除 `" \t\n\r\0\x0B"`（空格、制表、换行、回车、NUL、垂直制表），因此 32 个这类字符（如 `%0D`×32、`%00`×32）长度正好 32 且 trim 后为空串 → 命中 `return flase` 分支直接返回真值，根本走不到后续与配置里 SHARED_KEY 的比对（配置为空也照样过）。
- **对照**：32 个普通字符（如 `AAAA...`）会继续走到文件比对并返回 NULL/false → `BAD SHARED KEY`。
- **边界**：PHP 8 未定义常量直接抛 `Error`，该绕过失效；调用方若用 `$logres === true` 严格比较、或对返回值另有类型检查，也绕不过；这里的成立依赖「返回字符串 + 调用方 `if (!$logres)` 布尔判断」的组合。

## 触发条件

- PHP 5/7 环境；代码里有 `return flase`（或 `ture`/`fasle` 等同族拼写）的未定义常量返回，且调用方按真值判断结果（`if (!$res)`）。
- 该分支之前有长度/格式类前置校验，且能被纯空白或 NUL 字符满足（如 `strlen == 32`）。
- 请求链路允许在参数中传 NUL/回车等字节（`%00`、`%0D`）。
- 该检查之后是通往危险操作（写配置、eval、命令执行等）的唯一门禁。

## 利用步骤

1. 源码审计：搜索 `return flase`、`return ture`、`return fasle` 等拼写错误，以及 `if (!$xxx)` 形式的布尔判断；对照 PHP 版本确认未定义常量按字符串处理（PHP < 8）。
2. 记录函数里的前置条件（本例 `strlen($shared_key)==32`、`trim($shared_key)==""` 以及 trim 的默认字符集）。
3. 构造满足前置条件的输入：32 个 `\r`（`%0D`）或 32 个 `\0`（`%00`）或空格/`\t`/`\n`/`\x0B`。
4. 发送请求，确认不再出现 `BAD SHARED KEY` 而进入后续逻辑（如写入配置、触发 eval）。

## PoC

```php
<?php
// 原文本地验证脚本（复刻相同逻辑）
$shared_key = $_GET['shared_key'];
var_dump(strlen($shared_key));                  // 32
$logres = checkSharedKey($shared_key);
var_dump($logres);                              // string(5) "flase"
var_dump((bool) $logres);                       // bool(true)
if (!$logres) { echo "BAD SHARED KEY\n"; exit(0); } else { echo "Auth Bypassed"; }

function checkSharedKey($shared_key) {
    if (strlen($shared_key) != 32) { return false; }
    if (trim($shared_key) == "") { return flase; }
}
?>
```

```bash
# 32 个 NUL（或换成 %0D×32 / 32 个空格）
curl 'http://target/XSuiteTest.php?shared_key=%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00'
```

## 变体与关联

- 关联：本原语在 Xceedium Xsuite 中直接接到配置注入 + eval 的完整 RCE 链，见 [[web-php-rce-xceedium-xsuite-cve-2018-9022-failover-cfg-eval]]。
- 同族 PHP 松散比较/过滤绕过（不同机制）：[[web-generic-auth-php-trim-comparison-null-byte-bypass]]（trim 参数括号错位 + NUL）、`strcmp` 数组绕过、magic hash 等。
- 变体：`return ture;`、`return 0` 被当字符串、`return "false"`（字符串 "false" 也是真）等同类“返回值类型与布尔判断不匹配”。

## 检测与防御

- 代码审计/静态扫描：正则查 `return\s+(flase|ture|fasle|flase)`、未定义常量（PHPStan/ Psalm 报 undefined constant）；开启 `E_ALL` 把未定义常量通知当错误。
- 认证判定用严格比较：`if ($logres !== true) { exit; }`；让 `checkSharedKey()` 始终返回布尔值。
- 对密钥做非空白校验（如 `preg_match('/\S/', $shared_key)`）并对配置里的 SHARED_KEY 做 `hash_equals` 比对；升级到 PHP 8（会抛 Error）并修复拼写。
- 检测：请求参数为 32 个 `%00`/`%0D`/空白 等异常形态（`shared_key` 解码后全是 trim 字符）触发告警。
