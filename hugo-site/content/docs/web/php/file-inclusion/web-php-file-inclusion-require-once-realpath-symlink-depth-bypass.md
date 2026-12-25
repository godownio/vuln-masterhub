---
id: web-php-file-inclusion-require-once-realpath-symlink-depth-bypass
title: require_once/include_once 去重绕过：堆叠 /proc/self/root 软链接使 realpath 解析失败，同一文件被再次包含并借 php://filter 读源码
type: scenario
domain: web
path: web/php/file-inclusion
technique: php-include-once-realpath-symlink-depth-bypass
tags:
- php
- file-inclusion
- include-once
- realpath
- symlink
- proc-self-root
- php-filter
- source-disclosure
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:34:41+08:00'
  notes: 已对照原文核对；原文payload含22次proc/self/root堆叠与卡一致；realpath失败而open成功的差异解释基于已知机制未独立打靶属未验证点；阈值需按目标PHP版本调整
url: /docs/web/php/file-inclusion/web-php-file-inclusion-require-once-realpath-symlink-depth-bypass/
draft: false
kb_aliases:
- require_once 绕过
- include_once 重复包含
- _once 去重失效
- /proc/self/root 堆叠
- 软链接层数绕过 once
- 二次包含读源码
---

## 一句话结论

`require_once`/`include_once` 用文件解析后的真实路径去重；当一个文件已在前面被包含过、攻击者又通过 LFI 指向同一文件时，只要在路径前堆叠足够多层的 `/proc/self/root`（每个都是指向 `/` 的软链接，目标文件不变），使 PHP 解析真实路径时软链接层数超限而失败，去重键就与首次包含对不上，`_once` 保护失效、文件被再次包含；再配合 `php://filter/convert.base64-encode` 读链，被再次包含的 PHP 源码会以 base64 文本形式直接输出，形成源码泄露。

## 原理

- **`_once` 的判定依赖真实路径**：`include_once`/`require_once` 在包含前会把目标路径解析成真实路径（realpath）并记入已包含列表，后续包含同一真实路径时跳过。判定的是「解析后的同一文件」，而不是原始字符串。
- **`/proc/self/root` 是指向 `/` 的软链接**：`/proc/self/root/var/www/html/secret.php` 与 `/var/www/html/secret.php` 指向同一文件，但路径中多了一层软链接。反复堆叠（`/proc/self/root/proc/self/root/...`）可以在不改变目标文件的前提下成倍增加软链接解析层数。
- **层数超限使 realpath 失败**：路径解析对软链接跳转有上限（Linux 内核 `MAXSYMLINKS=40`；PHP 5/7 自带的 realpath 实现另有更低的内部上限，如 32）。当堆叠层数超过该上限，真实路径解析失败，`_once` 无法把它与首次包含的真实路径匹配，于是再次包含同一文件。
- **为什么打开仍能成功**：`/proc/self/root` 是 procfs 的 magic link，内核对它的解析与普通软链接计数口径不同（实际消耗的计数主要来自 `/proc/self` 一层），因此 realpath 因层数/实现限制失败时，实际 open 仍可能成功——「解析失败但能打开」的差异正是绕过点。
- **为什么用 base64 读链**：再次包含普通路径会执行文件而非回显源码；改用 `php://filter/convert.base64-encode/resource=<路径>` 后，PHP 读到的是该文件源码的 base64 文本，不含 `<?php` 标签，被当作普通输出直接打印，源码因此泄露。

## 触发条件

- 目标为 Linux，`/proc` 已挂载，Web 进程可读 `/proc/self/root`（未受 open_basedir 限制）。
- 应用在攻击者可控的包含之前，已经用 `require_once`/`include_once` 包含过目标文件（同一真实路径）。
- 存在用户可控的 `include`/`require`（含 `_once` 变体）sink，且允许 `php://filter` 协议（未做协议白名单）。
- PHP 版本的 realpath 失败阈值低于实际打开路径所需的层数；需按目标版本调整 `/proc/self/root` 的堆叠次数。

## 利用步骤

1. 审计入口：确认目标文件在请求早期已被 `require_once` 包含（如引导文件 `secret.php`），且后续存在用户可控的包含点。
2. 构造一个指向同一文件、但解析层数超限的路径：把 `/proc/self/root/` 重复约 20~25 次再接绝对路径（原文用 22 次，超过 2×22≈44 层软链接）。
3. 在 controllable include 参数中提交 `php://filter/convert.base64-encode/resource=<堆叠路径>`。
4. 观察响应：正常应输出一段 base64 文本——即目标文件源码；解码后得到源码，完成泄露。若没有输出，说明 `_once` 仍判定重复或路径被拒，调整层数/换 `convert.base64-encode` 为其它读过滤器再试。
5. 若目标是让文件代码再次执行（副作用类），把过滤器换成空链或 `convert.base64-decode` 包裹已编码的源码即可。

## PoC

入口形态（示意）：

```php
require_once 'secret.php';                  // 首次包含，_once 记录真实路径
if (preg_match('/secret\.php/i', $_GET['file'])) {
    require_once $_GET['file'];             // 可控包含点
}
```

请求（`/proc/self/root/` 重复约 22 次，凑超 realpath 软链接上限）：

```http
GET /index.php?file=php://filter/convert.base64-encode/resource=/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/proc/self/root/var/www/html/secret.php HTTP/1.1
Host: target
```

响应中出现 `PD9waHA...` 形式的 base64 即为 `secret.php` 源码。

## 变体与关联

- 变体：用其它「解析层数多但目标不变」的路径前缀（多层软链目录、`/proc/self/cwd/..` 组合）替换 `/proc/self/root` 堆叠，绕过对 `/proc` 的专项 WAF 规则。
- 变体：不加过滤器、只求代码二次执行的场景（如文件内有 `define` 之外的副作用），堆叠路径直接 include 即可。
- 关联：[[web-php-file-inclusion-php-filter-base64-source-read]]（base64 读链基础用法）、[[web-php-file-inclusion-filter-name-partial-urlencode-bypass]]（filter 名黑名单绕过）；本条解决的是「文件已被 `_once` 包含过」这一前置障碍。
- 边界：open_basedir 覆盖 `/proc`、禁用 `php://` 协议、PHP 版本/glibc 的 realpath 实现差异、包含点被白名单限制、目标文件从未被提前包含时，本手法不成立或不必要。

## 检测与防御

- 检测：请求参数中出现重复多次的 `/proc/self/root/`、`php://filter` 包含、响应出现大段 base64 或 PHP 源码片段；日志中同一文件在「引导包含」与「参数包含」两处出现。
- 防御：不要将用户输入直接传给 `include`/`require`；使用白名单与 `realpath` 前缀校验，且解析失败时直接拒绝（不要回退到未解析路径）；禁用 `php://filter` 等包装器用于包含；`open_basedir` 排除 `/proc`；对包含路径做长度与重复段检测。
