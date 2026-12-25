---
id: web-php-rce-variable-class-method-splfileobject-php-filter-read
title: PHP 可变类名+可变方法直调 new $a($b)->$c()：实例化 SplFileObject 配 php://filter 任意文件读取
type: scenario
domain: web
path: web/php/rce
technique: php-variable-class-method-splfileobject-filter-read
tags:
- php
- rce
- variable-class
- variable-method
- splfileobject
- php-filter
- file-read
- native-class
- gadget
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1160
  verified_at: '2026-12-13T13:40:32+08:00'
  notes: 已对照原文与图08核对：new $a($b)->$c() 实例化SplFileObject配php filter读取flag.php回显一致；前置八进制数值门禁已另有独立卡
url: /docs/web/php/rce/web-php-rce-variable-class-method-splfileobject-php-filter-read/
draft: false
kb_aliases:
- new $a($b)->$c() 读文件
- 可变类实例化 SplFileObject
- php 开头限制绕过
- 原生类文件读取 gadget
- 动态类名动态方法名
---

## 一句话结论

当代码直接执行 `echo (new $a($b))->$c();` 且类名 `$a`、构造参数 `$b`、方法名 `$c` 都来自请求时，无需 eval、无需反序列化，就等价于“任意类实例化 + 任意方法调用”；选内置类 `SplFileObject`、以 `php://filter/.../resource=目标文件` 作为构造参数实例化、再调用 `__toString`（或 `fgets`/`getCurrentLine`），即可把任意可读文件经过滤器变换后回显——类似“参数必须以 php 开头”的限制恰好被 `php://` 流包装器满足。

## 原理

- **动态实例化即原语**：PHP 支持可变类名 `new $a(...)` 与可变方法名 `$obj->$c()`。当三者均来自用户输入且无白名单时，攻击者可以实例化任意已定义类、传入任意字符串构造参数、调用任意公开方法。
- **SplFileObject 是可读文件的原生 gadget**：它的构造函数接受流路径并打开文件；`__toString()` 返回当前行内容（初始为第一行），`fgets()`、`getCurrentLine()`、`current()` 也可读取行。用它配合 `php://filter` 可对内容做 `convert.base64-encode`、`convert.iconv.*` 等变换后再回显，规避 `<?php` 原文被前端吞掉或响应不可读的问题。
- **“必须以 php 开头”不是有效限制**：`stripos($b,'php') !== 0` 这类检查本意是限制参数，但 `php://filter/...`、`php://temp` 等合法流包装器都以 `php` 开头，攻击者直接把文件路径放进 `resource=` 即可。
- **为什么可复用**：审计中任何用户可控的 `new $class(...)`、`$obj->$method(...)`、`$controller(...)`、`$class::$method()` 都可能构成同类原语；即使没有魔术方法链，也能借 PHP 原生类（`SplFileObject`、`SplTempFileObject`、`DirectoryIterator`/`GlobIterator` 列目录、`ReflectionFunction` 调函数等）把“类名/方法名可控”升级为文件读取或命令执行。
- **受压门禁组合**：本例前面还有一个数值门禁（`intval($emp,0)===114514` 且逐字符禁止字母），用八进制 `0337522` 通过；该技巧已有独立卡片，本卡只聚焦动态实例化部分。

## 触发条件

- 代码存在用户可控的类名、构造参数与方法名，且对类名/方法名无白名单（或白名单可被原生类绕过）。
- 构造参数是字符串且可传流路径；`php://` 包装器未被禁止，目标文件对进程可读。
- 方法返回值可回显：所选方法返回字符串，或 `echo` 的对象实现了 `__toString`。
- 类名参数可控但方法名受限时，也可寻找该原生类中无参且会读文件/执行操作的方法。

## 利用步骤

1. 审计 `new $var(...)`、`->$var(...)`、`::$var(` 等动态调用，确认三个部分各自的可控性与过滤（类名白名单、参数前缀检查、方法名黑名单）。
2. 若参数有“必须以 php 开头/包含 php”之类的限制，直接用 `php://filter/read=<过滤器>/resource=<文件>` 形态满足。
3. 设 `$a=SplFileObject`、`$b=php://filter/read=convert.iconv.ASCII.UCS-2BE/resource=flag.php`、`$c=__toString`，`echo` 返回的对象即回显文件内容。
4. 需要原始文本时改用 `convert.base64-encode`（读出后本地解码），避免编码变换造成不可读。
5. 若 SplFileObject 不可用，尝试 `SplTempFileObject`、`DirectoryIterator`（目录列举）、`ReflectionFunction`（构造参数可控时调用任意函数）等原生类；方法名也可换 `fgets`、`getCurrentLine`。

## PoC

最小脆弱形态：

```php
$a = $_GET['a'];
$b = $_GET['b'];
$c = $_GET['c'];
if (stripos($b, 'php') !== 0) { die('no'); }
echo (new $a($b))->$c();
```

读取 flag.php：

```http
GET /?a=SplFileObject&b=php%3A%2F%2Ffilter%2Fread%3Dconvert.iconv.ASCII.UCS-2BE%2Fresource%3Dflag.php&c=__toString HTTP/1.1
Host: target
```

响应即 flag.php 第一行经 UCS-2BE 变换后的内容；把过滤器换成 `convert.base64-encode` 可取得 Base64 文本再解码。

## 变体与关联

- 类/方法变体：`SplFileObject::__toString`/`fgets`/`getCurrentLine`；`SplTempFileObject`；`DirectoryIterator`/`GlobIterator` 列目录；`ReflectionFunction('system')->invoke(...)` 一类反射调用（需要构造参数与后续调用形态可控）。
- 包装器变体：`php://filter/read=convert.base64-encode/resource=...`、`php://filter/convert.iconv.*`、`php://temp`；若 `data://`、`phar://` 可用，还可能触发 PHAR 反序列化。
- 关联：[[web-php-rce-variable-class-function-call-reflection]]（eval 下 `new $v1($v2())` 与反射函数调用，偏命令执行；本卡是无 eval/无反序列化的直调 + 原生类文件读取）；[[web-php-deserialization-maker-splfileobject-php-filter-read]]（反序列化 POP 链里的同型 `SplFileObject`+`php://filter` gadget，入口与触发方式不同）；[[web-php-intval-base0-octal-numeric-gate-bypass]]（本例前置数值门禁的绕过）。
- 边界：类名/方法名白名单、构造参数强类型或非字符串、`php://` 包装器被禁、`open_basedir`/`disable_classes` 限制 SplFileObject 等原生类时失效。

## 检测与防御

- 代码审计：搜索 `new $`、`->$`、`::$`、`call_user_func`、`ReflectionClass(newInstanceArgs)` 等动态调用；类名/方法名/构造参数来自请求的一律按高危处理。
- 修复：类名与方法名改为固定白名单映射（switch/枚举），参数做类型与内容校验；禁止用户输入直接作为流路径或包装器 URI。
- 检测：请求参数出现 `SplFileObject`、`ReflectionFunction`、`DirectoryIterator`、`php://filter`、`convert.iconv`；动态调用导致的异常日志；单请求读取非常规文件。
- 加固：`open_basedir` 限制可读目录、`disable_classes` 禁用不必要的原生类、关闭不必要的流包装器、生产环境关闭报错回显。
