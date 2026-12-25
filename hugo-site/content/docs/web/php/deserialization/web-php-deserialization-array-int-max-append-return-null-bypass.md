---
id: web-php-deserialization-array-int-max-append-return-null-bypass
title: PHP 数组整数键上限：写入 PHP_INT_MAX 后 $arr[]= 追加失败返回 NULL，绕过 if($arr[]=...) 守卫进入 eval
type: scenario
domain: web
path: web/php/deserialization
technique: php-array-int-max-append-null-bypass-pop-eval
tags:
- php
- deserialization
- pop-chain
- array
- integer-overflow
- type-juggling
- eval
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:41:40+08:00'
  notes: 已对照原文与12张图片核对；本机 PHP 7.3.4 实测 d[PHP_INT_MAX]=1 后 d[]=1 出现 Warning 且表达式返回 NULL，守卫绕过成立；其余题项skip理由均有既有验证卡覆盖
url: /docs/web/php/deserialization/web-php-deserialization-array-int-max-append-return-null-bypass/
draft: false
kb_aliases:
- PHP_INT_MAX 数组下标溢出
- Cannot add element to the array as the next element is already occupied
- $arr[] 追加返回 NULL
- 追加赋值守卫绕过
- 9223372036854775807 数组键
---

## 一句话结论

当 POP 链的 eval 落点被 `$this->d[$this->e]=1; if ($this->d[]=1) { 阻止 } else { eval(...) }` 这样的追加守卫保护时，把可控的 `$e` 设为 `PHP_INT_MAX = 9223372036854775807`，数组已占用最大整数键，`$d[]=1` 无法分配更大的键，PHP 发出 `Warning: Cannot add element to the array as the next element is already occupied` 且赋值表达式返回 `NULL`，`if` 条件为假，直接进入 `else` 执行 `eval`。

## 原理

- **PHP 数组键是平台整数**：64 位 PHP 的数组键上限为 `PHP_INT_MAX`。设置 `$d[PHP_INT_MAX]=1` 后，数组内部“下一个可用整数键”需要超过上限，无法表示。
- **追加赋值失败**：执行 `$d[] = 1` 时 PHP 尝试寻找下一个键；在已占用最大键的情况下失败，发出 Warning `Cannot add element to the array as the next element is already occupied`，并且**整个赋值表达式求值为 `NULL`**（PHP 7 实测）。
- **守卫被绕过**：`if ($d[] = 1)` 检查的是赋值表达式的值而非数组内容；正常追加时返回 `1`（真）走阻止分支，最大键使追加失败返回 `NULL`（假）走 `else`，从而落到 `eval($this->f)` 之类的 sink。
- **与业务无关**：该行为只依赖“用户能控制一个数组下标”和“代码用追加赋值的结果做分支”，不需要覆盖数组已有值，也不触发 `__set`/`__get` 的额外逻辑。
- **适用面**：任何 `if ($arr[] = expr)`、`if ($arr[$i] = ...)` 返回值被当作成功标志的守卫都可能受影响；只要能让下标等于或达到 `PHP_INT_MAX` 并让下一次追加发生。

## 触发条件

- 代码中存在“先写入攻击者可控下标，再执行 `$arr[] = ...` 并把返回值用于 if/三元/逻辑运算”的模式，且失败分支通向危险操作（`eval`、`include`、命令执行）。
- 攻击者能控制下标值（反序列化属性、请求参数、配置项等），可设为 `PHP_INT_MAX` 或其字符串形式 `"9223372036854775807"`。
- 目标 PHP 7.x 下追加失败为 Warning + 返回 NULL；PHP 8 需实测（可能抛出 `Error`，但同属可观察异常）。
- 失败分支在未捕获异常/Warning 的情况下能继续执行到 sink（`error_reporting(0)` 或自定义错误处理常见于 CTF）。

## 利用步骤

1. 审计源码，定位 `$d[$e] = ...; if ($d[] = ...)` 形态的守卫，确认 `$e` 可控且 `else` 分支通向 sink。
2. 在反序列化对象中把 `e` 设为 `PHP_INT_MAX`（`9223372036854775807`），`d` 初始化为空数组。
3. 构造魔术方法链，使程序在反序列化/析构时进入这段 `__get`/`__wakeup` 等逻辑。
4. 观察 `eval`/sink 执行结果；若 PHP 8 下追加抛 `Error`，尝试捕获异常或改用其他使返回值为假的键（字符串键、非法下标等）。
5. 将 sink 内容换成读 flag 或写 WebShell 的代码。

## PoC

```php
<?php
// 核心行为（PHP 7.x 实测）
$d = array();
$d[PHP_INT_MAX] = 1;
$r = ($d[] = 1);          // Warning: Cannot add element...; $r === NULL
var_dump($r);             // NULL -> if($d[]=1) 为假

// 在 POP 链 __get 中的形态
class E {
    public $d = array();
    public $e;
    public $f;
    function __get($k) {
        $this->d[$this->e] = 1;
        if ($this->d[] = 1) {
            echo 'blocked';
        } else {
            eval($this->f);   // e = PHP_INT_MAX 时到这里
        }
    }
}
$e = new E;
$e->e = PHP_INT_MAX;
$e->f = "system('cat /fl*');";
// 再通过 __destruct/__toString/__invoke 等魔术方法把流程引到读取未定义属性，触发 __get
```

## 变体与关联

- **弱比较门共存**：同一题常在数组守卫前还有 `md5(md5($x)) == 666` 或 `0e` 弱比较门；双 MD5 弱比较 POP 链见 [[web-php-deserialization-double-md5-weak-compare-pop-chain]]。
- **其它让赋值返回假值的技巧**：字符串键/非法键触发错误或返回 false；`ArrayAccess`/`ArrayObject` 的 offsetSet 实现；达到内存/长度上限等。
- **通用 POP 链落点**：`__destruct → __toString → __invoke → __get → eval` 的链式触发见 [[web-php-deserialization-destruct-set-tostring-get-isset-call-invoke-eval]]、[[web-php-deserialization-magic-chain-eval-wakeup-bypass]]。
- **边界**：PHP 8 对越界追加的行为可能从 Warning+NULL 变为抛 `Error`，利用前需按目标版本复现；`PHP_INT_MAX` 在 32 位 PHP 为 `2147483647`，需按平台调整。

## 检测与防御

- 不要用 `if ($arr[] = ...)` 这类赋值表达式的返回值作为安全分支；追加前显式检查键范围并处理失败。
- 数组下标来自用户输入时强制类型与范围校验，禁止写入 `PHP_INT_MAX` 等边界键。
- 移除 POP 链上的 `eval`/`include` 落点；反序列化使用 `allowed_classes` 白名单与签名校验。
- 检测：反序列化对象中出现 `9223372036854775807`、`PHP_INT_MAX` 键；日志中出现 `Cannot add element to the array` 警告后紧跟危险函数调用，均为强信号。
