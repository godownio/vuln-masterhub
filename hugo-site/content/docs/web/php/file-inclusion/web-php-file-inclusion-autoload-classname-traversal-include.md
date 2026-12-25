---
id: web-php-file-inclusion-autoload-classname-traversal-include
title: __autoload 直接 include 类名：class_exists($_GET['c']) 触发加载，c=../../../../etc/passwd 变成任意文件包含
type: scenario
domain: web
path: web/php/file-inclusion
technique: autoload-class-name-direct-include-traversal-lfi
tags:
- php
- file-inclusion
- autoload
- class-exists
- traversal
- lfi
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:54:53+08:00'
  notes: 已对照原文与图片核对 __autoload include 类名与 c=../../../../etc/passwd；未实测包含
url: /docs/web/php/file-inclusion/web-php-file-inclusion-autoload-classname-traversal-include/
draft: false
kb_aliases:
- __autoload 任意文件包含
- class_exists 触发 autoload
- 类名路径穿越
- autoload include $className
- 自动加载 LFI
---

## 一句话结论

当 `__autoload($className)` 的实现是 `include $className;`（或把类名直接拼进路径）时，只要应用在可控类名上调用 `class_exists()`/`new $className`，未定义的类名就会原样进入 autoload；提交 `c=../../../../etc/passwd` 可让 include 加载任意本地文件并回显内容。

## 原理

- `class_exists($name)` 在类不存在时会触发已注册的自动加载机制（PHP 5/7 的 `__autoload` 或 `spl_autoload_register` 回调），参数就是原始类名字符串，不做类名合法性校验。
- 若 autoload 实现直接 `include $className;`，`$className` 中的 `/`、`..` 会进入 include 的文件路径解析；`include` 不要求目标文件是 PHP，纯文本文件（如 `/etc/passwd`）会被当作输出内容直接打印。
- 同理 `new $className(...)`、`$className::method()` 也会触发自动加载；类名还可用于加载攻击者上传/写入的任意 `.php` 文件（若路径可达）。
- 注意 PHP 7.2 起 `__autoload` 被废弃但仍可用，PHP 8 移除；现代代码多用 `spl_autoload_register` + `class_exists`，同样成立。

## 触发条件

- 应用存在自定义自动加载器，且把类名直接用于 `include`/`require`（无前缀目录限制或路径白名单）。
- 类名来自请求参数并传入 `class_exists`/`new`/静态调用等会触发 autoload 的位置。
- include 目标路径可解析（相对路径穿越、绝对路径均可）。

## 利用步骤

1. 确定入口参数（如 `?c=`）被用作类名并触发自动加载。
2. 提交 `c=../../../../etc/passwd`（或目标文件相对路径），让 include 定位到任意文件。
3. 页面/错误信息中回显文件内容，完成任意文件读取；如需 RCE，可包含可控的上传文件或日志文件。

## PoC

```php
function __autoload($className) {
  include $className;            // 类名直接作为路径
}
$c = $_GET['c'];
if (class_exists($c)) {          // 未定义类会触发 __autoload($c)
  // ...
}
```

```http
GET /?c=../../../../etc/passwd HTTP/1.1
Host: target
```

## 变体与关联

- 变体：`include $className . '.php'` 时用 `../../../../tmp/upload/xxx` 并配合上传；`spl_autoload_register` 回调中拼路径同理。
- 关联：`class_exists` 触发 autoload 后实例化任意内置类（GlobIterator/SimpleXMLElement）是同一原语的不同 sink；Composer 自动加载器的类名→文件映射也可能被用作包含原语。
- 边界：类名被 `preg_match('/^[a-zA-Z0-9\\\\_]+$/')` 等白名单过滤、或 require 路径前缀固定（且不可穿越）时失效。

## 检测与防御

- 检测：请求参数中出现 `../`、`/etc/`、`php://` 等且值为类名参数；源码搜索 `__autoload`/`spl_autoload_register` 中直接 `include` 类名的实现。
- 防御：自动加载器只接受合法类名（`^[A-Za-z_][A-Za-z0-9_\\\\]*$`），类名到路径的映射使用白名单/固定目录；禁止 include 用户可控路径；`class_exists($c, false)` 可避免触发 autoload。
