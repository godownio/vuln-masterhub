---
id: ctf-web-php-data-wrapper-strict-equal-php-filter-tostring-file-read
title: PHP 三步链：data:// 满足严格内容校验、php://filter 读源码发现 Flag::__toString、反序列化对象读 flag.php
type: scenario
domain: ctf
path: ctf/web
technique: data-wrapper-strict-equal-php-filter-source-tostring-file-read
tags:
- ctf
- web
- php
- data-wrapper
- php-filter
- deserialization
- magic-method
- tostring
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1261
  verified_at: '2026-12-14T17:11:44+08:00'
  notes: 已对照原文与图04/05核对：data:// 满足严格内容校验、php://filter 读 useless.php 源码、Flag::__toString 经反序列化读 flag.php 三步链与原理/PoC 一致；base64 内容解码验证正确。未验证点：未复跑题目环境。frontmatter 无 sources/source_url。
url: /docs/ctf/web/ctf-web-php-data-wrapper-strict-equal-php-filter-tostring-file-read/
draft: false
kb_aliases:
- data://text/plain;base64 满足 === 校验
- php://filter 读 useless.php 源码
- Flag __toString file_get_contents
- 反序列化读 flag.php
- include 参数过滤 flag 绕过
---

## 一句话结论

当题目依次要求 `file_get_contents($_GET['text']) === "welcome to the challenge"`、`include($_GET['file'])` 且 `file` 不能含 `flag`、再对 `$_GET['password']` 反序列化时，可用 `data://text/plain;base64,...` 返回精确内容满足严格相等，用 `php://filter/read=convert.base64-encode/resource=useless.php` 以 Base64 读出被包含文件的源码并发现 `Flag::__toString` 会 `file_get_contents($this->file)`，最后提交 `O:4:"Flag":1:{s:4:"file";s:8:"flag.php";}` 让 `__toString` 读出 flag。

## 原理

- **data:// 包装器可返回任意内容**：`file_get_contents` 支持 URL 包装器，`data://text/plain;base64,<b64>` 的内容完全由攻击者决定；把 `"welcome to the challenge"` 的 Base64 放入即可满足 `===` 严格比较，不依赖远程主机（内网/离线环境同样可用）。
- **php://filter 读源码**：`include($file)` 时若直接包含目标文件，PHP 会执行其中的 PHP 代码而不是显示源码；`php://filter/read=convert.base64-encode/resource=useless.php` 先把文件内容 Base64 编码再交给 include，编码结果是普通文本（不含 PHP 标签），被当作页面内容输出，从而泄露源码。
- **黑名单绕过**：`file` 参数被禁止传入 `flag`（防止直接包含 flag.php），因此先包含 `useless.php` 获取 gadget 源码；源码中的 `Flag` 类定义了 `__toString()`，当对象被当作字符串使用时执行 `file_get_contents($this->file)` 并返回结果。
- **反序列化触发 `__toString`**：`password` 参数被 `unserialize()` 后作为字符串输出/拼接（echo 或字符串上下文），PHP 对对象调用其 `__toString()`；把 `file` 属性设为 `flag.php`，即可让 gadget 读取 flag 而不是被黑名单拦截的包含操作。
- **为什么成立**：三个校验分别被包装器、过滤器与对象魔术方法绕过；flag 的读取不经过 `file` 参数的黑名单，而走 `Flag::file` 属性，属于绕过校验的另一种数据流。

## 触发条件

- 存在 `file_get_contents` 对用户输入做严格内容比较的校验，且 `allow_url_fopen` 开启（data:// 可用）。
- 存在用户可控的 `include()`，且对文件名做了只针对 `flag` 的黑名单。
- 存在对用户输入 `unserialize()` 且结果进入字符串上下文（echo/拼接）的入口，并且可加载到带 `__toString` 读文件能力的类（如题目提供的 `useless.php`）。

## 利用步骤

1. 生成 `welcome to the challenge` 的 Base64，构造 `text=data://text/plain;base64,d2VsY29tZSB0byB0aGUgY2hhbGxlbmdl` 通过第一步严格比较。
2. 用 `file=php://filter/read=convert.base64-encode/resource=useless.php` 让页面输出 useless.php 的 Base64 源码，解码后确认 `Flag::__toString` 会 `file_get_contents($this->file)`。
3. 构造 `password=O:4:"Flag":1:{s:4:"file";s:8:"flag.php";}`，与 `text`、`file=useless.php` 一起提交（`view-source` 查看回显）。
4. 反序列化对象在字符串上下文触发 `__toString`，页面输出 flag.php 内容，得到 flag。

## PoC

```text
GET /?text=data://text/plain;base64,d2VsY29tZSB0byB0aGUgY2hhbGxlbmdl&file=useless.php&password=O:4:"Flag":1:{s:4:"file";s:8:"flag.php";}
```

第一步之后先用 `file=php://filter/read=convert.base64-encode/resource=useless.php` 读源码；第三步的 `file` 参数必须改回 `useless.php`（题目要求包含它），flag 由 `Flag` 对象的属性读取。

## 变体与关联

- `data://` 也可写 `data://text/plain,<urlencoded>` 直接返回明文；`php://filter` 也可用 `convert.iconv.*` 链读源码或绕过前缀限制。
- 若 `__toString` 不自动触发，需要找到 echo/字符串拼接/`strlen` 等把对象转字符串的语句。
- 若 `allow_url_include=Off`，include 无法使用 data:///php://input，但仍可用 php://filter 读源码（php://filter 属于本地包装器，不受 allow_url_include 限制，实际以配置为准）。

## 检测与防御

- 不要对用户输入 `include`/`require`；若必须，固定文件白名单并拒绝任何含 `://` 的输入。
- 关闭 `allow_url_fopen`/`allow_url_include`（按业务需要）；禁止对用户输入 `unserialize`，使用 JSON。
- 黑名单应同时检查协议包装器与路径穿越，而不是只匹配 `flag` 等关键词。
- 将 flag 放在 Web 根目录之外，避免被 include/file_get_contents 直接读取。
