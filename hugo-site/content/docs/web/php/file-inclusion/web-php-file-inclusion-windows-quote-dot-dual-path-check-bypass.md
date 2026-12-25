---
id: web-php-file-inclusion-windows-quote-dot-dual-path-check-bypass
title: 文件包含双路径内容比较校验绕过：Windows 引号被当作点，文件名 `"/test` 让清洗路径指向不存在的 .test 而原路径仍可包含
type: scenario
domain: web
path: web/php/file-inclusion
technique: windows-quote-as-dot-dual-path-check-bypass
tags:
- php
- lfi
- windows
- path-normalization
- filter-bypass
- file-inclusion
- quote-dot
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:32:05+08:00'
  notes: 已对照原文核对：双路径 file_get_contents 比较、Windows 引号按点解析与 Linux 反斜杠变体均与原文一致；未本机复现。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-windows-quote-dot-dual-path-check-bypass/
draft: false
kb_aliases:
- Windows 引号文件名
- shell"php 等价 shell.php
- FindFirstFile 把引号解释为点
- 双路径 file_get_contents 比较绕过
- path_sanitizer 失配
- 文件名过滤绕过
---

## 一句话结论

当文件包含功能用「原文件名路径」与「清洗后文件名路径」的 `file_get_contents` 结果是否相等来决定拦截时，在 Windows 上提交文件名 `"/test`：原路径 `./files/"/test` 中的 `"` 被 Windows 文件 API 当作 `.`，解析为 `./files/./test`（上传文件存在）；清洗器只删除 `/` 与 `\`，得到 `./files/"test` → `./files/.test`（不存在），两边内容必然不同，校验放行，随后 include 原路径执行上传的文件。

## 原理

- **Windows 路径规范化**：Win32 文件 API（`FindFirstFile` 等）在解析路径时把 `"` 当作 `.`，`shell"php` 与 `shell.php` 指向同一个文件；Linux 没有这种规范化。
- **校验逻辑**：代码先拼出 `$read_file = "./files/" . $filename`，再拼出 `$read_file_with_hardened_filter = "./files/" . path_sanitizer($filename, true)`；`path_sanitizer(true)` 只把 `/`、`\` 替换为空，然后比较两个路径字符串是否相同、或两次 `@file_get_contents` 的内容是否相同，相同则拦截。
- **失配构造**：文件名 `"/test` 时，原路径为 `./files/"/test`，Windows 按 `"`→`.` 解析成 `./files/./test`，读到上传的文件；清洗路径为 `./files/"test`，Windows 解析成 `./files/.test`，文件不存在、`file_get_contents` 返回 `false`。两者内容不同，不满足拦截条件。
- **为什么成立**：校验比较的是「两次读取结果」，而清洗器删除的字符与 Windows 规范化字符不一致；清洗路径被引号引到另一个不存在的文件名，比较对象失效，形成 fail-open。随后 include 使用的是未清洗的原路径，因此攻击者控制的文件被包含执行。
- **Linux 上的同型绕过**：原文指出如果目标在 Linux，直接创建文件名为 `bb\` 的文件即可——原路径 `./files/bb\` 是字面文件名（存在），清洗后 `./files/bb` 不存在，同样失配。该比较式校验在两个平台都可绕过。

## 触发条件

- PHP 应用同时具备「写文件/上传」与「按用户提供的文件名 include」两个功能。
- 拦截逻辑比较原始路径与清洗后路径的读取内容（或路径字符串），清洗只删除 `/`、`\` 等有限字符。
- 服务器为 Windows（`"` 被当作 `.`）；若为 Linux 则用清洗器会删除的字面字符（如 `\`）构造文件名。
- 上传目录中可创建文件名含相应特殊字符的文件。

## 利用步骤

1. 判断目标平台：测试文件名特殊字符的行为差异（原文用 `?put&b|`、`?put&b:`、`?put&b?` 等探测），确认是 Windows。
2. 用写文件/上传功能创建文件名为 `test` 的文件，内容为 PHP 代码（若内容过滤只留符号，见关联的无字母数字构造）。
3. 提交包含文件名 `"/test`（引号 + 斜杠 + 文件名）。
4. 校验放行后代码 include `./files/./test`，执行上传内容。

## PoC

```text
上传文件名: test
包含参数:   "/test

原路径解析:   ./files/"/test  --Windows-->  ./files/./test    (存在，读到内容)
清洗路径解析: ./files/"test   --Windows-->  ./files/.test     (不存在，读到 false)
两次 file_get_contents 不同 -> 不拦截 -> include 原路径
```

无完整请求报文 PoC：原文未贴出该题完整的请求/响应细节，仅给出上述路径与解析结果。

## 变体与关联

- 变体（Linux）：上传文件名 `bb\`，原路径 `./files/bb\` 存在、清洗路径 `./files/bb` 不存在，同样绕过比较。
- 变体：若清洗器改为删除其它字符（如 `.`、`#`），可找对应平台规范化后可解析、清洗后失效的字符构造失配。
- 关联：内容过滤只允许符号时的无字母数字 webshell 构造 [[web-php-rce-no-alnum-array-string-boolean-index-self-increment]]；另一类「校验副本与使用值不一致」见 [[web-php-file-inclusion-fileguard-check-use-mismatch-hash-truncation]]（`#` 截断 + rawurldecode 造成 check-use 分歧）。
- 边界：目标为 Linux 且清洗器不删除任何可用于文件名的字符；或校验改为「include 后」的同一路径、只做一次读取；或上传目录不可创建特殊字符文件名。

## 检测与防御

- 检测：文件名中出现 `"`、`\` 等非常规字符；同一请求对两个近似路径各做一次 `file_get_contents`；包含参数与上传文件名高度相似但多一个特殊字符。
- 防御：不要用「两次读取结果比较」做安全判断，直接对文件名做白名单（仅 `[A-Za-z0-9_-]`）并拒绝包含路径分隔符；include 使用规范化后的真实路径并做前缀校验；上传文件不可执行。
