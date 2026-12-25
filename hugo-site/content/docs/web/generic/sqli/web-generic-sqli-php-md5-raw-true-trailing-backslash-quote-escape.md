---
id: web-generic-sqli-php-md5-raw-true-trailing-backslash-quote-escape
title: PHP md5($str,true) 原始摘要尾字节为反斜杠（md5(128) 以 0x5c 结尾）吃掉 SQL 闭合引号：跨字段重开字符串绕过另一参数 addslashes，OR 1=1# 登录绕过
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-php-md5-raw-trailing-backslash-quote-escape
tags:
- sqli
- php
- md5
- raw-binary
- backslash
- addslashes
- quote-escape
- login-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:50:36+08:00'
  notes: 已对照原文题面源码与 fuzz 截图（md5('128',true) 末字节 0x5c 高亮）核对反斜杠吃掉闭合引号与 user= OR 1=1# payload；本地核算 md5('128')=76dc611d6ebaafc66cc0879c71b5db5c；原文未给该关成功截图（由规则推导），同文 admin 关已实测；原文未给受影响版本
url: /docs/web/generic/sqli/web-generic-sqli-php-md5-raw-true-trailing-backslash-quote-escape/
draft: false
kb_aliases:
- md5 反斜杠逃逸
- md5 raw 反斜杠
- raw md5 backslash escape
- md5(128) 注入
- md5 原始二进制反斜杠
- 跨字段引号重开
- 哈希输出尾字节反斜杠
---

## 一句话结论

当 PHP 把 `md5($input, true)` 的 16 字节原始二进制摘要直接拼进 SQL 单引号字面量（如 `where("password = '$pass' AND user = '$user'")`）时，只要找到原始摘要以反斜杠结尾的输入（如 `md5('128', true)` 末字节为 `0x5c`），这个反斜杠就会转义掉模板里紧跟 `$pass` 的闭合引号，字符串字面量被迫延续到 `$user` 前的开引号才关闭；受 `addslashes` 保护的第二个参数于是整体落到引号之外成为裸 SQL，提交 `user= OR 1=1#` 即令 WHERE 恒真、登录绕过。

## 原理

- **危险 sink**：ORM 的字符串条件接口（如 Doctrine 的 `createQueryBuilder()->where("...")`）收到的是字符串，原样拼进 SQL 文本，不做参数绑定。原文代码为：
  `$pass = md5($this->password, true);` → `$user = $this->sanitizeInput($this->user);`（`addslashes`）→ `->where("password = '$pass' AND user = '$user'")` → `boolval($query->getSingleScalarResult())` 作为登录判定。
- **反斜杠从哪来**：`md5($str)` 默认返回 32 位十六进制文本（`[0-9a-f]`，不含引号/反斜杠）；`md5($str, true)` 返回 16 字节原始二进制摘要，每个字节近似均匀随机，出现 `0x5c`（`\`）的概率约 1/256，可离线批量搜索。原文对 1–1000 做 fuzz，`md5('128', true)` 的摘要十六进制为 `76dc611d6ebaafc66cc0879c71b5db5c`，末字节正是 `0x5c`。
- **引号归属被改变**：模板 `password = '$pass' AND user = '$user'` 在 `$pass` 末尾带 `\` 时变成 `password = '<15 字节>\' AND user = '<user>'`。MySQL 默认把 `\` 当转义符，`\'` 表示字符串内的普通 `'` 字符，本该关闭 `$pass` 字面量的那个单引号被吃掉，字面量一直延续到 `$user` 前面的 `'` 才结束。
- **第二参数为何绕过 addslashes**：此时 `$user` 的值位于引号之外。`addslashes` 只转义 `'`、`"`、`\` 与 NUL，对 ` OR 1=1#` 这种无需任何引号的载荷完全无效；`#` 再把模板尾部属于 `'$user'` 的闭合引号（以及其后内容）注释掉。
- **布尔结果**：整条 WHERE 解析为 `password = '<15 字节>\' AND user = ' OR 1=1`，即 `(password = "<原摘要前 15 字节>' AND user = ") OR 1=1`。AND 优先级高于 OR，左侧比较为假，但 `OR 1=1` 恒真，查询返回行数大于 0，`boolval(getSingleScalarResult())` 为真，`isValid()` 通过。
- **关键点**：请求里只有原文口令 `128` 与无引号的条件串，反斜杠产生在服务端哈希输出里；基于输入关键字的 WAF/正则只能看到 `OR 1=1#`，看不到引号闭合动作，只有源码里看到 `md5(..., true)` 拼 SQL 才能发现。
- **边界**：反斜杠必须位于摘要最后一个字节才能吃掉紧跟的闭合引号（`md5('129', true)` 虽含 `0x5c` 但在中间，不成立）；若 `md5(..., true)` 位于语句末尾、后面没有另一个可控字段，悬空引号只会导致语法错误，拿不到可控注入点。

## 触发条件

- PHP 应用用字符串拼接把 `md5(用户输入, true)` 的结果放进 SQL 单引号字面量（OR 的 `where()` / DQL 字符串接口同样不参数化）。
- 同一 SQL 语句中该字面量之后还有一个攻击者可控字段（如 `AND user = '$user'`），且该字段只做了 `addslashes` 之类的引号转义。
- 数据库为 MySQL 且连接处于默认转义模式（`NO_BACKSLASH_ESCAPES` 关闭）。
- 攻击者能控制哈希输入原文并离线搜到原始摘要以 `0x5c` 结尾的值（约 1/256 命中，可用小整数或字典遍历）。
- 登录/鉴权以查询结果行数（COUNT > 0）判定。

## 利用步骤

1. 审计或源码泄露确认：口令字段经 `md5($x, true)` 处理后拼进 SQL，另一字段在其后且只过 `addslashes`。
2. 离线搜索尾字节为 `0x5c` 的原文：遍历 `1..1000` 得 `128`（`md5('128') = 76dc611d6ebaafc66cc0879c71b5db5c`）；也可用 `for i in range(1000): hashlib.md5(str(i).encode()).digest()[-1] == 0x5c` 或更大字典筛选。
3. 构造 POST：`passwd=128`，`user= OR 1=1#`（表单编码为 `passwd=128&user=%20OR%201=1%23`）。
4. 观察响应：登录成功/进入后台，说明 COUNT 查询恒真。
5. 若后续还有别的条件需要满足，可将其并入 `user` 字段（仍在 `#` 之前且不需要引号），或继续用常规 union/盲注手段取数（本技巧只解决引号逃逸与条件恒真）。

## PoC

```http
POST /login HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

user=%20OR%201=1%23&passwd=128
```

```text
md5('128')        = 76dc611d6ebaafc66cc0879c71b5db5c
md5('128', true)  = 76 dc 61 1d 6e ba af c6 6c c0 87 9c 71 b5 db 5c   （16 字节，末字节 0x5c = '\'）

拼接后的 WHERE：
  password = '<前 15 字节>\' AND user = ' OR 1=1#

MySQL 解析：
  password = '<前 15 字节>\' AND user = '   OR 1=1
  # 闭合 $pass 的引号被末尾 0x5c 转义；字面量延续到 user 前的引号才闭合；
  # user 的 " OR 1=1" 落在引号外，# 注释掉模板尾部引号
```

原文未给出该关登录成功的截图，以上结论由题面代码、`md5('128', true)` 末字节和 MySQL 引号/转义规则推导；同文另一关（admin 登录）已实测拿到 flag，证明同一原理链可用。

## 变体与关联

- 同 sink 的并行手法：`md5($str,true)` 直接产出含单引号的字节串（`ffifdyop` → `'or'6...`），不依赖反斜杠也不依赖第二字段，见 [[web-generic-sqli-php-md5-raw-true-binary-ffifdyop]]。
- 「悬空反斜杠」的其他来源：先 `addslashes` 后 `substr` 截断留下尾部 `\`（[[web-generic-sqli-addslashes-then-substr-truncation-quote-breakout]]）、数据库列宽截断吃掉转义对的一半（[[web-generic-sqli-mysql-column-truncation-backslash-pair-dangling]]、[[web-generic-sqli-frontaccounting-void-transaction-reference-truncation-backslash]]）、单引号被 HTML 实体化但反斜杠未过滤（[[web-generic-sqli-insert-adjacent-params-backslash-quote-swallow]]）。本卡独特之处是反斜杠来自服务端原始 MD5 摘要本身，攻击面在「哈希输出」而非截断或过滤缺陷。
- 变体：`md5($str, true)` 后接 `'` 的模板若不在字符串内（如数字上下文），反斜杠不会生效；`addslashes` 若换成同时转义/禁止反斜杠的校验（如拒绝 `\`）也不成立。
- 变体：不改 `raw_output=true` 的话，可把哈希输入改为二进制/受控字节以定向搜索更多尾字节为 `0x5c` 的原像（字典、长度 2–4 的字符集暴力、或直接跑 fuzz 脚本）。

## 检测与防御

- 检测：源码审计搜索 `md5(` 与 `, true` / `raw_output`，以及 ORM `where(`、DQL 中拼接变量的写法；日志/流量里出现短数字口令与 `OR 1=1#` 组合、或 SQL 文本中出现落在引号内的非可打印/高位字节（原始摘要）；响应差异（无报错、登录成功但口令不符）。
- 防御：全部 SQL 使用参数化/预编译，ORM 使用绑定参数（如 Doctrine `setParameter`），不要向 `where()` 传拼接好的字符串；调用 `md5` 时不要设 `raw_output=true`（原文修复建议即此），必须存二进制摘要时改存 hex/base64 文本；`addslashes` 不能当 SQL 防护；错关闭、禁回显 SQL。
