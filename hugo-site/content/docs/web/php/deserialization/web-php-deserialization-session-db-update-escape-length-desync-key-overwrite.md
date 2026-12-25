---
id: web-php-deserialization-session-db-update-escape-length-desync-key-overwrite
title: PHP 数据库 session 处理器 UPDATE 未转义反斜杠：escape 翻倍 + SQL 字面量还原致 s:N 长度错位吞字符，用户名注入 ;data| 重复键覆盖 $_SESSION['data']
type: scenario
domain: web
path: web/php/deserialization
technique: php-session-db-update-backslash-length-desync-duplicate-key-overwrite
tags:
- php
- session
- deserialization
- session-handler
- length-mismatch
- backslash-escape
- duplicate-key
- session-forgery
- sql-literal
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:57:18+08:00'
  notes: 已对照原文核对：MySessionHandle::write 的 UPDATE 未 addslashes、escape 反斜杠翻倍经 SQL 字面量还原致 s:N 长度少 k 字节、16 个反斜杠对应 52 字节用户名（14+位数）、用户名 ;data|s:40:"s:32:"<文件名>"; 的重复键覆盖与 _SESSION[data] 伪造均一致；已把原文未支持的“create() 插入路径有转义”改为原文未说明（KB 与草稿同步）；dedup top 候选均 related；无受影响版本。
url: /docs/web/php/deserialization/web-php-deserialization-session-db-update-escape-length-desync-key-overwrite/
draft: false
kb_aliases:
- 数据库 session 处理器 UPDATE 未转义
- session 序列化长度错位吞字符
- escape 反斜杠翻倍 SQL 字面量减半
- session 重复键 data 覆盖
- username 注入 session 键值对
- PHP session_decode 边界错位
- MySessionHandle write UPDATE 注入
---

## 一句话结论

当 PHP 应用用自定义数据库 session 处理器保存会话时，若 `write()` 把 `session_encode()` 的结果直接拼进 `UPDATE` 的 SQL 字符串（未 addslashes/未参数化），而序列化前又对用户输入做“反斜杠翻倍”的过滤（如 escape() 把 `\` 换成 `\\`），MySQL 字符串字面量解析会把 `\\` 还原回 `\`，导致存储的 `s:N:"..."` 内容比声明长度少 k 字节。PHP session 解码器按声明长度越界读取，吞掉原闭合引号及随后 `";username|s:<LEN>:` 的字节，把用户名起始的 `"` 当作闭合引号、把用户名首字符 `;` 当作终止分号；随后用户名里预埋的 `;data|s:40:"..."` 被解析成第二个 `data` 键。PHP session 同名键后值覆盖前值，`$_SESSION['data']` 被整体替换成攻击者指定的序列化串。

## 原理

- **session 编码格式与解码语义**：默认 `php` 序列化处理器把 `$_SESSION` 编码成 `键|序列化值` 的串联，如 `data|s:288:"O:7:"Session":4:{...}";username|s:9:"wonderkun";`。解码时逐个解析 `键|值`：`s:N:"..."` 先按声明长度 N 读走内容，再要求下一个字符是 `"`（其后是 `;`）。同一串内后出现的同名键直接覆盖前值——`data|s:5:"guest";data|s:5:"admin";` 解析后 `$_SESSION['data']` 是 `admin`。
- **写入路径的转义不对称**：自定义处理器 `write($session_id, $data)` 收到 `session_encode()` 的整段字符串后，直接 ``UPDATE ... SET `data` = '{$data}'`` 拼接（无 addslashes、无预处理；`else` 分支走 `$this->dbsession->create([...])` 数组插入，原文只点出 update 未 addslashes，未说明 create 路径是否转义）。序列化前应用对所有输入调用了 escape()：`'`→全角、`\`→`\\`（翻倍）、`(`/`)`→全角，**不处理 `"`、`;`、`|`**。
- **长度被 SQL 字面量“吃掉”**：攻击者在会进会话的字段（如 User-Agent）里放 k 个反斜杠。escape 后是 2k 个，`serialize()` 按 2k 计入 `s:N` 的 N；未转义的 `$data` 进入 SQL 后，MySQL 解析字符串字面量时每个 `\\` 变成 `\`，实际入库只剩 k 个。存储串内容因此比声明长度 N 少 k 字节。
- **越界吞字符**：session 解码器完全信任 `s:N` 的声明长度。读完实际内容（N-k 字节）后它继续把后续 k 个字节当作字符串内容吞掉——正好是 `";username|s:<LEN>:`（`"`、`;`、`username`、`|`、`s`、`:`、长度数字、`:` 共 `14 + 位数` 字节）。吞完后它要求下一个字符是 `"`，恰好落在用户名取值的起始引号上；再下一个字符是用户名首字符 `;`，恰好作为该 `s` 值的终止分号。
- **重复键覆盖**：攻击者注册的用户名形如 `;data|s:40:"s:32:"<32 位文件名>";`。首字符 `;` 关闭被拉长的前一个 `s` 值；紧随其后 `data|s:40:"..."` 被解析为新键值对：40 字节内容 `s:32:"<文件名>";` 之后，用户名序列化串自身的结尾 `";` 恰好充当该值的闭合引号与分号。解析器把它写入 `$_SESSION['data']`，覆盖前面真正的 `data` 值。
- **成立根因**：会话串没有完整性保护；写路径过滤/转义与 SQL 字面量解析对反斜杠的层数不一致；session 解码器按声明长度绝对信任、允许重复键后写覆盖，且过滤函数放行了 `"`、`;`、`|` 这三个序列化结构字符。

## 触发条件

- 使用 `session_set_save_handler` 一类自定义 DB session 处理器，`write()` 把 `session_encode()` 原始串手工拼进 SQL，且入库后实际字节数与序列化声明长度存在偏差（典型：escape 翻倍 + UPDATE 未 addslashes 被 SQL 字面量减半）。
- 序列化前对用户输入做了“反斜杠翻倍”类过滤（`str_replace('\\','\\\\',...)` 等），且该输入会写进会话数据（登录后记录 User-Agent、写入昵称/用户名等）。
- 会话串中同时存在两类可控成分：可控“值”（制造长度差）与可控“键值对文本位置”（如用户名被单独序列化为 `username|s:<LEN>:"..."` 且位于 `data` 之后）。
- 使用默认 `php` 序列化处理器（`key|value` 串格式）；攻击者可控的过滤未覆盖字符（`"`、`;`、`|`）。

## 利用步骤

1. 注册账户，用户名填 `;data|s:40:"s:32:"<32 位文件名>";`（共 52 字节；其中 40 字节值是 `s:32:"<文件名>";`）。该用户名会作为 `username|s:52:"..."` 进入会话串。
2. 用该账户登录，使会话中记录可控字段（如 User-Agent）。将 User-Agent 设为 k 个反斜杠，k = `14 + 用户名长度位数`（52 字节用户名 → 16 个）。
3. 触发会话自动写回（登录后的普通请求即可，脚本结束 `write()` 执行 UPDATE）：反斜杠 escape 后按 2k 计入 `s:N`，再被 SQL 字面量还原为 k，入库串少 k 字节。
4. 下一次 `session_start()` 的 `read()` 读出该串并 session_decode：`data` 值吞掉 `";username|s:52:` 后以用户名起始 `"` 闭合、以用户名首字符 `;` 终止，随后解析出注入的 `data|s:40:"s:32:"<文件名>";"`，覆盖 `$_SESSION['data']`。
5. 业务随后对 `$_SESSION['data']` 的处理（如 `unserialize($_SESSION['data'], ["allowed_classes"=>["Session"]])`）就得到攻击者指定的字符串，可继续接 autoload 包含等利用。

## PoC

```python
# 1) 注册用户名（52 字节）：;data|s:40:"s:32:"<32 位文件名>";
fname    = "28mlzz380bs8e4sr6e98xzqxbdx2lj9m"      # 上传的 shell 文件名（不含 .php）
inner    = f's:{len(fname)}:"{fname}";'             # 40 字节：s:32:"...";
username = f';data|s:{len(inner)}:"{inner}'         # 52 字节：;data|s:40:"s:32:"...";

# 2) 登录后 User-Agent 设为 k 个反斜杠（k = 14 + 用户名长度位数）：
k  = 14 + len(str(len(username)))                   # 52 字节（2 位数）→ k = 16
ua = "\\" * k

# 3) 入库串（示意，N 按 escape 后的 2k 个反斜杠计数，SQL 解析后只剩 k 个）：
# data|s:N:"O:7:"Session":4:{...s:18:" Session userAgent";s:M:"\\\\...(escape 后 32 个)";...}";
# username|s:52:";data|s:40:"s:32:"28mlzz380bs8e4sr6e98xzqxbdx2lj9m";";
# 解码后的 $_SESSION['data'] = 's:32:"28mlzz380bs8e4sr6e98xzqxbdx2lj9m";'
```

对齐关系：吞掉的 k 个字节是 `";username|s:52:`；下一字节（用户名起始 `"`）充当闭合引号，再下一字节（用户名首字符 `;`）充当终止分号。用户名长度或位数变化时同步重算 k；过滤函数与 SQL 层若对反斜杠的层数不同，按实际净差调整 k。

## 变体与关联

- **变体**：存放可控反斜杠的字段不限于 User-Agent，任何写入 `$_SESSION` 且被序列化的用户输入（Referer、昵称、邮箱等）都行；用户名长度变化时按 `14 + 位数` 重算 k。
- **变体**：也可反过来让声明长度偏小、提前截断，或利用同一错位让后续 `unserialize($_SESSION['data'])` 命中其它预置结构。
- **同族**：`web-php-deserialization-session-file-str-replace-blacklist-shortening-escape`（session 文件 + str_replace 缩短致长度失配）、`web-php-deserialization-char-escape-pop-dbctrl-sqli`（str_replace 增长致字符逃逸）——本质都是 `s:N` 声明长度与实际字节不一致；本卡差异是数据库 session 写路径 escape 与 SQL 字面量两层反斜杠不对称造成的“变短 + 重复键覆盖”。
- **关联**：`web-php-file-inclusion-autoload-string-classname-dynamic-static-call-dir-include`（伪造出的字符串类名再触发 autoload 包含上传文件）；`web-php-deserialization-session-handler-mismatch-upload-progress-inject`、`web-php-deserialization-session-soapclient-crlf-ssrf`（session 处理器/格式差异系列）。

## 检测与防御

- session 写入统一用参数化查询（预处理/绑定参数），禁止把 `session_encode()` 结果拼进 SQL；INSERT/UPDATE 路径的转义策略必须一致。
- 不要把会改变字节数的过滤叠加在“序列化之后”：输入规范化应在进入 `$_SESSION` 之前完成，并避免 `\`→`\\` 这类翻倍处理与序列化边界交叉。
- 会话数据加完整性保护（HMAC 或仅服务端不可变存储）；解码后校验键集合与期望结构，对重复键/异常长度告警。
- 检测：监控 session 存储中 `s:N:"..."` 声明长度与内容不一致、连续反斜杠、字段内出现 `;`、`|`、`data|s:` 等序列化结构；对携带大量反斜杠的 User-Agent 及含 `;`/`|` 的用户名告警。
- 边界：依赖默认 `php` 处理器（`key|value` 串格式）；若为 `php_serialize`，整体是单个 `serialize($_SESSION)` 串，键覆盖语义一致但拼接结构与对齐方式不同，需重新计算。
