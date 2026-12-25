---
id: web-generic-sqli-libinjection-eol-comment-encoded-newline-fingerprint-bypass
title: libinjection 语义分析通用绕过：`-- %a%0aunion select...` 让检测端把编码换行当注释、实际解码后换行闭合注释执行 UNION（指纹 SC 不在库中）
type: scenario
domain: web
path: web/generic/sqli
technique: libinjection-eol-comment-encoded-newline-sc-bypass
tags:
- sqli
- waf-bypass
- libinjection
- comment
- encoded-newline
- fingerprint
- union-select
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V983
  verified_at: '2026-11-21T01:13:33+08:00'
  notes: 已对照原文全文与全部3张图片核对：图01 POST /post_sql.php body username=ad1n'-- %a%0aunion select 1,database(),user() -- ，响应打印的 SQL 为 select * from users where user='ad1n'-- %a<换行>union select 1,database(),user() -- ' ，并回显 id=1、user=dvwa、passwd=dvwa@localhost，证实“检测端看字面量 %0a、后端解码为换行结束 -- 注释后执行 UNION”；图03 调试输出显示 -- %a%0aunion... 被 parse_eol_comment 整段当作 TYPE_COMMENT、fingerprint=sc、特征库查无该指纹；图02 为调用流程图。卡内原理/触发条件/PoC/回显与原文一致；已修正“%0a 四个字符”为“三个字符”。dedup 仅自身命中，related 的 safedog 注释解析差异/语义 WAF 分层/版本注释换行 tamper 均为不同机制，new 成立；dup-scan 无涉及。无 sources/URL/作者/文章 ID，4 个关联链接有效；原文未标 CVE/受影响版本，留空正确。未复跑 libinjection 本地测试（原文有调试实测）。
url: /docs/web/generic/sqli/web-generic-sqli-libinjection-eol-comment-encoded-newline-fingerprint-bypass/
draft: false
kb_aliases:
- libinjection 绕过
- libinjection bypass
- 编码换行 %0a 绕过 WAF
- 注释内编码换行
- 指纹 SC
- parse_eol_comment 绕过
- SQL 注入语义分析绕过
---

## 一句话结论

当 WAF/参数检测使用 libinjection 做 SQL 语义指纹、而后端在检测之后才做 URL 解码时，提交 `ad1n'-- %a%0aunion select 1,database(),user() -- `：libinjection 的 `parse_eol_comment` 只查找真实换行字节，看不到字面量 `%0a`，于是把 `-- ` 之后整段当作一个注释 token，最终指纹为 `SC`（字符串+注释），不在其 SQLi 指纹库中，判定为“非注入”；而后端把 `%0a` 解码成换行，`-- %a` 注释在换行处结束，后面的 `union select 1,database(),user()` 正常执行，成功回显数据库名与用户。

## 原理

- **两套解析器的差异**：libinjection 是词法/语义分析库，按字符逐段解析输入并生成指纹（如 `s&1` 表示“字符串 + and + 数字”）；WAF 依据指纹是否命中 SQL 注入特征库来放行/拦截。后端应用则按自己的顺序做 URL 解码、参数解析，再交给数据库。只要两者对同一字节串的“注释边界/换行位置”理解不同，就能构造出检测端认为是注释、数据库认为是可执行 SQL 的 payload。
- **`-- ` 注释的识别**：`parse_dash()` 在遇到 `-` `-` 且第三个字符是空白时调用 `parse_eol_comment()`；后者用 `memchr(..., '\n', ...)` 查找真实换行字节 0x0A。payload 中写的是三个字符 `%` `0` `a`，不是 0x0A，所以找不到行尾，直接把 `-- ` 到输入末尾的全部内容赋成一个 `TYPE_COMMENT` token。
- **指纹变成 SC**：单引号模式下 `ad1n'` 先被解析为字符串 token S，随后整段 `-- ...` 是注释 C，最终指纹 `SC`。libinjection 的注入指纹库中没有 `SC` 这个组合（它通常需要 `s&1`、`1UN` 等表示“字符串/数字 + 操作符/关键字”的结构），因此 `libinjection_is_sqli()` 返回 false，WAF 放行。
- **数据库侧如何执行**：后端把 `%0a` URL 解码为换行 0x0A 后，SQL 变成 `select * from users where user='ad1n'-- %a\nunion select 1,database(),user() -- '`。MySQL 的 `-- ` 注释到行尾（换行）结束，`%a` 是注释内容；换行后 `union select 1,database(),user()` 成为第二条 SELECT，末尾 `-- ` 注释掉原查询剩余部分。原文实测返回 `dvwa` 与 `dvwa@localhost`。
- **为什么“通用”**：任何“检测端不完整解码/按原始字节判断注释边界，执行端完整解码”的组合都可能被同类手法绕过；`%0a` 也可换成 `%0d`、双重编码、Unicode 换行等，取决于两端的解码差异。

## 触发条件

- 防护端使用 libinjection（或类似的词法分析）对参数做 SQLi 检测，且检测发生在 URL 解码之前/只解码一次，而应用/数据库会再次解码或按不同规则处理 `%0a`。
- 注入点位于字符串上下文（单引号/双引号），攻击者可以用 `-- ` 注释掉原查询剩余部分。
- 后端数据库为 MySQL（`-- ` 注释到行尾的语法）；其他数据库可用对应的行注释语法（如 `#` 在某些配置下、`/* */` 需不同构造）。
- 参数能够原样进入 SQL 拼接；若使用参数化查询，则不存在注入，本绕过无意义。

## 利用步骤

1. 确认目标 WAF/检测使用 libinjection：可用其公开指纹/报错行为判断；本地编译 libinjection 的 `example.c` 验证 payload 是否被判定为 not sqli。
2. 构造 payload：在正常闭合（如 `ad1n'`）后用 `-- ` 开启注释，注释内容中放一个字面量 `%0a`，随后接 `union select` 语句，末尾再用 `-- ` 注释掉原 SQL 的残余引号。
3. 本地用 libinjection 测试：`./bin "ad1n'-- %a%0aunion select 1,database(),user() -- "` 应输出 not sqli（指纹 SC）。
4. 将 payload 作为参数提交给目标（保持 `%0a` 不被提前解码，或按目标解码层数调整编码），观察响应是否回显 `database()`/`user()` 结果。
5. 若被拦截，调整编码层数（`%250a`）、换行形式（`%0d%0a`）、注释长度或 `union` 关键字位置，直到检测端与执行端的解析差异成立。

## PoC

libinjection 本地验证（原文）：

```bash
gcc -o bin example1.c libinjection_sqli.c
./bin "ad1n'-- %a%0aunion select 1,database(),user() -- "
# 输出：not sqli（指纹 SC）
```

提交给存在注入的 POST 参数（原文 DVWA 环境）：

```http
POST /post_sql.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=ad1n'-- %a%0aunion select 1,database(),user() -- 
```

后端实际执行的 SQL（解码 `%0a` 后）：

```sql
select * from users where user='ad1n'-- %a
union select 1,database(),user() -- '
```

回显示例：`dvwa`、`dvwa@localhost`。

说明：仅用于授权测试；payload 中的 `ad1n'` 可按目标查询的实际前缀调整。

## 变体与关联

- **换行编码变体**：`%0a` → `%0d`、`%0d%0a`、`%250a`（双重编码）、Unicode 换行；关键是检测端与执行端解码次数/时机不一致。
- **注释变体**：`-- ` 可换 `#`（MySQL，若后端不截断）、`/*!...*/` 版本注释、`/* */` 内联注释；需确保检测端把整段当注释、数据库在换行后继续解析。
- **指纹变体**：其他不在指纹库中的 token 组合（如 `SC`、`S&` 等）也可能被放行；可先用本地 libinjection 测试候选 payload 的指纹。
- **关联**：[[web-generic-sqli-360webscan-whitelist-url-bypass]]（另一类 WAF 规则/解码差异绕过）；[[web-generic-sqli-semantic-waf-layerwise-bypass]]（语义 WAF 分层解析差异）；[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]（版本注释与换行 tamper）；[[web-generic-sqli-waf-newline-keyword-split-hex]]（换行拆关键字类绕过）。
- **边界**：需要注入点存在且后端未参数化；WAF 若在解码后分析、或对 `%0a` 先做归一化，则绕过失效；libinjection 版本/指纹库不同可能已收录 `SC` 组合。

## 检测与防御

- **修复根本**：使用参数化查询/预编译，消除 SQL 拼接；WAF 只能是补充。
- **检测端**：在完整 URL 解码、HTML 实体解码与规范化之后再交给 libinjection；对 `%0a`、`%0d`、双重编码做递归解码；不要仅依赖 libinjection 指纹，结合 AST/正则/数据库语法解析与上下文分析。
- **日志与告警**：记录原始与解码后的参数，关注含 `-- ` + `%0a` + `union select` 的组合；对 `SC` 等低风险指纹但含 `union` 关键字的请求二次审计。
- **运行侧**：数据库账号最小权限；关闭详细报错；对同一来源的 SQL 关键字与编码探测做频控。
