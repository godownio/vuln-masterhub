---
id: web-generic-sqli-md5-digest-quote-brute-mysql-compare-precedence
title: 密码经 MD5 后拼进 SQL：爆破输入让摘要含 '=' 字节闭合引号，借 MySQL 比较左结合 ('a'='b')='c' 得 0='c' 恒真绕过登录
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-md5-digest-quote-brute-mysql-compare-precedence
tags:
- web
- sqli
- mysql
- md5
- hash-injection
- brute-force
- login-bypass
- precedence
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:50:36+08:00'
  notes: 已对照原文对应 writeup 核对：输入 1 时注释回显 SQL、引号内为 MD5('1') 原始字节、推断 WHERE password = binary MD5(password)、爆破使摘要含 273d27、MySQL 比较左结合 ('AAA'='BBB')='CCC' 得 0='CCC' → 字符串转 0 → 0=0 为真、返回第一行 master 均与原文一致；小修正：将单次命中概率由 2^-24 更正为 27×16^-6≈2^-19（约 62 万次期望命中）并同步 staging 草稿；卡内 PoC 为通用化脚本。卡内无比赛名/题目名/队伍名/作者名/来源 URL/文章 ID/靶机 IP/flag 值；domain=web 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，related 的 md5 raw ffifdyop 与 preg 换行卡非同链。
url: /docs/web/generic/sqli/web-generic-sqli-md5-digest-quote-brute-mysql-compare-precedence/
draft: false
kb_aliases:
- MD5 后可控注入
- md5 摘要 单引号 爆破注入
- 273d27 注入
- MySQL 比较优先级 恒真
- password = binary MD5(password) 注入
- hash 输出可控 SQL 注入
---

## 一句话结论

登录处把用户输入做 MD5 后直接拼进 SQL（`SELECT master FROM secret WHERE password = binary '<MD5(input)>'`）时，虽然 `'`、`=` 不会由输入原样出现，但**摘要本身仍是输入可控的**：写脚本爆破密码，使 MD5 结果中出现 `'='` 对应的字节 `0x27 0x3D 0x27`（摘要的 hex 表示里即 `273d27`），引号被闭合后语句变成 `password = binary 'BBB'='CCC'`；MySQL 的比较运算同级左结合，先算 `password = binary 'BBB'` 得 `0`，再算 `0 = 'CCC'` 时把字符串 `'CCC'` 隐式转成 `0`，`0=0` 为真 → `WHERE` 恒真，查询返回表中第一行（`master`）从而绕过登录。

## 原理

- **注入点藏在哈希之后**：原文输入 `1` 时页面注释里回显了 SQL，引号内是 16 字节非可打印数据，换算正是 `MD5('1') = c4ca4238a0b923820dcc509a6f75849b`，据此推断后端是 `WHERE password = binary MD5($password)`（把密码的 MD5 原样/按原始字节嵌进 SQL 字符串）。
- **哈希输出可控**：MD5 是确定性函数，输入空间极大 ⇒ 总能把输出“撞”到所需形态。这里需要输出里出现 3 字节序列 `27 3d 27`（`'=`）。原文写作“使 MD5 后的 hex 数据刚好含有 `'='` 的 hex 值（`273D27`）”：即摘要的 hex 串包含 `273d27` ⇒ 原始摘要含 `'='`。单次爆破命中概率约 27×16^-6 ≈ 2^-19（约 62 万次期望命中），爆破几十万次即可（脚本原文未在正文内，附在附件）。
- **闭合后的语句与优先级**：摘要中第一个 `'` 结束原字符串，随后 `=` 又开一个新字符串，最后一个 `'` 闭合，形如 `password = binary 'AAA'='BBB'='CCC'`。MySQL 中 `=` 等比较运算符同优先级、从左到右结合：
  1. 先算 `password = 'AAA'`（或 `password = binary 'AAA'`）——不相等 → 结果 `0`；
  2. 再算 `0 = 'BBB'` —— MySQL 拿数字和字符串比较时把字符串转数字，`'BBB'` → `0` → `0 = 0` 为 `TRUE`；
  3. 若还有第三段，同理 `1 = 'CCC'`？原文的写法是把中间段当“列比较” `('AAA'='BBB')='CCC'`，即 `'AAA'='BBB'` 为 `0`，`0='CCC'` → `'CCC'` 转 `0` → `0=0` 真。
  最终 `WHERE` 条件恒真，`SELECT master ... LIMIT 1` 返回第一条记录。
- **为什么可信**：整条链不依赖引号从输入直接进来，而是依赖“摘要输出可被暴力塑形”——对“先 hash 再拼接”的写法是通用的绕过视角；同时利用 MySQL 的比较结合性 + 字符串转数字隐式转换。

## 触发条件

- 后端把用户输入 hash（MD5）后直接字符串拼接进 SQL，没有参数化/预处理；
- 摘要以**原始字节**（`md5($pw, true)` 或 `hex2bin(md5($pw))` 等）或等价可含任意字节的形式嵌在引号里；若只是 32 位十六进制文本 `[0-9a-f]{32}` 拼接则永远没有 `'`/`=`，此法不成立；
- 数据库为 MySQL（`0 = '非数字串'` 隐式转 0 的行为）；
- 能离线计算并爆破 MD5（无盐/盐已知）。

## 利用步骤

1. 输入 `1` 触发报错/注释回显，读 SQL：确认引号内是否正好是 `MD5('1')` 的原始摘要，判定 hash 后拼接的结构。
2. 计算需要的最小注入形态：要让摘要中出现 `'`（0x27）+ `=`（0x3d）+ `'`（0x27）三个字节；也可用 `' or '1'='1` 之类更长序列（概率更低），最短的就是 `'='`。
3. 写脚本爆破短密码，检查 `md5(pw.encode()).digest()` 是否包含 `b"'='"`；命中的密码及其摘要 hex 中会出现 `273d27`。
4. 用该密码提交登录：后端拼出 `... WHERE password = binary '<前段>'='<后段>'`，按左结合求值为 `0 = '<后段>'` → 字符串转数字 0 → 0=0 真 → 返回第一行 `master`。
5. 用返回的 `master`（终止/停用密钥）进入后台拿 flag（或继续其它操作）。
6. 若第一次命中位置靠后导致左侧语法不合法，可继续爆破其它命中样本或调整断言（确保第一个引号后紧跟 `=`）。

## PoC

```python
import hashlib

# 爆破一个密码，使 MD5 原始摘要中出现 b"'='"（hex 表示中含 273d27）
for i in range(1, 5_000_000):
    pw = str(i)
    d = hashlib.md5(pw.encode()).digest()
    if b"'='" in d:
        print("password =", pw, "md5 =", d.hex(), "pos =", d.find(b"'='"))
        break
# 提交 password=<pw> 后，后端拼接形如：
#   SELECT master FROM secret WHERE password = binary '<...>'='<...>'
# MySQL 左结合求值： (password = binary '<前段>') = '<后段>'  ->  0 = '<后段>'  ->  0 = 0  ->  TRUE
# 返回第一行 master 值
```

```text
# 需要的字节序（摘要 hex 中可见）：
#   '  = 0x27
#   =  = 0x3D
#   '  = 0x27
# 命中样本 hex 例：........273d27........
```

## 变体与关联

- 关联：[[web-generic-sqli-php-md5-raw-true-binary-ffifdyop]]（`md5($str, true)` 原始二进制直接拼 SQL：`ffifdyop` 的摘要含 `'or'` 直接绕过）、[[web-generic-sqli-mysql-false-injection-implicit-cast-constant-true]]（MySQL 隐式类型转换恒真思路）、[[web-generic-sqli-login-password-unquoted-or-bypass]]（未加引号的 `or` 优先级）。
- 关联：[[web-generic-auth-php-md5-loose-comparison-error-code]] / PHP 弱比较系列——都是“比较语义/类型转换”被利用，但本卡在 SQL 层。
- 变体：哈希算法换成 SHA1/SHA256 时同样可爆破含 `'=` 的摘要，只是空间更大（SHA1 3 字节序列期望 ~16^-6 也能在千万级内撞到）；需要的注入序列越长越难；也可寻找含 `\` 的摘要（0x5c）做转义注入变体。
- 边界：hex 文本直拼（无字节化）不可行；PDO 预处理/转义函数不可行；若查询带 LIMIT 0 或校验行数=1 可能失败；MySQL 8 默认仍 `0='x'` 隐式转 0（warning）。

## 检测与防御

- 检测：代码审计查 `md5(`/`sha1(` 返回值是否直接进入 SQL 字符串拼接（`"WHERE ... = '$hash'"`）；数据库日志/SQL 监控里出现了引号内包含 `'='` 结构的语句；登录接口错误回显或注释中泄露 SQL。
- 防御：一律使用参数化查询/预处理（`PDO::prepare` + `bindValue`），绝不拼接 hash 结果；hash 值先用 `preg_match('/^[0-9a-f]{32}$/')` 白名单校验再入库比较；关闭 `mysqli` 多语句与报错回显；`sql_mode` 严格化并对比较加 `BINARY`/`STRCMP` 显式语义。
