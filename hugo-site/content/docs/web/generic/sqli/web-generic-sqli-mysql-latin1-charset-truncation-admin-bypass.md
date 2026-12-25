---
id: web-generic-sqli-mysql-latin1-charset-truncation-admin-bypass
title: MySQL 字符集转换丢弃不完整 UTF-8 尾字节：admin%c2 在 utf8 连接 + latin1 表下等价于 admin，绕过 === 'admin' 严格比较
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-charset-conversion-incomplete-utf8-truncate-compare-bypass
tags:
- sqli
- mysql
- charset
- latin1
- utf8
- addslashes
- login-bypass
- strict-compare
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:23:40+08:00'
  notes: 已对照原文Latin1默认编码章节与图片02核对；addslashes与严格比较加latin1表下admin%c2逻辑与payload一致；与GBK宽字节卡为相反方向的字符集转换手法
url: /docs/web/generic/sqli/web-generic-sqli-mysql-latin1-charset-truncation-admin-bypass/
draft: false
kb_aliases:
- latin1 截断绕过
- admin%c2
- UTF-8 不完整字节被忽略
- set names utf8 与 latin1 表
- 字符集转换截断
---

## 一句话结论

代码用 addslashes 防注入、又用 `$username === 'admin'` 这类严格比较拒绝 admin 时，若连接字符集为 utf8、表/列字符集为 latin1，把输入写成 `admin%c2`（%c2 是不完整 UTF-8 序列的首字节）即可：PHP 层看到的字符串不等于 `admin` 而放行，MySQL 在 utf8→latin1 转换时丢弃这个不完整序列，比较和查询实际使用的是 `admin`，从而以 admin 身份完成查询。

## 原理

- PHP 的严格比较发生在数据库交互之前：`"admin\xc2" !== "admin"`，拒绝逻辑不触发；addslashes 只处理引号/反斜杠，不会改动 0xC2 字节。
- 拼接后的 SQL 文本按连接层字符集 `character_set_client`（本例为 utf8）解释，字面量是 `'admin\xc2'`。
- MySQL 的 utf8 是阉割版（最多 3 字节）。`\xc2` 是两字节序列的首字节，后面没有合法的续字节（0x80–0xBF），属于不完整多字节序列；把该字面量从 utf8 转换到列/表字符集 latin1 时，MySQL 忽略这个不完整序列而不是报错，转换结果就是 `admin`。
- 于是 `WHERE username='admin\xc2'` 与 `username='admin'` 命中同一行，密码校验、权限判断拿到的都是 admin 的数据。
- 为什么成立：检查视图（PHP 字符串比较）与使用视图（MySQL 字符集转换后的值）对同一段字节的解释不一致，属于"检查与使用解析不一致"，与宽字节注入同源于字符集转换，只是方向相反：宽字节是把反斜杠吞进前一个多字节字符，这里是丢弃不完整的尾字节。

## 触发条件

- 连接层字符集为 utf8（`set names utf8` 或默认），目标表/列字符集为 latin1（老库默认常见）。
- 应用对输入做了 addslashes 等转义，并额外用严格比较/黑名单拒绝 `admin` 等敏感用户名。
- 输入进入带引号的字符串上下文，且 PHP 层与 MySQL 层对字符集的处理存在上述差异。

## 利用步骤

1. 确认 `username=admin` 被拒绝（如提示 `You can't do this.`），而普通用户名可正常查询。
2. 发送 `username=admin%c2`（即字节序列 `admin` + 0xC2），密码任意。
3. 观察查询命中 admin 行（登录成功或页面回显 admin 数据），说明尾部不完整字节被丢弃。
4. 首字节在 %c2–%ef 范围内均可（2/3 字节序列的合法首字节）；%f0–%f4 属于 utf8mb4 四字节首字节，在 utf8 下不是同一行为。

## PoC

```sql
-- 应用拼接后的语句（连接字符集 utf8，表/列 latin1）
SELECT * FROM table1 WHERE username='admin\xc2';
-- MySQL 转换到 latin1 时丢弃 \xc2，实际等价于
SELECT * FROM table1 WHERE username='admin';
```

请求：`?username=admin%c2&password=123`

## 变体与关联

- GBK 宽字节注入（`%df%27` 让反斜杠与 %df 合成汉字、单引号逃逸）是同一字符集转换原理的另一方向，见 [[web-generic-sqli-gbk-wide-byte-escape-bypass]]。
- 若应用还过滤了 `admin` 子串，可用大小写/编码等价形式配合本技巧，但本技巧主要解决的是严格相等比较与转义后的语义还原。
- 仅解决"比较/查询值被截断还原"，不能替代引号逃逸；两者可组合使用。

## 检测与防御

- 统一 PHP 文件、连接层、表、列的字符集（推荐全部 utf8mb4），消除转换环节。
- 使用参数化查询/预编译，不用 addslashes；对敏感用户名的判断放在参数化查询结果之上，而不是比较原始输入。
- 检测：username 等参数以 %c2–%ef 尾字节结尾且其后无续字节；同一用户名带/不带尾字节产生不同的认证结果。
