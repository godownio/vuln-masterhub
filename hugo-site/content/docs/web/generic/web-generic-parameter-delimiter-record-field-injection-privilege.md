---
id: web-generic-parameter-delimiter-record-field-injection-privilege
title: 定界符记录字段注入：用户资料存竖线分隔文件且不过滤分隔符时，编辑邮箱注入 |admin| 伪造特权字段提权
type: scenario
domain: web
path: web/generic
technique: parameter-delimiter-record-field-injection
tags:
- delimiter
- injection
- record-forgery
- privilege-escalation
- file-storage
- parameter-delimiter
cve:
- CVE-2003-1350
severity: high
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1195
  verified_at: '2026-12-13T23:06:24+08:00'
  notes: 已对照原文全文与6张图片核对：01 定界符-正常聚合、02 单引号定界符触发unterminated quoted string与生成SQL、03/04 test_sql_userinfo与sql_admin表、05 正常输出、06 payload_1注入读出admin口令。卡片聚焦竖线分隔记录字段注入提权（Poster V2/CVE-2003-1350，原文为历史产品机制描述未提供可运行环境，confidence=low合理）；Django StringAgg部分由既有已验证卡覆盖，非重复。dedup除自身外均new。未设affected_versions（原文无版本区间）。
url: /docs/web/generic/web-generic-parameter-delimiter-record-field-injection-privilege/
draft: false
kb_aliases:
- 参数定界符注入
- 定界符注入提权
- 竖线分隔用户文件注入
- mem.php 提权
- 记录字段伪造
- Parameter Delimiter
---

## 一句话结论

应用把用户资料序列化成定界符分隔的扁平记录（如 `用户名|密码|邮箱|权限|` 存进文件），编辑资料时又不过滤字段中的分隔符时，攻击者在邮箱等字段注入 `|admin|` 就能让记录多出一个特权字段，解析器按位置取值即把普通用户提权为管理员（Poster V2 / CVE-2003-1350 一类）。

## 原理

- **记录格式依赖分隔符切分**：这类程序用 `|`、`,` 等字符划分字段边界，读取时按分隔符 `split` 后按位置取值（如第 4 个字段是权限）。分隔符是数据格式的元字符，字段值里出现它就会改变字段边界。
- **输入未编码**：编辑资料时只拼接字符串、不对字段值中的分隔符做转义/编码，攻击者可控字段（邮箱、地址、备注等）里的 `|` 会原样写入记录文件。
- **越位写入特权字段**：原文示例记录为 `panda|12345678|panda@cnpanda.net|admin|`；普通用户 test 把邮箱改为 `test@test.com |admin|` 后，记录变成 `test|5211314|test@test.com|admin|normal|`，第 4 个字段被解析为 admin，普通用户获得管理员权限。
- **为什么成立**：本质与 SQL 注入相同的「数据/语法边界混淆」，只是发生在应用自解析的文本记录格式里——分隔符就是这套格式的语法字符，未编码的用户数据越过分隔符即改写结构。
- **同类面**：行式记录的换行符注入可伪造整条记录（见变体）；SQL 模板里分隔符参数直拼（如 Django StringAgg）是同一思路在 SQL 层的体现。
- **边界**：现代应用多用数据库/JSON 等结构化存储，此类文件式用户库已少见；若解析器对字段做引号包裹与转义、或对分隔符做白名单过滤，则不成立。

## 触发条件

- 应用使用定界符分隔的扁平记录（文件、缓存或单字段串）保存用户资料，字段按位置解析。
- 资料编辑/注册入口允许用户控制某个字段且不过滤记录分隔符（如 `|`）。
- 特权/角色字段位于分隔符之后的固定位置，解析时直接取用。
- 原文为 2003 年前后的文件式用户库产品（Poster V2、List Site Pro），现代环境需在自研配置/缓存格式中寻找同类实现。

## 利用步骤

1. 注册普通用户，观察资料编辑与存储行为，推断记录格式与分隔符（如从备份文件、导出的配置或报错中确认 `name|password|email|privilege|` 布局）。
2. 在可编辑字段（如邮箱）中注入分隔符与目标值：`test@test.com |admin|`，使写入后的记录多出一个权限字段。
3. 重新登录或访问管理功能，验证解析器是否按位置把注入值当作特权字段。
4. 同理可尝试覆盖后续记录（换行注入）或其他用户字段，扩大影响。

## PoC

```text
# 原始记录（| 分隔：用户名|密码|邮箱|权限）
panda|12345678|panda@cnpanda.net|admin|
test|5211314|test@test.com|normal|

# 普通用户编辑资料，邮箱填入
test@test.com |admin|

# 写入后的记录变为
test|5211314|test@test.com|admin|normal|
# 第 4 个字段被解析为 admin，完成提权
```

说明：原文引用历史产品（Poster V2 / CVE-2003-1350）的机制描述，未提供可运行环境；仅限授权环境验证。

## 变体与关联

- **换行伪造整条记录**：行式记录（一行一条）中注入换行可伪造新记录而非仅新增字段，见 [[web-generic-cobol-line-sequential-memo-newline-record-injection]]（定长转账记录伪造）。
- **SQL 层的分隔符直拼**：Django StringAgg 把 delimiter 参数直接格式化进 `STRING_AGG(expr, '<delimiter>')` 模板，单引号闭合即可改写查询，见 [[web-python-framework-django-stringagg-delimiter-sqli]]。
- **通用思路**：OWASP Parameter Delimiter——凡是把用户输入拼进带定界符的结构化格式（记录文件、CSV、协议行、序列化串）而未编码分隔符，都可能发生字段/记录注入。
- 边界：原文所述文件式用户库基本淘汰，本卡价值在于审计自研格式（配置、缓存、导入导出）时检查分隔符是否被转义。

## 检测与防御

- **存储层**：改用结构化序列化（JSON/数据库表），或按 RFC 4180 一类规范对字段做引号包裹与分隔符转义；解析时使用成熟的 CSV/记录解析库而非 `split`。
- **输入层**：对进入定界符格式的字段做分隔符白名单/转义，禁止 CR/LF 与格式分隔符。
- **审计**：搜索 `explode`/`split`/`join` 与定界符字面量成对出现的代码，检查用户可控字段是否参与拼接。
- **检测**：用户资料字段中出现记录分隔符（如 `|`、换行）后紧跟权限关键字（admin/role/privilege）；配置/用户文件被非预期修改。
