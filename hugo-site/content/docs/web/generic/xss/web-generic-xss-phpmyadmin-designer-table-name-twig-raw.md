---
id: web-generic-xss-phpmyadmin-designer-table-name-twig-raw
title: phpMyAdmin Designer 数据库/表名存储型 XSS：Twig |raw 原样输出恶意表名，低权限用户打管理员（CVE-2019-18622 实为 XSS）
type: scenario
domain: web
path: web/generic/xss
technique: phpmyadmin-designer-table-name-twig-raw-xss
tags:
- php
- phpmyadmin
- xss
- stored-xss
- twig
- raw
- designer
- cve
- admin
cve:
- CVE-2019-18622
severity: high
confidence: high
affected_versions: phpMyAdmin < 4.9.2（原文引用官方公告：至少影响 4.7.7）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1234
  verified_at: '2026-12-14T08:39:17+08:00'
  notes: 已对照原文全文与全部13张图片核对：move.js 与 database_tables.twig 的 |raw 修复 diff、db_designer.php 请求与 JSON 编码报错、SQL 日志中 %df%27 未闭合引号、utf8mb4 连接字符集、Twig raw 与 autoescape 对比、v4.9.1 弹窗与 v4.9.2 转义、PMASA-2019-3 与修复 commit 均与原文一致；affected_versions 按原文引用的官方公告填 <4.9.2 且至少影响 4.7.7；无未验证点
url: /docs/web/generic/xss/web-generic-xss-phpmyadmin-designer-table-name-twig-raw/
draft: false
kb_aliases:
- phpMyAdmin Designer XSS
- CVE-2019-18622
- PMASA-2019-5
- 表名 XSS
- Twig raw XSS
- 数据库名 XSS
---

## 一句话结论

phpMyAdmin < 4.9.2 的 Designer 功能把数据库/表名用 Twig 模板 `|raw`（关闭 autoescape）直接输出；攻击者只要有建库/建表权限，创建名为 `<script>alert(0)</script>` 的表，管理员打开该库的 Designer 页面时脚本就在其会话中执行（存储型 XSS）。官方公告称这是 SQL 注入（CVE-2019-18622），但实际可复现点与修复内容都是前端输出转义，同类的 CVE-2019-11768 亦然。

## 原理

- **`|raw` 关闭转义**：Designer 页面模板 `templates/database/designer/database_tables.twig` 用 `{{ designerTable.getTableName()|raw }}` 输出表名；Twig 的 `|raw` 让 autoescape 失效，表名中的 HTML/JS 原样进入页面。
- **JS 拼 DOM 同样未转义**：`js/designer/move.js` 的 `addTableToTablesList` 用字符串拼接 `db + '.' + table` 构造 DOM，`Click_option` 直接给 `innerHTML` 赋值——表名/列名在属性与文本位置都未经文本化处理。
- **修复即转义**：4.9.2 的提交（`c1ecafc3`）把 Twig 的 `|raw` 删除、move.js 改用 `$('<div/>').text(...).html()`、`$(...).val(db)` 等按文本/属性值设置；v4.9.2 页面源码中表名显示为 `&lt;script&gt;alert(0)&lt;/script&gt;`，不再执行。
- **攻击链**：低权限用户（有 CREATE 权限）在建库/建表时把库名或表名设为 XSS payload → 管理员在 phpMyAdmin 中打开该库的 Designer → 表名经 `|raw` 输出 → 脚本以管理员身份执行，可读取 CSRF token、发起 SQL 请求、导出数据或进一步提权。
- **为什么不是公告所说的 SQL 注入**：表名进入查询前经过 `escapeString`（`mysql_real_escape_string`）；连接字符集按服务端版本设置为 `utf8mb4`（非 gbk），宽字节注入不成立；作者实测的 `%df%27` 在 URL 编码层并未解码成 `\xdf\x27`，SQL 日志中保持字面量，无法闭合引号。修复内容全部是前端输出转义，因此实际修复的是 XSS。

## 触发条件

- phpMyAdmin < 4.9.2（原文引用公告：至少影响 4.7.7）。
- 攻击者拥有建库/建表权限，能把恶意 HTML/JS 放进数据库名或表名（MySQL 反引号标识符允许 `<`、`>` 等字符）。
- 管理员会打开该数据库的 Designer 页面（或页面加载表名列表的其他位置）。
- 页面无 CSP 等额外缓解，内联脚本可执行。

## 利用步骤

1. 以低权限账号创建表（或库），名称设为 XSS payload，例如 `` CREATE TABLE `<script>alert(0)</script>` (id int); ``。
2. 等待或诱导管理员登录 phpMyAdmin 并打开该数据库的 Designer 页面。
3. 表名在 Designer 中经 `|raw` 原样输出，脚本在管理员会话中执行；把 payload 换成窃取 CSRF token、调用 SQL 接口、导出数据或创建管理员的脚本即可扩大危害。

## PoC

```sql
CREATE TABLE `<script>alert(0)</script>` (id int);
```

```text
v4.9.1 Designer 页面源码（表名原样输出）：
<td ...>
    <script>alert(0)</script>
</td>

v4.9.2 同一页面（已转义）：
&lt;script&gt;alert(0)&lt;/script&gt;
```

说明：原文在 v4.9.1 环境实测弹出 alert(0)，并在 v4.9.2 验证被转义；表名长度需符合 MySQL 标识符限制。

## 变体与关联

- CVE-2019-11768 是官方同期公布的同类问题，修复同样落在输出转义上；PMASA-2019-2/2019-3 也与 Designer 功能相关。
- 通用模式：管理面板把数据库对象名（库/表/列/用户名）当作可信文本输出，低权限用户借此打管理员，见库内其他后台存储型 XSS 卡。
- 反向边界：只有连接字符集为 gbk 且转义后拼接时宽字节 SQL 注入才可能成立；本例 utf8mb4 下不成立，不要把公告标题当作可利用的 SQLi。

## 检测与防御

- 升级 phpMyAdmin 到 4.9.2 及以上；对所有模板输出与 JS 拼 DOM 一律使用转义/文本节点（`textContent`/`.text()`），不要使用 `|raw`/`innerHTML` 拼接用户可控值。
- 纵深：部署 CSP 限制内联脚本；限制普通数据库账号的建库/建表权限，降低恶意对象名的注入面。
- 检测：库/表/列名中出现 `<`、`>`、引号、`onerror`/`script` 等特征；Designer 页面出现内联脚本或异常弹窗；管理员会话出现非本人发起的 SQL 操作。
