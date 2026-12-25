---
id: web-generic-sqli-74cms-admin-category-edit-color-id
title: 74cms 后台 admin_category.php 的 id 参数 SQL 注入（CNVD-2020-45697）：edit_color GET UNION 回显与 edit_color_save POST 时间盲注
type: scenario
domain: web
path: web/generic/sqli
technique: 74cms-admin-category-id-sqli
tags:
- php
- 74cms
- cms
- sqli
- backend
- union
- time-based-blind
- csrf-token
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V989
  verified_at: '2026-11-21T16:34:16+08:00'
  notes: 已对照原文与截图核对：截图确认 edit_color 分支调用 get_color_one($_GET[id])，id=-1 union select 1,version() 页面回显 5.5.53；edit_color_save 抓包为 hiddentoken+val+id+addsave，文章将 id 改为 1 and if(length(database())>5,sleep(10),1) 并观察到延迟；get_color_one 第三处调用前有 intval() 双重转换不可注入，均与卡一致。CNVD-2020-45697 来自原文标题。原文仅在测试路径出现 3.7，未明确影响区间，affected_versions 已清空。未在真实目标复测。
url: /docs/web/generic/sqli/web-generic-sqli-74cms-admin-category-edit-color-id/
draft: false
kb_aliases:
- CNVD-2020-45697
- 74cms SQL注入
- 骑士CMS后台SQL注入
- admin_category edit_color 注入
- edit_color_save 时间盲注
---

## 一句话结论

74cms（骑士CMS，测试版本 3.7）后台 `admin/admin_category.php` 的 `edit_color` 动作把 GET 参数 `id` 原样拼进整型 SQL，可用 `id=-1 union select 1,version()` 直接回显；同一页面的 `edit_color_save` 把 POST 参数 `id` 拼进 SQL，可做时间盲注（`id=1 and if(length(database())>5,sleep(10),1)`），但因提交时需携带 `hiddentoken`，sqlmap 不能直接跑通，需要先取 token 或手工验证。

## 原理

- **审计定位**：源码中全局搜索 `select` 语句（`{$参数}` 与 `uid` 两类拼接已确认安全，`uid` 取自 session），逐条追踪第 67 行附近 SQL 对应的方法名，再全局搜索该方法的调用者；排除两处重写方法后得到三个调用点，逐一确认参数来源：GET `id`、POST `id`、POST `val`（后者被两次 `intval()` 转整，不可注入）。
- **edit_color（GET 整型注入）**：`admin_category.php?act=edit_color&id=<可控>` 把 `id` 直接拼进 `select ... where id=...`，未加引号、无过滤，`id=-1 union select 1,version()` 即可在页面回显出数据库版本；因为是整型注入，不需要注释符和闭合引号。
- **edit_color_save（POST 时间盲注）**：保存颜色时 `id` 从 POST 读取后同样直接拼接，但页面表单要求 `hiddentoken`（CSRF token），请求缺少或错误 token 时不进入注入逻辑；理论上可先抓取 token 再随注入请求提交，原文尝试简单绕过 token 失败，最终用 `if(...,sleep(10),1)` 观察响应延迟证明注入存在。
- **token 与 SQLi 的关系**：`hiddentoken` 只用于防 CSRF，并不是 SQL 注入防护；它只增加了自动化工具（sqlmap）直接跑的成本，手工/脚本先取 token 后仍可注入。
- **价值判断**：两个注入点都在后台，需要有效管理员会话（原文评价为「鸡肋」），但一旦拿到后台（弱口令、其它漏洞）即可借其拖库或进一步利用。

## 触发条件

- 目标运行受影响版本的 74cms（原文测试环境 3.7），`admin/admin_category.php` 可访问。
- 攻击者持有后台管理员会话（注入点在后台鉴权之后）。
- `edit_color` 的 `id` 为 GET 可控且未过滤；`edit_color_save` 需从页面获取有效 `hiddentoken`。

## 利用步骤

1. 登录 74cms 后台，进入分类颜色编辑页面：`/admin/admin_category.php?act=edit_color&id=1`。
2. 将 `id` 改为 `-1 union select 1,version()`（列数按实际查询调整），页面回显数据库版本，确认 GET 注入。
3. 保存颜色时抓包，得到 `POST /admin/admin_category.php?act=edit_color_save`，请求体含 `hiddentoken`、`val`、`id`、`addsave` 等字段；先从表单页面提取当前 `hiddentoken`。
4. 把 `id` 改为 `1 and if(length(database())>5,sleep(10),1)` 重放，观察响应是否延迟约 10 秒，确认 POST 时间盲注；需自动化时用脚本先取 token 再注入（sqlmap 可用 `--csrf-token`/脚本配合，原文未实现）。
5. 若目标是拖库，可用时间盲注逐字符提取表名/管理员口令哈希等；注意后台注入请求会留下管理员操作日志。
6. 第三个调用点 `get_color_one($val)` 因 `intval()` 转整不可注入，不要浪费时间。

## PoC

```text
# 1) GET 整型注入（后台会话）
GET /upload/admin/admin_category.php?act=edit_color&id=-1%20union%20select%201,version() HTTP/1.1
Cookie: PHPSESSID=<admin session>

# 2) POST 时间盲注（先取 hiddentoken）
POST /upload/admin/admin_category.php?act=edit_color_save HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<admin session>

hiddentoken=<当前页面 token>&val=%23bc123a&id=1+and+if(length(database())>5,sleep(10),1)&addsave=%B1%A3%B4%E6
# 响应延迟约 10 秒 => 注入成立；将 length(database())>5 换成逐字符条件可盲注取数
```

## 变体与关联

- **同类后台 SQL 注入**：SeaCMS 后台 `admin_members.php` uid/uname/id、DedeCMS V6 后台删除管理员 id 等，均为后台参数直拼 SQL，思路相同（先定位 sink，再按整型/字符型构造 payload）。
- **源码审计方法**：全局搜 select → 定位 SQL 所在方法与调用者 → 追踪参数来源（GET/POST/session）→ 排除 intval/转义分支；同类审计流程可参考 code-analysis 下的 PHP 源码审计卡。
- **token 处理**：带 CSRF token 的注入点可用脚本先 GET 页面提取 token 再 POST；sqlmap 可配置 csrf token 参数或使用 `--second-url` 等技巧（原文未展开）。

## 检测与防御

- 所有 SQL 使用预处理语句/参数化查询；整型参数强制 `intval`/类型转换（注意 `edit_color` 连整型转换都没有）。
- CSRF token 不能替代 SQL 注入防护；后台接口仍需输入校验与最小权限数据库账号。
- 监控后台异常 SQL 报错与长时间延迟请求（sleep 盲注特征），限制后台访问来源。
