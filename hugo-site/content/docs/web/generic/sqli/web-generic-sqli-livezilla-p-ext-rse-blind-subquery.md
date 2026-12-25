---
id: web-generic-sqli-livezilla-p-ext-rse-blind-subquery
title: LiveZilla Server ≤8.0.1.0 server.php p_ext_rse 时间盲注：RealEscape 过滤但 SQL 未加引号，无引号子查询 if(substr(...),sleep) 注入
type: scenario
domain: web
path: web/generic/sqli
technique: livezilla-p-ext-rse-unquoted-realescape-blind-sqli
tags:
- php
- livezilla
- sqli
- time-blind
- blind
- realescape-bypass
- product
cve: []
severity: high
confidence: medium
status: verified
affected_versions: LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1287
  verified_at: '2026-12-15T05:24:45+08:00'
  notes: 已对照原文及 23 张图核对：server.php:76 require intern.php（图01）、intern.php:29 OperatorRequest::Listen()（图02）、Listen() 302 行 Build()（图03）、Build() 405 行 buildResources()（图04）、buildResources() 第59行 SQL 中 edited > 后接 DBManager::RealEscape($_POST[POST_INTERN_XMLCLIP_RESOURCES_END_TIME]) 无引号包裹（图05/06）、定义 p_ext_rse（图07）、补丁（图08）均与原文一致；两条 payload（if(substr(123,1,1) like 1/2,sleep(5)) 子查询）照原文。affected_versions 初稿 LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）与原文摘要一致未改动；dedup rec=new，库内无 LiveZilla 其它卡，候选均为其它产品 SQLi；无 sources 字段，路径合法。未验证点：原文未给 HTTP 请求与结果截图，PoC 未复跑。
url: /docs/web/generic/sqli/web-generic-sqli-livezilla-p-ext-rse-blind-subquery/
draft: false
kb_aliases:
- LiveZilla SQL注入
- FG-VD-19-082
- LiveZilla p_ext_rse
- server.php SQL注入
- POST_INTERN_XMLCLIP_RESOURCES_END_TIME
- buildResources 注入
- RealEscape 无引号拼接
---

## 一句话结论

LiveZilla Server 8.0.1.0 及更低版本中，经 `server.php` → `intern.php` 的 intern 接口（`$_POST[POST_INTERN_SERVER_ACTION]` 为 LISTEN/LOGIN 时调用 `OperatorRequest::Listen()` → `Build()` → `buildResources()`），`$_POST['p_ext_rse']`（常量 `POST_INTERN_XMLCLIP_RESOURCES_END_TIME`）经 `DBManager::RealEscape` 后直接拼进 `WHERE edited > ...` 的数值上下文（SQL 中该值没有引号包裹），RealEscape 只转义引号、对括号/子查询/函数无效；提交不含引号的子查询 `p_ext_rse=(select*from(select(if((substr(123,1,1) like 1),2,sleep(5))))a)` 即可时间盲注。

## 原理

- **入口链路**：`server.php` 第 76 行 `require(LIVEZILLA_PATH . "intern.php")` → `intern.php` 在 `$_POST[POST_INTERN_SERVER_ACTION]` 等于 `INTERN_ACTION_LISTEN`/`INTERN_ACTION_LOGIN` 时调用 `OperatorRequest::Listen()`（`_lib/objects.internal.inc.php`）→ `Listen()` 在 302 行调 `OperatorRequest::Build()` → `Build()` 在 405 行（`!Server::IsServerSetup()` 且 `!LOGIN` 分支内）调 `buildResources()`。
- **注入点**：`buildResources()` 第 59 行构造
  `SELECT * FROM `DB_PREFIX.DATABASE_RESOURCES` WHERE `edited` > ".DBManager::RealEscape($_POST[POST_INTERN_XMLCLIP_RESOURCES_END_TIME])." AND `discarded`<2 AND `edited`<= ".DBManager::RealEscape(time())." AND `parentid` NOT IN (100,101,102) ORDER BY `edited` ASC`。
  `DBManager::RealEscape` 只做引号/反斜杠转义（防字符串闭合），但这里 `edited > ` 后直接放表达式（数值/比较上下文），没有单引号可闭合——攻击者根本不需要引号，转义完全失效。
- **参数名**：`POST_INTERN_XMLCLIP_RESOURCES_END_TIME` 在 `_definitions/definitions.protocol.inc.php` 定义为字符串 `"p_ext_rse"`。
- **无引号子查询盲注**：`p_ext_rse=(select*from(select(if((substr(123,1,1) like 1),2,sleep(5))))a)` 变成
  `WHERE edited > (select*from(select(if((substr(123,1,1) like 1),2,sleep(5))))a)`：条件为真时 `sleep(5)` 延迟响应，为假时立即返回，据此逐位盲注。
- **修复**：8.0.1.1 给该参数加了引号/类型处理（原文附补丁截图）。

## 触发条件

- LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）。
- 可访问 `server.php` 的 intern 接口，POST 中 `POST_INTERN_SERVER_ACTION` 取 LISTEN/LOGIN 的常量值并带 `p_ext_rse`。
- 走到 `buildResources()` 的分支（源码为 `!Server::IsServerSetup()` 且 `!LOGIN`）。
- MySQL 支持子查询 / `if()` / `sleep()`；时间盲注不依赖回显。

## 利用步骤

1. 向 `server.php` 发 POST：intern 动作（LISTEN/LOGIN）并附 `p_ext_rse`。
2. 报真/报假对照：`p_ext_rse=(select*from(select(if((substr(123,1,1) like 1),2,sleep(5))))a)` 命中时延迟约 5 秒；`like 2` 时不延迟。
3. 把 `substr(123,1,1)` 换成 `substr((查询),1,1)`、谓词换成目标字符比较，逐位盲注库表数据（如管理员密码哈希）。
4. 原文只给出上述两条对照 payload 与函数调用链/补丁截图，未给完整 HTTP 请求与结果截图。

## PoC

```text
p_ext_rse=(select*from(select(if((substr(123,1,1) like 1),2,sleep(5))))a)
p_ext_rse=(select*from(select(if((substr(123,1,1) like 2),2,sleep(5))))a)
```

发送位置：`server.php` 的 intern 接口 POST 体（`POST_INTERN_SERVER_ACTION`=LISTEN/LOGIN 动作值，附 `p_ext_rse=...`）。

## 变体与关联

- 同产品另一处 SQL 注入：[[web-generic-sqli-livezilla-p-dt-s-d-order-by]]（`p_dt_s_d` 拼进 ORDER BY 排序方向）。
- 同根因（转义只防引号，遇无引号拼接失效）：[[web-generic-sqli-seacms-v99-admin-unquoted-concat-leftselect-eid]]、[[web-generic-sqli-bluecms-adjs-ad-id-union-injection]]、[[web-generic-sqli-kkcms-numeric-cid-id-del-injection]]。
- 时间盲注通用手法：无引号子查询 `if(...,sleep(n))` 亦可用 `and sleep(n)` 等布尔盲注形式替换（视语法位置）。

## 检测与防御

- 修复：该参数按整型处理（`intval`）或参数化查询；对数值比较位不要拼接用户输入；升级 LiveZilla 至 8.0.1.1+。
- 检测：`server.php` POST 的 `p_ext_rse` 含 `(select`/`sleep`/`substr`/`if(`；请求耗时异常（≈5s）；intern 接口异常来源。
- 防御：WAF 拦子查询/sleep 关键字（仅补充）；`DBManager::RealEscape` 不能替代类型校验；接口限权/限源。
