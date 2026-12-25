---
id: web-generic-sqli-opt-in-sanitizer-bypass-globals-concat
title: 统一过滤函数是 opt-in：业务代码直接读 $GLOBALS/$_GET 拼接 SQL 绕过 input() 消毒，报错注入回显
type: scenario
domain: web
path: web/generic/sqli
technique: opt-in-sanitizer-bypass-globals-concat-sqli
tags:
- sqli
- php
- code-audit
- input-filter
- globals
- error-based
- mssql
- mysql
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:55:37+08:00'
  notes: 已对照原文与全部18张图核对：set_globals 原样写 $GLOBALS+gpc_stripslashes 反向去转义、input() 走 sql_replace 为 opt-in、sms_check.php 直接 strip_tags($GLOBALS['param']) 拼 get_one where 报错注入（图09/14 与 updatexml payload 一致）、category.php $formdata=$GLOBALS['form'] 键名注入（图15-18）均与原文一致。修正：updatexml/extractvalue 为 MySQL 报错函数，MSSQL 对应函数改为 convert/quotename 表述；补充与 web-generic-sqli-wuzhicms-get-list-where-concat-multi-entry 的关联（同 CMS 产品化案例，本文新增点为 opt-in 过滤审计模式，非同链重复）。dedup 最接近候选为 _REQUEST 覆盖缺口（XSS sink）与具体产品注入卡，非同链；原文未标注 CMS 名称/受影响版本，未设 affected_versions；无 sources 字段；标题/别名/正文无比赛名；PoC 未复跑。
url: /docs/web/generic/sqli/web-generic-sqli-opt-in-sanitizer-bypass-globals-concat/
draft: false
kb_aliases:
- input 方法未使用
- $GLOBALS 注入
- 安全过滤函数绕过
- 框架过滤 opt-in
- 直接读超全局拼接 SQL
- strip_tags 不防注入
---

## 一句话结论

老式 PHP 框架常在入口把 GET/POST 原样写入 `$GLOBALS`，再提供一个显式调用的安全方法（如 `input()` 内部走 `sql_replace` 黑名单）作为“入库前过滤”；但该过滤是 **opt-in** 的，业务代码只要直接读 `$GLOBALS['param']`（或 `$_GET`/`$_POST`）并拼进 SQL，就完全绕过过滤——`strip_tags` 之类的展示层处理不处理引号，WHERE 子句仍可报错注入。

## 原理

- **入口只做“赋值”不做“过滤”**：`set_globals()` 把 GET/POST 的键值原样写进 `$GLOBALS`；`gpc_stripslashes` 在 `magic_quotes_gpc` 开启时反而去掉反斜杠，保证后续按原始字符处理。
- **过滤依赖开发者显式调用**：`input()` 对取到的值调用 `sql_replace()`（`str_replace` 把特殊字符置空）；`safe_htm()` 负责 HTML 转义。设计意图是“入库用 input、展示用 safe_htm”，但没有任何机制强制。
- **漏用即注入**：案例中 `$code = strip_tags($GLOBALS['param']);` 直接取原始超全局值，`strip_tags` 只去标签、不处理单引号/括号/注释符，随后 `$code` 被拼进 `WHERE` 子句，`param=1' and updatexml(...)-- ` 即报错注入回显。全局搜索可见只有少数几处真正调用了 `input()`，大量业务代码直接读 `$GLOBALS`。
- **为什么审计容易漏**：入口文件看起来有完整过滤函数（`sql_replace`、`safe_htm`），审计者若只确认“过滤函数存在”就下结论，会忽略“调用点是否使用”这一层；应以 sink 为中心反查数据来源，而不是以过滤函数为中心。
- **黑名单删除式过滤的次生风险**：`str_replace` 把匹配片段删掉可能拼出新的危险序列（如 `%2%277` 删掉 `%27` 后变成 `%27`），若下游还有一次 `urldecode` 就会还原为引号；本案无该解码步骤，但属于同类过滤设计的隐患。

## 触发条件

- 框架/入口提供的是“需要显式调用的过滤方法”，而不是在请求解析或 SQL 封装层强制执行。
- 业务代码直接读取 `$GLOBALS[...]`、`$_GET`、`$_POST`、`$_REQUEST` 等原始输入并字符串拼接进 SQL。
- 拼接点无参数化/转义，且页面回显数据库报错（报错注入）或存在时间/布尔差异。
- 过滤方法只做删除式黑名单（`str_replace`），本身也不能覆盖所有注入语法。

## 利用步骤

1. 审计入口文件：确认 GET/POST 如何进入 `$GLOBALS`/超全局，过滤方法是显式调用还是自动生效。
2. 全局搜索 `$GLOBALS[`、`$_GET`、`$_POST`、`$_REQUEST` 的直接使用点，排除已调用 `input()` 的代码。
3. 对每个直接使用点跟进到 SQL 拼接 sink（`WHERE`/`INSERT`/`UPDATE`），确认引号上下文。
4. 构造报错注入（MySQL 的 `updatexml`/`extractvalue`，MSSQL 用 `convert`/`quotename` 等对应报错函数）或时间盲注 payload 验证。
5. 成功后按数据库类型升级：拖库、写文件或堆叠执行。

## PoC

```http
GET /api/sms_check.php?param=1%27%20and%20updatexml(1,concat(0x7e,(SELECT%20@@version),0x7e),1)--%20 HTTP/1.1
Host: target
```

```php
// 漏洞代码形态：框架有 input()，此处却直接读 $GLOBALS
$code = strip_tags($GLOBALS['param']);
$sql  = "SELECT * FROM sms WHERE code='$code'";
```

## 变体与关联

- 超全局覆盖缺口：全局过滤只重写 `$_POST`/`$_GET` 而代码从 `$_REQUEST` 取参，见 [[web-generic-xss-request-superglobal-sanitizer-gap]]（同属“过滤覆盖范围”审计盲区，sink 为 XSS）。
- 同 CMS 的产品化案例：wuzhicms V4.1.0 的 db 封装 where 拼接 + 报错回显四处入口见 [[web-generic-sqli-wuzhicms-get-list-where-concat-multi-entry]]（其中前台 sms_check 即本文案例的产品化版本）。
- 数据库封装只转义值不转义键的注入见 [[web-generic-sqli-php-arr2sql-array-key-update-injection]]、INSERT 列名注入见 web/generic/sqli 下相关卡。
- 删除式黑名单 + 后续 `urldecode` 的绕过：把 `%2%277` 这类输入交给 `str_replace('%27','')` 会拼出 `%27`，解码后成为引号。
- 边界：过滤在 SQL 封装层强制生效（所有查询参数化）、业务代码全部改用安全取参方法、或报错被关闭且无可观察差异时，本路径不成立。

## 检测与防御

- 检测：代码审计规则匹配“超全局变量直接进入 SQL 拼接”的数据流；运行期 SQL 报错中包含 `updatexml`/`extractvalue` 等函数；请求参数含引号、注释符与函数调用。
- 防御：过滤下沉到 SQL 执行层（全量参数化/预编译），不依赖业务代码自觉调用；移除删除式黑名单过滤，改为白名单/类型转换；入口统一封装取参函数并禁止直接访问超全局；关闭详细数据库报错。
