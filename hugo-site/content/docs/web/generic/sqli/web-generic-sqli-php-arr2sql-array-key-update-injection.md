---
id: web-generic-sqli-php-arr2sql-array-key-update-injection
title: PHP arr2sql 只转义值不转义键：ajaxset 的 type 参数被当作 UPDATE 列名，键名注入 database() 改写字段
type: scenario
domain: web
path: web/generic/sqli
technique: php-array-key-sql-identifier-injection
tags:
- sqli
- php
- mysql
- update
- identifier-injection
- key-injection
- code-audit
- cms
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V978
  verified_at: '2026-11-20T22:20:29+08:00'
  notes: 已对照原文代码与01/02截图核对：arr2sql仅addslashes值不转义键、ajaxset的type作数组键、id=503&type=pic%3ddatabase(),local&value=的PoC与原文正文一致（截图body为id=1&cid=1，与正文数值不同但注入结构相同）、响应更新成功且pp_cms_products.pic变为库名nz与图02一致；原文未写CMS版本未设版本；dedup候选为INSERT列名注入等不同sink，非同链
url: /docs/web/generic/sqli/web-generic-sqli-php-arr2sql-array-key-update-injection/
draft: false
kb_aliases:
- arr2sql 键名注入
- 数组键 SQL 注入
- type 参数注入
- UPDATE 列名注入
- pic=database(),local
---

## 一句话结论

某 PHP CMS 的数据库封装 `arr2sql($arr)` 遍历数组时只对值做 `addslashes`，却把键名 `$k` 直接拼成 `$k='$v'` 返回；`update($key,$data)` 又把该结果原样放进 `UPDATE ... SET $s`。后台 `ajaxset()` 用 POST 的 `type` 作为数组键（`$data[$type]=intval($txtvalue)`），于是提交 `type=pic=database(),local` 即可让列名位置变成 `pic=database(),local='0'`，把 `database()` 的结果写进 `pic` 字段（原文实测该字段变为库名 `nz`）。

## 原理

- **只转义值、不转义键**：`arr2sql()` 的实现是 `foreach($arr as $k=>$v){ $v=addslashes($v); $s .= "$k='$v',"; }`。`addslashes` 只处理 `$v`，`$k` 被当作列名直接拼接，键名里的 `=`、`,`、`(`、`)`、函数调用都不会被转义。
- **键名进入 SET 子句**：`update($key,$data)` 取 `$s=$this->arr2sql($data)` 后执行 `UPDATE {$tablepre}$table SET $s WHERE ...`；`set($key,$data)` 的 INSERT 同理。任何能控制数组键的调用点都会把可控字符串放进 SQL 标识符/表达式位置。
- **调用点可控**：`ajaxset()` 中 `$type = R('type','P')`（POST 原值），随后 `$data[$type] = intval($txtvalue)`。数组键就是 `$type`，例如 `pic=database(),local`，值被 `intval` 成 `0`；拼出的 SET 片段为 `pic=database(),local='0'`，`pic` 被赋值为库名，`local` 是另一个合法列（或整体语法仍成立）。
- **为什么能回显**：更新的是商品表 `cms_products` 的 `pic` 字段，后台商品列表/详情会展示图片字段，因此数据库名直接出现在页面/数据中（原文在数据库客户端看到 `pic` 变为 `nz`）。
- **前提**：需要能访问后台上传/商品管理接口（原文请求为 `/admin/index.php?u=products-ajaxset`，带后台会话）；但漏洞本质在数据库封装层，其他调用 `arr2sql()/update()/set()` 且键可控的入口同样受影响。
- **与同类键名注入的区别**：本卡是通过“业务参数值作为数组键”进入 UPDATE 的 SET 表达式；INSERT 列名列表型的键名注入另见关联卡，注入点与闭合方式不同。

## 触发条件

- 目标为使用该数据库封装（`arr2sql` 只转义值）的 PHP CMS；
- 存在把用户可控字符串作为数组键传入 `update()/set()` 的业务方法（原文为后台 `ajaxset` 的 `type` 参数）；
- 更新目标表存在注入片段引用的列（原文 `pic`、`local`），或构造的 SET 语法可成立；
- 攻击者拥有后台会话（原文路径在 /admin 下），或找到无需登录的同类调用点。

## 利用步骤

1. 审计数据库封装：找到 `arr2sql()`，确认 `addslashes` 只作用于值、键名原样拼接。
2. 全局搜索 `arr2sql(` 的调用点（`set()`/`update()`），再搜索这些方法的业务调用，找“数组键来自请求参数”的位置。
3. 原文定位 `ajaxset()`：`$type=R('type','P')`、`$data[$type]=intval($txtvalue)`、`$this->cms_content->update($data)`。
4. 构造键名注入：把 `type` 设为 `pic=database(),local`，值参数留空/给数字，使 SET 片段变成 `pic=database(),local='0'`。
5. 发送请求，观察响应成功；到商品列表或数据库查看 `pic` 字段是否变为库名/子查询结果。
6. 将 `database()` 换成 `(select ...)`、`user()` 等继续取数；必要时用注释符调整尾部 SQL。

## PoC

原文请求：

```http
POST /admin/index.php?u=products-ajaxset HTTP/1.1
Host: <target>
Cookie: PHPSESSID=<后台会话>
Content-Type: application/x-www-form-urlencoded
Content-Length: 45

id=503&type=pic%3ddatabase(),local&value=
```

URL 解码后为 `id=503&type=pic=database(),local&value=`；`type` 成为数组键：

```php
$data['pic=database(),local'] = intval(''); // 0
// UPDATE pp_cms_products SET pic=database(),local='0' WHERE ...
```

响应 `{"err":0, "msg":"更新成功！"}`，随后 `pic` 字段值为 `nz`（库名，原文图 02）。

## 变体与关联

- **INSERT 列名键注入**：[[web-generic-sqli-lmxcms-insert-column-key-values-injection]] 同样是“只过滤值不过滤键”，但注入发生在 `INSERT INTO table(字段列表)`，用键名闭合字段列表并内联 `VALUES(...)`；本卡是 `UPDATE ... SET $k='$v'` 的表达式注入，触发参数与闭合方式不同。
- **ThinkPHP 特殊键注入**：[[web-generic-sqli-thinkphp3-parsewhere-special-key-injection]]、[[web-generic-sqli-thinkphp32-query-builder-keyword-methods-injection]] 覆盖框架层把数组键拼进 where/字段的变体。
- **加固思路**：键名应使用列白名单映射，绝不能直接拼入 SQL；值使用参数化绑定。
- **边界**：原文未给出 CMS 完整名称与版本，只在 URL 中可见 `nzcms` 目录；`local` 列是否存在取决于表结构，复现时按实际列名调整。

## 检测与防御

- **检测**：审计/告警请求参数名或参数值中出现 `=`, `,`, `(`, `)`, `database(`, `user(`, `select` 等被拼进字段名的特征；数据库监控异常 `UPDATE ... SET` 语句中出现函数调用或非常规列名。
- **防御**：`arr2sql`/`update` 对键名做列白名单校验或反引号转义（更推荐映射固定字段）；使用 PDO/预处理绑定值；后台接口做参数类型白名单（`type` 只允许预定义字段名）。
- **加固**：最小化数据库账号权限；错误页不回显 SQL；对后台批量更新接口做审计日志。
