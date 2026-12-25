---
id: web-generic-sqli-tpshop-supplier-goods-ajax-orderby-concat
title: TPshop 供应商后台 ajaxGoodsList 的 orderby1/orderby2 裸拼进 ORDER BY：反引号包字段、方向参数无白名单的排序注入
type: scenario
domain: web
path: web/generic/sqli
technique: tpshop-supplier-goods-ajax-orderby-injection
tags:
- php
- thinkphp
- sqli
- order-by
- code-audit
- cms
- ecommerce
- injection
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:00:04+08:00'
  notes: 已对照原文核对 orderby 拼接源码与报错截图；完整数据提取步骤为合理推演，原文未给出该参数 sqlmap 流程
url: /docs/web/generic/sqli/web-generic-sqli-tpshop-supplier-goods-ajax-orderby-concat/
draft: false
kb_aliases:
- TPshop 排序注入
- ajaxGoodsList orderby 注入
- ThinkPHP order 字符串拼接注入
- 供应商商品列表 ORDER BY 注入
---

## 一句话结论

TPshop 供应商后台 `ajaxGoodsList` 从 POST 取 `orderby1`、`orderby2`，直接拼成 ``$order_str = " `{$data['orderby1']}` {$data['orderby2']}"`` 传入 `M('Goods')->order($order_str)`：`orderby2` 完全裸拼在排序方向位置，`orderby1` 被反引号包裹但可用反引号闭合逃逸，二者均无 in_array 白名单，供应商登录后可做 ORDER BY 排序注入。

## 原理

- **入口拼接**：`Application/supplier/Controller/Goods.php::ajaxGoodsList()` 中 `$data = input('post.');` 后，`$order_str = " \`{$data['orderby1']}\` {$data['orderby2']}"`，随后 `M('Goods')->where($where)->order($order_str)->limit(...)->select()`。
- **sink 为什么危险**：ORDER BY 属于 SQL 语法结构（列名/方向），无法用占位符参数绑定，只能白名单枚举。`orderby2` 直接出现在 `asc/desc` 位置，可提交 `asc,extractvalue(1,concat(0x7e,database()))` 之类追加任意表达式；`orderby1` 位于反引号内，注入反引号即可闭合标识符后追加表达式，或用注释截断后续内容。
- **报错特征**：文章在 `orderby1` 中注入单引号（如 `brand_id'`），SQL 变为 ``ORDER BY `brand_id'` asc``，MySQL 将其视为含引号的列名，返回 `1054 - Unknown column 'brand_id'' in 'order clause'`，可直接确认排序位置拼接。
- **成立边界**：需供应商后台登录态；`orderby1`/`orderby2` 来自 POST 且修复前无白名单校验；数据库为 MySQL。

## 触发条件

- 目标为 TPshop 商城，持有供应商后台会话。
- 请求进入 `ajaxGoodsList`，POST 携带 `orderby1`、`orderby2`。
- 修复前版本未做 `in_array` 枚举校验（文章修复为 `orderby1 in ["brand_id"]`、`orderby2 in ["asc","desc"]`，否则直接 return）。

## 利用步骤

1. 登录供应商后台，抓取商品列表 `ajaxGoodsList` 请求。
2. 在 `orderby1` 值中注入单引号（如 `brand_id'`）观察 `Unknown column ... in 'order clause'` 报错，确认排序参数进入 SQL。
3. 报错注入：提交 `orderby2=asc,extractvalue(1,concat(0x7e,database()))`（或 `updatexml`），从报错回显取库名；也可在 `orderby1` 中用反引号闭合后追加同类表达式。
4. 布尔/时间盲注：`orderby2=asc,(select sleep(3))` 等按响应时间判定；或把 `orderby2` 值标 `*` 后交给 sqlmap 处理（原文未给出该参数的完整 sqlmap 流程）。

## PoC

```
POST /index.php/Supplier/goods/ajaxGoodsList/brand_id/1/is_on_sale/1/key_word/1 HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<supplier session>; admin_type=1

orderby1=brand_id'&orderby2=asc
```

报错回显：`1054 - Unknown column 'brand_id'' in 'order clause'`，证明 `orderby1` 原样拼进 ORDER BY。完整数据提取可用 `orderby2=asc,extractvalue(1,concat(0x7e,database()))`。

## 变体与关联

- 同一函数 GET 的 `brand_id`、`is_on_sale`、`key_word` 拼接进 where 字符串，构成同接口的 where 注入面（另见 where 注入场景卡）。
- `orderby1` 被反引号包裹不是防护：反引号可注入闭合；`orderby2` 裸拼在方向位，是最直接的注入点。
- 修复方式：`in_array($data['orderby1'], ["brand_id"])` 与 `in_array($data['orderby2'], ["asc","desc"])` 白名单校验，不匹配直接 return；根本原则是排序字段/方向只接受枚举值。

## 检测与防御

- 检测：审计 ThinkPHP 项目 `order(" `{...}` {...}")` 形式的字符串拼接；WAF 与日志关注 orderby1/orderby2 中的反引号、逗号、括号、`extractvalue`/`updatexml`/`sleep` 等关键字。
- 防御：排序参数使用固定白名单映射（字段名与 asc/desc 均枚举）；不把用户输入直接放进 order()；后台接口配合权限与 CSRF 校验降低可达性。
