---
id: web-python-framework-group-query-param-getattr-attribute-leak
title: REST API 的 group 查询参数被当作分组属性名：只拦下划线开头 + group in dir(model) 的校验挡不住列名，group=flag 把敏感列值当作分组键回显
type: scenario
domain: web
path: web/python/framework
technique: api-group-param-getattr-attribute-value-leak
tags:
- web
- python
- flask
- api
- information-disclosure
- idor
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:46:25+08:00'
  notes: 已对照原文与图片核对；GroupAPI group in dir(model)+not startswith(_)+__getattribute__(图25)、group=flag回显flag作JSON键(图26)、marshal白名单外的键泄露、PLAYER_PASSWORD=urandom(3).hex()与salt.sha256离线爆破(图19+原文脚本)均一致；PoC已用通用flag{...}不含比赛名；无source/版本声明；dedup无同链卡
url: /docs/web/python/framework/web-python-framework-group-query-param-getattr-attribute-leak/
draft: false
kb_aliases:
- group 参数泄露
- getattr 属性读取
- API 分组参数越权
- group=flag
- 属性名黑名单绕过列名
- marshal 白名单外的键泄露
---

## 一句话结论

列表 API 支持 `?group=<字段>` 按字段分组返回时，若实现为 `group in dir(model) and not group.startswith('_')` 后用 `item.__getattribute__(group)` 取分组键，则这个"分组字段"实际是任意属性读取器：列名不是下划线开头且在 `dir(model)` 里，提交 `group=flag` 就会把每条记录的 `flag` 列值（本应被 `marshal()` 白名单隐藏）作为 JSON 对象的键回显出来。

## 原理

- **分组实现的取值方式**：`GroupAPI.get` 里 `group = request.args.get('group')`，校验 `not group.startswith('_') and group in dir(self.model)`，随后对每条记录 `id = str(item.__getattribute__(group))` 并 `grouped_items[id].append(item.marshal())`，最终 `jsonify({name_plural: grouped_items})`。
- **校验的真实覆盖面**：`dir(model)` 包含所有列描述符（非下划线）与方法名；下划线黑名单只挡住了 `__class__`、`__init__` 一类 dunder 属性访问，挡不住业务列名。于是 `group` 从"受控的分组字段"退化为"任意列读取器"。
- **泄露点不在 marshal**：`marshal()` 通常只输出白名单字段（id、challenge_id、is_correct、user_id 等），但分组键 `id` 是列值的 `str()`，直接成为响应 JSON 的 object key——敏感列（flag、token、密码哈希、内部备注）就这样被带出，且不在 marshal 白名单内。
- **数据范围前提**：`items = self.model.query_view.all()` 只返回与当前用户相关的记录（例如自己的 attempt），所以攻击者需先以低权限用户登录；本例低权限用户的密码是 `os.urandom(3).hex()` 生成的 6 位十六进制（16^6 空间），可对已知哈希格式 `salt + '.' + sha256(f"{salt}/{password}")` 离线爆破后登录。
- **同类形态**：`order_by`/`sort`/`filter`/`expand` 等参数被直接映射到 ORM/属性访问，都是"用户控制属性名"的变体；只要存在"黑名单 + 动态属性访问"，就可能读到设计上不公开的列。
- **本地推演**：按响应结构 `{"attempts": {"<flag值>": [{"challenge_id":1,"id":1,"is_correct":true,"user_id":2}]}}`，分组键即 attempt 表的 flag 列，攻击者在登录后一条请求即可取回。

## 触发条件

- 列表/查询 API 支持 `group`（或 equals/order/expand）参数，内部用 `getattr`/`__getattribute__`/ORM 属性动态取值。
- 校验仅限制下划线开头或"存在于 dir(model)/模型字段中"，未使用显式可分组字段白名单。
- 模型存在敏感列（flag、token、内部字段），且在攻击者可见的数据范围（自己相关记录）内。
- 攻击者能拿到一个低权限账号（本例通过 6 位十六进制弱口令离线爆破）。

## 利用步骤

1. 枚举 API 路由，找到支持 `group` 的列表接口与其模型（如 `/api/attempts/`、`/api/users/`）。
2. 以低权限账号登录（若密码为 `urandom(3).hex()` 形式，按已知 salt/哈希格式爆破 6 位 hex）。
3. 请求 `GET /api/attempts/?group=flag`；观察响应中 JSON 对象的键即 flag 列值。
4. 逐一尝试其它列名（`token`、`password`、`secret` 等）扩大泄露；若 `dir(model)` 含关系/方法名，也可尝试其返回值形态。

## PoC

```http
GET /api/attempts/?group=flag HTTP/1.1
Cookie: session=<低权限会话>
```

```json
{"attempts": {"flag{...}": [{"challenge_id": 1, "id": 1, "is_correct": true, "user_id": 2}]}}
```

低权限口令离线爆破（6 位十六进制、已知 salt 与哈希格式）：

```python
import hashlib, itertools
salt = "<leaked salt>"
target = "<leaked hash>"          # salt + '.' + sha256(f"{salt}/{password}")
for tup in itertools.product("0123456789abcdef", repeat=6):
    pw = "".join(tup)
    if hashlib.sha256(f"{salt}/{pw}".encode()).hexdigest() == target.split(".")[-1]:
        print(pw); break
```

## 变体与关联

- 参数名换成 `order_by`/`sort`/`expand`/`include` 时，常结合 ORM 关系遍历扩大读取范围（含关联表）。
- 若响应本身也直接序列化模型全部列，则无需 group，见同类"marshal/序列化白名单缺失"问题。
- 关联：通过客户端可控查询参数决定返回字段/对象的其它案例见 [[web-generic-auth-idor-openid-leak-enumerable-query-chain]]、[[web-generic-auth-idor-current-path-replacement-sibling-crud]]。
- 弱口令/哈希离线爆破属通用步骤，可参见密码破解类卡片。

## 检测与防御

- 代码侧：分组/排序字段使用显式白名单（`GROUPABLE = {"challenge_id", "is_correct"}`），禁止把用户输入传给 `getattr`；只允许真实列且排除敏感列。
- 数据侧：敏感值（flag、token、口令哈希）不放在会被列表/分组接口触及的列；`marshal()` 与分组键都走白名单。
- 口令侧：低权限账号也用足够长度的随机口令（本例 urandom(3) 仅 24 bit，可秒破）。
- 检测：请求参数出现 `group=` 且值为列名/敏感字段名；响应 JSON 的 object key 出现 flag 格式或高熵串。
