---
id: web-python-framework-django-extra-format-injection-save-update-session-key
title: Django ORM 注入放大：extra(where) 用 format 拼值导致 SELECT 注入，save() 回写被注入行全部字段把读升级为改，session 键名拼接可控 username 又让 root 密钥被弱 user 密钥覆盖
type: scenario
domain: web
path: web/python/framework
technique: django-extra-format-injection-save-full-field-update-session-key-confusion
tags:
- django
- orm
- sqli
- postgresql
- session
- rsa
- python
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1276
  verified_at: '2026-12-14T22:57:07+08:00'
  notes: 已对照原文核对：extra(where) 中 luky!={0}.format(luky) 注入点、save() 回写被注入行导致 SELECT 放大为 UPDATE、lowlimit/uplimit 经 round(log(80,3),3)=0.251 / round(log(75,3),3)=0.254 改写、session 键名拼接 recordone.username 令 root 密钥被 user 弱密钥覆盖、恢复用户名、U&"Nu!0073er" UESCAPE '!' 列名与两种盲注状态（0 行提示 / session 键缺失 500）、Boneh-Durfee d<N^0.292，payload 均与原文一致；核对时已将卡中 round(log(75,3),3) 结果由 0.25 修正为 0.254；原文未给受影响版本，未设 affected_versions；frontmatter 无 sources/source_url；未验证点：未实际复现。
url: /docs/web/python/framework/web-python-framework-django-extra-format-injection-save-update-session-key/
draft: false
kb_aliases:
- Django extra where 注入
- objects.extra format 拼接
- save 全字段回写
- SELECT 注入变 UPDATE
- session 键名覆盖
- recordone.username 覆盖 root 密钥
- PostgreSQL U&UESCAPE 列名
---

## 一句话结论

Django 代码若用 `Record.objects.extra(where=['username=%s', ..., 'luky!={0}'.format(luky)], params=[...])` 把变量 format 进 where 片段，`%s` 参数化只覆盖了前两项，`luky` 处形成 SQL 注入；更关键的是，Django 把查出的模型实例交给 `save()` 时会把该实例的全部字段写回数据库（不是只写代码里改动过的字段），因此注入 union 控制"被查出的行"就等于控制一次 UPDATE 的内容——SELECT 注入被放大成任意行任意字段的改写。配合 session 键用 `request.session[recordone.username + '_N']` 拼接，将 username 注入成 `root` 即可让 root 的密钥键被 user 的弱密钥覆盖，最终用 Boneh-Durfee 分解弱 RSA 密钥完成利用。

## 原理

- **注入点**：`.extra(where=[...], params=[...])` 中只有 `%s` 占位符由 params 安全绑定；`'luky!={0}'.format(luky)` 是先在 Python 侧拼好的字符串片段，直接进入 WHERE，等价于字符串拼接注入。写法上"部分参数化"极易被误判为安全。
- **SELECT → UPDATE 放大**：`recordone = Record.objects.extra(...).get()` 之后业务代码修改个别字段并 `save()`。Django 的 `Model.save()`（未指定 `update_fields` 时）对整个实例的所有具体字段生成 UPDATE 语句；实例字段值来自查询结果，而查询结果可被 union 注入控制。于是"读操作"变成"写操作"：注入返回什么字段值，数据库里对应行就被改成什么。对比 Flask/SQLAlchemy 通常只 UPDATE 被标记为 dirty 的属性，这种放大在 Django 上尤其明显。
- **写库用途**：该应用用数据库中的 `lowlimit`/`uplimit` 作为用户 RSA 私钥 d 的上下界；通过上述 UPDATE 把上下界改小，就能让新建的用户密钥进入小私钥指数（d < N^0.292）场景，可用 Boneh-Durfee 攻击分解 N。
- **session 键混淆**：代码在会话里先写 `request.session['root_N']/'root_E'`，随后写 `request.session[recordone.username + '_N'/'_E']`。`recordone.username` 来自可注入的查询结果；注入令其等于 `root` 时，后写的 user 弱密钥覆盖了 root 的密钥键，正在加密的 flag 就会用弱 N/e 加密。
- **盲注取数列名**：`Nuser`/`Euser` 列名在黑名单中，可用 PostgreSQL 的 `U&"Nu!0073er" UESCAPE '!'` 以 Unicode 转义表达双引号标识符（PostgreSQL 中双引号=标识符、单引号=字符串，语义无歧义）；盲注时构造两种状态：查询 0 行触发应用自定义提示（不消耗密钥使用次数）、username 指向 session 中不存在的键触发 500（同样不进入密钥使用分支）。
- **绕过小数黑名单**：WAF 禁止 `.` 与 `-` 时，可用 `round(log(80,3),3)=0.251`、`round(log(75,3),3)=0.254` 一类函数计算生成纯小数，作为 lowlimit/uplimit 写入。

## 触发条件

- Django 应用使用 `.extra(where=...)` 且存在 `format`/`f-string` 拼接的片段（`%s` 只覆盖了部分参数）。
- 查询结果对象随后被 `save()`（且未指定 `update_fields`），即"先查后存"的业务流程。
- 会话键名使用用户名等用户可控字段拼接；同一次加密流程中先写高权限密钥键、后写低权限密钥键。
- 数据库为 PostgreSQL（`U&...UESCAPE`、`round(log())` 等语法）；应用在黑名单层拦截了常见列名/符号。

## 利用步骤

1. 定位注入：观察 `luky` 等参数被 format 进 where 片段，构造 `47)` 闭合原条件并用 `union select ... from "Record"` 控制查询结果。
2. 修改密钥界限：union 返回 `round(log(80,3),3)`、`round(log(75,3),3)` 作为 lowlimit/uplimit，随后业务 `save()` 把这两个值写回数据库，新建密钥的 d 上界落到可攻击区间。
3. 覆盖 root 密钥：union 返回 username='root' 的行，触发 `request.session['root_N']/['root_E']` 被 user 密钥覆盖，flag 改用弱密钥加密。
4. 恢复用户名：再 union 返回 username='test'，得到正常用弱 user 密钥加密的 flag 输出。
5. 盲注取弱密钥参数：利用"0 行查询提示"与"session 键不存在触发 500"两种状态构造布尔盲注，列名用 `U&"Nu!0073er" UESCAPE '!'`/`U&"Eu!0073er" UESCAPE '!'` 绕过黑名单，逐字符读出 Nuser、Euser。
6. 对弱私钥做 Boneh-Durfee 攻击分解 N，解出 flag。

## PoC

```sql
-- 1) 改写 lowlimit/uplimit（经 union 控制被 save() 回写的行）
47) union select "id",round(log(80,3),3),round(log(75,3),3),"username","secretroot",U&"Nu!0073er" UESCAPE '!',U&"Eu!0073er" UESCAPE '!',"secretuser","message","luky" from "Record" where ("username"='test'

-- 2) 令 recordone.username='root'，使 session 的 root 密钥键被 user 弱密钥覆盖
47) union select "id","lowlimit","uplimit",'root',"secretroot",U&"Nu!0073er" UESCAPE '!',U&"Eu!0073er" UESCAPE '!',"secretuser","message","luky" from "Record" where ("username"='test'

-- 3) 恢复用户名，拿到弱密钥加密的 flag
47) union select "id","lowlimit","uplimit",'test',"secretroot",U&"Nu!0073er" UESCAPE '!',U&"Eu!0073er" UESCAPE '!',"secretuser","message","luky" from "Record" where ("id"=1

-- 4) 布尔盲注读 Nuser（0 行/500 两种状态不消耗密钥次数）
47) union select "id","lowlimit","uplimit",'a',"secretroot",U&"Nu!0073er" UESCAPE '!',U&"Eu!0073er" UESCAPE '!',"secretuser","message","luky" from "Record" where "id"=1 and (case when (substring(U&"Nu!0073er" UESCAPE '!' from 1 for 1)='1') then true else false end
```

```python
# 密钥生成读取数据库上下界（示意）：d 的上界受 lowlimit/uplimit 控制
# 上界被改小后，对 N 跑 Boneh-Durfee（d < N^0.292）即可分解
```

## 变体与关联

- `U&"..." UESCAPE '!'` 只是 PostgreSQL 引号标识符的一种写法；库内已有 PostgreSQL 黑名单注入卡覆盖 `U&"\0075..."` 等变体，可互相对照。
- 小私钥指数分解本身已有 Boneh-Durfee 专题卡；本卡重点在"如何把应用侧数据改成弱密钥"的注入与 ORM 放大。
- 若业务用 `update_fields` 指定只更新个别字段，则 SELECT→UPDATE 放大不成立；Django 全字段回写是该链的关键前提。
- 同类的"部分参数化"写法还包括 `extra(select={...: f'...'})`、`RawSQL` 拼接等，审计时应把"是否全量参数化"作为判断标准。

## 检测与防御

- 检测：代码审计中搜索 `.extra(` 内用 `format`/f-string/`%` 拼接的部分；PostgreSQL 日志中出现 `U&"`、`round(log(`、异常 union 结构；session 中键名包含来自数据库的 username。
- 防御：`.extra` 的 where 片段全部使用 `%s` + params（列名用白名单映射）；避免用 `save()` 保存来自外部查询的完整实例，改用 `update_fields` 或 `QuerySet.update()` 只更新明确字段；session 键名不要拼接用户/数据库可控字符串（用固定前缀 + 服务端 ID）；RSA 私钥生成不要从业务数据取上下界，直接使用密码学安全随机数并校验 d 足够大。
- 边界：修复任一环节（注入、save 回写、session 键拼接、密钥生成）都能打断链条，但四者都应按缺陷单独修复。
