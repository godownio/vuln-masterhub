---
id: web-java-framework-jeecgboot-dict-table-alias-blacklist-bypass-admin
title: JeecgBoot DictQueryBlackListHandler 表别名绕过：sys_user t 被洗成 sys_usert 逃过黑名单，普通用户越权读管理员口令
type: scenario
domain: web
path: web/java/framework
technique: jeecgboot-dict-table-name-alias-blacklist-bypass
tags:
- java
- jeecgboot
- access-control
- blacklist-bypass
- sensitive-data
- dict
- sqli
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: JeecgBoot 3.5.3（原文分析版本）
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:07:13+08:00'
  notes: 已对照原文与截图核对：图09 isPass(getQueryTableInfo(sql.toLowerCase()))、list==null return true；图10 getQueryTableInfo 按逗号拆分并以 getTableName(arr[0]) 取表名；图11 getTableName split where 后 replaceAll 空白/括号/反引号，sys_user t→sys_usert 逃过 ruleMap；图13 修复 diff 先 trim、剥离库名、在空格处截断别名后特殊字符替换，与原文一致；exp tableName=sys_user t&text=password,id&code=password&pid=admin&pidField=username 与原文一致，普通用户越权读口令哈希成立。affected_versions 按原文分析版本 JeecgBoot 3.5.3 保留。dedup 候选（getDictItems filterSql、3.9.x api dict、3.7.2 concat、3.4.x 黑名单）均不同根因，非同一链；未本机复跑。
url: /docs/web/java/framework/web-java-framework-jeecgboot-dict-table-alias-blacklist-bypass-admin/
draft: false
kb_aliases:
- JeecgBoot 字典越权查询
- sys_user 别名绕过
- DictQueryBlackListHandler 绕过
- loadTreeData 越权
- getTableName 黑名单解析缺陷
- 普通用户查管理员密码
---

## 一句话结论

JeecgBoot 3.5.3 的 `/sys/dict/loadTreeData` 在黑名单检查 `DictQueryBlackListHandler.isPass(dictCode)` 中，用 `getTableName` 对第一段（表名）做 `replaceAll("\\s+|\\(|\\)|`", "")` 把空白全部删除；传入 `tableName=sys_user t` 时表名被洗成 `sys_usert`，与黑名单键 `sys_user` 不再匹配，检查放行，而实际 SQL 仍以 `sys_user t` 执行，普通登录用户即可通过 `text=password,id&pid=admin&pidField=username` 把 `sys_user.password` 当作字典项读出来。

## 原理

- **入口与两道防护**：`SysDictController#loadTreeData` 拼出 `dictCode = tbname + "," + text + "," + code + "," + condition` 后，先过 `SqlInjectionUtil.filterContent(dictCode)`（关键词黑名单），再过 `dictQueryBlackListHandler.isPass(dictCode)`（敏感表/字段黑名单）。
- **黑名单解析**：`isPass` 调用 `getQueryTableInfo(sql.toLowerCase())`：按逗号拆分，长度必须为 3 或 4；`tableName = getTableName(arr[0])`；构造 `QueryTable` 后用 `ruleMap`（形如 `sys_user -> "*"`）判断该表/字段是否被禁止查询；`list == null`（解析失败）时直接 `return true`。
- **getTableName 缺陷**：`str.split("\\s+(?i)where\\s+")[0].replaceAll("\\s+|\\(|\\)|`", "")`——先按 `where` 截断，再把空白、括号、反引号全部删除。`sys_user t` 里的空格和别名 `t` 被合并成 `sys_usert`，`ruleMap.get("sys_usert")` 为空，黑名单认为这不是敏感表。
- **为什么仍能查 sys_user**：黑名单只做解析判断，真正的查询由 `sysDictService.queryTreeList(query, tbname, text, code, pidField, pid, ...)` 按原始参数拼 SQL 执行，表名仍是 `sys_user t`（别名合法）——校验用表名与执行用表名不一致。
- **越权读取**：`text` 决定 select 的列、`code` 决定 value 列，`pidField=username&pid=admin` 作为过滤条件；请求 `tableName=sys_user t&text=password,id&code=password&condition=&pid=admin&pidField=username` 时，返回数据中 `text` 即管理员用户的 `password`（口令哈希），普通用户即可拿到本不应可见的敏感列。
- **修复演进**：文章给出最终修复 diff：`arr[0].trim()`；若表名含 `.` 先去掉数据库名前缀并 trim；再在含空格时取第一个空格前的子串并 trim；最后才做特殊字符替换。注释显示早期「先去空格」的修复在 `tableName=sys_user t` 复测时漏洞仍然存在，说明表名归一化顺序/组合绕过需要完整处理。

## 触发条件

- JeecgBoot 3.5.3（原文分析版本）或 `getTableName` 采用「删除空白/括号/反引号」归一化的版本。
- 攻击者持有普通用户账号并可访问 `/sys/dict/loadTreeData`（接口需要登录态）。
- 目标库存在被 `ruleMap` 保护的敏感表（如 `sys_user`），且字典查询允许通过 `text/code/pidField` 指定列与条件。
- 数据库支持表别名语法（MySQL 等）。

## 利用步骤

1. 以普通用户登录，拿到 token/cookie。
2. 请求 `loadTreeData`，正常参数确认接口可用。
3. 构造表名别名绕过：`tableName=sys_user t`，`text=password,id`、`code=password`、`pidField=username`、`pid=admin`。
4. 观察返回的树/字典数据中是否出现 `password` 值（管理员口令哈希）；如被 `converIsLeafVal`/`hasChildField` 影响，调整参数或改用 `condition` 辅助过滤。
5. 用同样手法探测其它被保护表（如 `sys_user_role` 等），或对 `ruleMap` 中其它表加别名/加数据库前缀组合试探。

## PoC

```http
GET /jeecg-boot/sys/dict/loadTreeData?tableName=sys_user%20t&text=password,id&code=password&hasChildField=&converIsLeafVal=1&condition=&pid=admin&pidField=username HTTP/1.1
Host: target
Cookie: <普通用户登录态>
```

`tableName=sys_user t` 经 `getTableName` 变为 `sys_usert` 逃过 `ruleMap` 的 `sys_user` 黑名单，而查询仍执行 `select password as "text", ... from sys_user t where username = 'admin'`，返回管理员口令哈希。

说明：原文 exp 使用本地 `http://localhost:8080/jeecg-boot/...` 形式；未在本机复跑。

## 变体与关联

- 同接口另一漏洞（时间盲注，大写 SLEEP 绕过 `filterContent`）见 [[web-java-framework-jeecgboot-loadtreedata-uppercase-sleep-time-blind-sqli]]；两者根因不同：本条是敏感表黑名单的表名归一化缺陷，前者是 SQL 关键词过滤顺序缺陷。
- 3.9.1 版本的字典黑名单绕过（关键词/系统表）见 [[web-java-framework-jeecgboot-dict-blacklist-bypass-sqli]]。
- 通用思路：黑名单在解析/归一化后的字符串上匹配、执行时却用原始输入，属于「解析不一致」类绕过；同类思想见路径混淆/双重解析类卡片。
- 边界：修复版本会对表名 trim、剥离库名前缀并在空格处截断别名后失效；`ruleMap` 未配置 `sys_user`、或查询接口改为参数化/权限校验时也不成立；需要有效登录态。

## 检测与防御

- **修复**：表名解析与执行必须使用同一份归一化结果；先剥离库名前缀、再在空白处截断别名，最后做字符白名单（只允许 `[A-Za-z0-9_]`）；不要用「删除空白」的方式归一化。
- **权限**：字典接口按角色/数据权限限制可查询的表与列，敏感表不进入 `ruleMap` 可查范围。
- **检测**：`tableName` 中出现空格+别名、反引号、括号、数据库名前缀等组合；同一普通用户高频请求 `sys_user/sys_role` 等敏感表名及其变体；响应的字典项中出现 `password` 等敏感字段。
