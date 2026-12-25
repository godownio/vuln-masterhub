---
id: web-generic-sqli-cicadascms-model-field-concat-injection
title: CicadasCMS 后台内容扩展字段 SQL 注入：自定义模型字段值未经参数化直接拼接进 t_cms_content_模型表 的 insert/update 并 Statement.executeUpdate
type: scenario
domain: web
path: web/generic/sqli
technique: cicadascms-model-field-concat-sqli
tags:
- web
- java
- sqli
- cms
- springboot
- mybatis
- statement-concat
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1030
  verified_at: '2026-12-10T06:23:26+08:00'
  notes: 已对照原文核对：ContentController#save 参数收集（checkbox/image 用 getParameterValues）、contentId 非空走 update 否则 save、SaveModelFiledParam 的 insert into/UPDATE t_cms_content_<table> 拼接与 Statement.executeUpdate、字段值单引号未转义均与原文代码一致；文件上传失败结论与原文一致。7 图全读（补充 worker 未读的 5 张代码截图），无新事实。原文未给具体 HTTP payload，PoC 为按代码推导，confidence=medium 合理；PoC 未实机验证
url: /docs/web/generic/sqli/web-generic-sqli-cicadascms-model-field-concat-injection/
draft: false
kb_aliases:
- CicadasCMS SQL 注入
- 知了CMS 注入
- SaveModelFiledParam 拼接注入
- 自定义内容模型字段注入
- t_cms_content_ 扩展表注入
---

## 一句话结论

CicadasCMS（知了CMS，SpringBoot+MyBatis+Beetl）保存内容时，`ContentServiceImpl#SaveModelFiledParam` 从 `formParam` 取出自定义内容模型字段的提交值，直接拼进 `insert into t_cms_content_<table> set \`field\`='value';` 或 `UPDATE ... set` 语句后用原生 `Statement.executeUpdate` 执行；即使用了 MyBatis，这段手写 SQL 未参数化、引号未转义，拥有 `content:save` 权限的后台用户可在扩展字段值中注入 SQL。

## 原理

- **入口**：`ContentController#save`（`@RequiresPermissions("content:save")`）按模型的字段列表 `cmsModelFileds` 从 request 读取参数：checkbox/image 字段用 `getParameterValues`，其余用 `getParameter`，非空即放入 `formParam`。`contentId` 非空走 `ContentService#update`，否则走 `save`，两条路最终都进入 `SaveModelFiledParam`。
- **手写 SQL 拼接**：`SaveModelFiledParam` 先用 `select * from t_cms_content_<tableName> where content_id=<contentId>` 判断扩展表是否已有记录（tableName 与 contentId 本身亦来自模型/参数拼接）；无记录时构造 `insert into t_cms_content_<tableName> set ...`，有记录时构造 `UPDATE t_cms_content_<tableName> set ...`；循环 `formParam` 时 `exeSql += "`" + entry.getKey() + "`"`、字符串值 `exeSql += "='" + entry.getValue() + "', "`，最后 `statement.executeUpdate(exeSql)`。
- **注入点**：字段值被单引号包裹但未转义 `'`，提交 `x'...` 即可闭合字符串执行任意 SQL；字段名也被反引号包裹但未做白名单（能定义/修改内容模型的更高权限者可做字段名注入）；`tableName`、`contentId` 同样是拼接输入。
- **为什么 MyBatis 不防**：该段完全绕过 MyBatis 的 `#{}` 预编译，走 `java.sql.Statement` 字符串拼接，ORM 框架的防护不生效。
- **成立前提**：目标存在自定义内容模型及其扩展表（`t_cms_content_<table>`），攻击者能登录后台并具备内容保存权限（或通过默认口令/越权拿到）。

## 触发条件

- 目标为 CicadasCMS（SpringBoot+MyBatis+Beetl 架构）；
- 攻击者拥有 `content:save` 权限（后台登录或越权）；
- 目标站点创建了带自定义字段的内容模型，内容保存走到 `SaveModelFiledParam` 的 insert/update 分支；
- 扩展字段值（以及可能的字段名/表名/contentId）可被请求参数控制。

## 利用步骤

1. 登录后台，进入内容管理，选择带自定义扩展字段的模型新增/编辑内容。
2. 在扩展字段值中提交注入载荷（布尔/时间盲注或报错），使 `contentId` 为空走 insert 分支、或带已有 contentId 走 update 分支。
3. 观察延迟/报错/页面差异确认注入；按库类型构造二次利用（当前为 MySQL，`t_cms_content_*` 为业务扩展表）。
4. 需要更高权限时，进一步尝试控制 `tableName`（模型表名）与字段名位置。

## PoC

```http
# 按原文代码推导的最小形式（原文未给出具体 HTTP 数据包，仅声明注入成功并高亮拼接代码）
POST /admin/content/save HTTP/1.1
Host: target
Cookie: <后台会话>
Content-Type: application/x-www-form-urlencoded

categoryId=1&title=t&contentId=1&<自定义字段名>=1' AND SLEEP(5)-- -
```

对应拼接结果（update 分支）：`UPDATE t_cms_content_<table> set \`<字段>\`='1' AND SLEEP(5)-- -', ... where \`content_id\`=1;`

## 变体与关联

- 同一 CMS 的文件上传尝试失败：`UploadComponent#uploadFile` 用 `getFileType`（`lastIndexOf(".")+1` 取后缀）与 `getNewFileName` 生成新文件名，后缀由原始文件名决定但后续以服务端生成名落盘，未形成可控脚本后缀，原文判定上传不可利用，不建卡。
- 通用模式：CMS/低代码平台的"自定义字段/动态表"功能常绕开 ORM 预编译，走 `Statement` 拼接，是后台 SQL 注入的高发点；审计时检索 `executeUpdate(`、`executeQuery(` 与字符串 `+=` 拼接即可定位。
- 关联同类：web/generic/sqli 下各类后台拼接注入卡（Weaver e9、JeecgBoot 字典注入等）在"动态字段名/值拼接"维度可相互对照。

## 检测与防御

- 修复：扩展字段写库改为预编译参数化（字段名走白名单映射，值走 `?` 占位符）；`tableName`/`contentId` 强类型校验；禁止 `Statement` 拼接。
- 防御：后台最小权限，`content:save` 不授予低信任账号；开启 SQL 审计/错误信息脱敏；WAF 关注 `t_cms_content_` 相关请求中的引号与 SLEEP/UNION 特征。
- 检测：应用日志中出现含扩展字段表名的非常规 `UPDATE/INSERT` 语句；数据库慢查询/报错与后台内容保存请求的关联。
