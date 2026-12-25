---
id: web-generic-sqli-aspnet-exedataset-search-orderdetail-concat
title: ASP.NET 审计 bin 反编译后追踪 ExeDataSet：search.aspx 筛选参数与 orderdetail.aspx sid 直接拼接 MSSQL 语句，配合 g=p 绕过登录跳转
type: scenario
domain: web
path: web/generic/sqli
technique: aspnet-exedataset-string-concat-search-orderdetail
tags:
- sqli
- aspnet
- mssql
- dotnet
- code-audit
- dnspy
- auth-bypass
- injection
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:19:54+08:00'
  notes: 已对照原文 dnSpy 源码与 Profiler 截图核对 search.aspx Bind 拼接、ExeDataSet/checkSql 空过滤、orderdetail.aspx sid 拼接与 g=p 匿名入口；原文未标注版本
url: /docs/web/generic/sqli/web-generic-sqli-aspnet-exedataset-search-orderdetail-concat/
draft: false
kb_aliases:
- ASP.NET ExeDataSet 注入
- search.aspx 搜索注入
- orderdetail.aspx sid 注入
- ?g=p 绕过登录跳转
- dnSpy 反编译 DLL 审计
---

## 一句话结论

ASP.NET WebApplication 的业务代码编译在 `bin` 下的 DLL 中，反编译后可见 `search.aspx` 的 `Bind()` 把审批状态、用户名、物品名直接拼进 SELECT 语句，`orderdetail.aspx` 把 `sid` 直接拼进 `declare @oid int select @oid=oid from purchase_order_details where sid=`，最终都交给 `ExeDataSet`（`checkSql` 原样返回、`SqlCommand` 直接执行）；orderdetail 页面在未登录时只检查 `Request.QueryString["g"] == "p"`，带 `g=p` 即可匿名进入并注入，形成前台 MSSQL 注入。

## 原理

- **WebApplication 的代码位置**：与 WebSite 每个 aspx 编译成独立 DLL 不同，WebApplication 把整个项目编译成一个程序集放在 `bin/`；aspx 文件头 `Inherits="命名空间.类"` 指向该程序集中的类，审计时用 dnSpy 反编译 DLL、按 `Inherits` 找到对应类与方法。
- **ExeDataSet 不构成防护**：`ExeDataSet(string sql, SqlParameter[] prams)` 内部先 `sql = Instance.checkSql(sql)`，而 `checkSql` 直接 `return sql`；随后 `new SqlCommand(sql)` 并 `Parameters.AddRange(prams)`。只有调用方传入 SqlParameter 时才有参数化，本例调用方传的是拼接好的字符串、没有参数，于是整段 SQL 原样执行。
- **search.aspx 拼接点**：`Bind()` 以固定 SELECT 起头，按条件追加：`and auditstatus=` + 下拉值（数字型，无引号）、`and convert(nvarchar(20),id)+''+username+' '+useriddept like '%<txt_user>%'`、`and product+' '+specs like '%<txt_product>%'`；用户名/物品名只做了超过 20 字符截取前 18 位，没有 SQL 转义。
- **orderdetail.aspx 拼接点与入口**：未登录时若 `Request.QueryString["g"] != "p"` 就跳登录；带 `g=p` 后继续执行，`t=view` 把 `isview` 置 true，随后 `sid` 未过滤拼进 `declare @oid int select @oid=oid from purchase_order_details where sid=<sid> and siddetailid=<ids>`，再执行 `select * from purchase_order_lists where id=@oid`。
- **报错与监控**：MSSQL 的 `user` 是当前数据库用户名函数，`1' and 1=user--` 之类 payload 会触发类型转换/语法错误并在页面回显；用 SQL Server Profiler 可直接看到拼接后的完整语句，便于确认注入点。
- **成立边界**：ASP.NET WebApplication + MSSQL；调用方未使用参数化；orderdetail 的 `g=p` 分支可匿名到达；错误页未关闭或可用盲注观测。

## 触发条件

- 目标为 ASP.NET WebApplication，业务 SQL 集中在类似 `ExeDataSet`/`ExeScalar` 的封装中，调用方用字符串拼接。
- search.aspx 等页面参数可控且无全局过滤（Global.asax 无过滤逻辑）。
- orderdetail.aspx 等页面存在仅凭查询参数放行的分支（`g=p`），且 `sid`/`ids` 等参数拼进 SQL。
- 数据库为 MSSQL（`declare`、`user`、`convert` 等语法特征）。

## 利用步骤

1. 用 dnSpy 反编译 `bin` 下项目 DLL，按 aspx 的 `Inherits` 定位类；重点看 `Page_Load`、按钮事件与 `Bind` 方法。
2. 跟踪所有 `Instance.ExeDataSet(...)`/`ExeScalar(...)` 调用，确认传入的是拼接字符串还是 SqlParameter 数组；`checkSql` 若原样返回则无额外过滤。
3. search.aspx：在搜索框提交 `1%' and 1=user--`（URL 编码后），观察报错/结果差异，用 Profiler 确认语句。
4. orderdetail.aspx：访问 `purchase/orderdetail.aspx?g=p&t=view&sid=1 and 1=user--`，未登录即可进入并触发 sid 注入。
5. 按 MSSQL 语法继续布尔/报错/联合注入；数字型 `auditstatus` 可直接 `1 and ...`，字符型参数用 `'` 闭合与 `--` 注释。

## PoC

```text
# search.aspx 搜索参数
1%' and 1=user--

# orderdetail.aspx 匿名 + sid 注入
purchase/orderdetail.aspx?g=p&t=view&sid=1%20and%201=user--
```

Profiler 中可见的语句形如：

```sql
declare @oid int select @oid=oid from purchase_order_details where sid=1 and 1=user-- and siddetailid=...
select * from purchase_order_lists where id=@oid
```

## 变体与关联

- 同类封装（`ExeDataSet`、`ExeScalar`、`ExecuteSql`）只要调用方拼接字符串，参数数组为空就等同裸执行；审计时应逐个调用点确认。
- `g=p` 这类“查询参数满足分支即放行”的逻辑可迁移到其他页面；本质是把访问控制交给可伪造的请求参数。
- 数字型参数可省略引号直接注入；字符型参数需闭合引号并用 `--`/`/* */` 注释剩余部分；MSSQL 可用 `user`、`db_name()`、`@@version` 等函数做布尔/报错判断。
- 若存在全局过滤（Global.asax），需进一步评估其正则与替换逻辑。

## 检测与防御

- 检测：审计所有字符串拼接 SQL 的调用点；日志关注搜索参数中的单引号、`and`、`user--` 与 `g=p` 访问；部署 SQL 监控/Profiler 规则发现异常语句。
- 防御：全部使用 SqlParameter 参数化查询；`checkSql` 之类的空实现应删除或改为白名单；页面访问控制用服务端身份判断，不能依赖 `g=p` 等查询参数；web.config 设置全局 authorization 并开启统一错误页。
