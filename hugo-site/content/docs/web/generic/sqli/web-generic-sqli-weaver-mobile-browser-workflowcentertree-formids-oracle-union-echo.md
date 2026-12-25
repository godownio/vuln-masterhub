---
id: web-generic-sqli-weaver-mobile-browser-workflowcentertree-formids-oracle-union-echo
title: 泛微 e-cology 移动端 /mobile/browser/WorkflowCenterTreeData.jsp 的 formids 参数 SQL 注入：Oracle 下括号闭合后注入，树 JSON 回显查询结果
type: scenario
domain: web
path: web/generic/sqli
technique: weaver-ecology-mobile-browser-workflowcentertree-formids-oracle-paren-closure-union-echo
tags:
- java
- sqli
- weaver
- ecology
- oracle
- mobile
- union-based
- echo
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1259
  verified_at: '2026-12-14T16:14:04+08:00'
  notes: 已对照原文及2张图片核对：截图放大确认 payload 前缀为 formids=1111111111)))%0a%0d 大量填充（完整串截断，卡片如实标注）；响应 JSON 树节点 text 回显 /u01/app/oracle 路径、控制文件、spfileorcl.ora 与 102400/1048576/1073741824 等数值均与截图一致；原文极短未给源码与版本，括号闭合与 union 续接属合理推断且已标 confidence medium；与 node 参数卡（盲注）为同 JSP 不同参数、不同利用链。
url: /docs/web/generic/sqli/web-generic-sqli-weaver-mobile-browser-workflowcentertree-formids-oracle-union-echo/
draft: false
kb_aliases:
- 泛微 WorkflowCenterTreeData formids 注入
- 泛微 OA Oracle SQL 注入
- WorkflowCenterTreeData.jsp formids
- 泛微 e-cology SQL 注入
- formids=1111111111)))
---

## 一句话结论

泛微 e-cology OA 移动端接口 `/mobile/browser/WorkflowCenterTreeData.jsp`（带 `node=wftype_1&scope=2333`）的 POST 参数 `formids` 被直接拼接进内置 SQL 语句，且仅在 Oracle 数据库部署下成立；未登录即可提交 `formids=1111111111)))` 加换行填充的注入串，响应以树节点 JSON（`id`/`text`/`leaf`）回显注入查询结果，截图可见 Oracle 数据文件/控制文件路径与字节数被读出。

## 原理

- **入口**：移动端接口 `/mobile/browser/WorkflowCenterTreeData.jsp?node=wftype_1&scope=2333` 接受 `application/x-www-form-urlencoded` 的 POST 体，核心参数为 `formids`。原文未给出该接口的完整源码，图 1 仅为 OA 数据访问层中带 `databaseType.equals("oracle")` 分支的源码片段，说明该接口存在 Oracle 专属处理逻辑。
- **拼接与闭合**：payload 以 `1111111111)))` 开头，用右括号闭合原始 SQL 中包裹 `formids` 的嵌套表达式（形如 `in (...)` 或函数调用），使后续内容成为可执行 SQL；其后跟大量 `%0a%0d` 换行/回车填充，用于跨过原语句剩余部分或在 Oracle 中充当空白分隔。原文以"内置 sql 语句拼接不严"概括成因，未展示具体拼接代码。
- **Oracle 限定**：原文明确"限 Oracle 数据库""所有使用 Oracle 数据库的泛微服务"受影响。截图响应中读出 `/u01/app/oracle/oradata`、`/u01/app/oracle/product/11.2.0/db_1/dbs/dr1orcl.dat`、`spfileorcl.ora`、控制文件路径及 `102400`、`1048576`、`1073741824` 等字节数，均来自 Oracle 系统视图（数据文件/控制文件/参数类视图），与 Oracle 专属语法和视图一致；MySQL 等其它数据库不适用。
- **回显方式**：接口把查询结果逐行渲染成工作流树节点 JSON（`{"draggable":false,"checked":false,"id":"wf_","text":"<查询值>","leaf":true}`），因此注入查询的列值直接出现在 `text` 字段中，属于回显型注入而非盲注。
- **认证**：截图请求未携带任何 Cookie，说明该移动端接口在测试环境可未认证访问（是否需会话取决于部署鉴权配置，原文未说明）。

## 触发条件

- 目标为使用 Oracle 数据库、且未修复该接口的泛微 e-cology OA。
- `/mobile/browser/WorkflowCenterTreeData.jsp` 可从攻击者位置访问（原文测试环境未登录可达）。
- `formids` 参数可控并处于 SQL 表达式上下文；payload 需按目标实际 SQL 结构调整右括号数量闭合。
- 测试需授权；回显型注入可直接读取数据，注意不要执行写操作。

## 利用步骤

1. 确认接口存在：向 `/mobile/browser/WorkflowCenterTreeData.jsp?node=wftype_1&scope=2333` 发送 POST，观察是否返回树节点 JSON 基线。
2. 在 `formids` 中先放 `1111111111)))`，确认括号闭合后原语句仍可执行（响应正常或报错特征变化）。
3. 在闭合串后拼接注入表达式/`union select` 查询 Oracle 系统视图或业务表，按需补 `%0a%0d` 填充吞掉原语句剩余部分。
4. 从响应 JSON 各节点的 `text` 字段读取注入查询结果；截图即以该方式读出 Oracle 安装路径与文件大小。
5. 若列数/类型不匹配，先 `order by` 或 `union select null,...` 探测列数，再替换为取值列。

## PoC

原文截图中可见的请求形态（payload 后半段在截图下缘被截断，原文未完整披露）：

```http
POST /mobile/browser/WorkflowCenterTreeData.jsp?node=wftype_1&scope=2333 HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
Content-Length: 2238
Connection: close

formids=1111111111)))%0a%0d%0a%0d%0a%0d...（大量 %0a%0d 填充后接注入语句，原文未展示完整串）
```

响应（节选，注入结果出现在树节点 `text` 中）：

```json
{"draggable":false,"checked":false,"id":"wf_","text":"/u01/app/oracle/oradata","leaf":true},
{"draggable":false,"checked":false,"id":"wf_","text":"/u01/app/oracle/product/11.2.0/db_1/dbs/dr1orcl.dat","leaf":true},
{"draggable":false,"checked":false,"id":"wf_","text":"1073741824","leaf":true}
```

仅限授权环境使用。

## 变体与关联

- **同一 JSP 的另一注入参数**：`node` 参数按 `_` 拆分后把 `value` 拼进 `workflowtype=`，用 `5/if(...)` 布尔差分盲注；见 [[web-generic-sqli-weaver-mobile-workflowcentertree-node]]。两卡同接口不同参数：本卡为 `formids`（POST、括号闭合、回显），该卡为 `node`/`scope`（GET、数值上下文、布尔盲注），不属同一利用链。
- **Oracle 专属**：payload 依赖 Oracle 括号/空白处理与系统视图；迁移到其它数据库需重写闭合与取值语句。
- **同类泛微 SQLi**：[[web-generic-sqli-weaver-mobile-syncuserinfo-useridentifiers]]、[[web-generic-sqli-weaver-eoffice10-im-socketio-loginuserid-union]]。

## 检测与防御

- 检测：`POST /mobile/browser/WorkflowCenterTreeData.jsp` 的 `formids` 含连续 `)`、`%0a`/`%0d` 大量填充、`union`/`select`/`v$`/`dba_` 等关键字；响应树 JSON 的 `text` 出现文件路径、数字等非业务内容。
- 修复：`formids` 走预编译/严格整数白名单校验；移动端接口统一鉴权；数据库错误与异常响应统一化。
- 加固：数据库账号最小权限，避免应用账号可读 `v$`/`dba_` 系统视图；WAF 对 `formids` 中的括号闭合与换行填充做检测。
