---
id: web-generic-auth-transaction-showall-batch-export-filename-idor
title: 交易明细“详情”已鉴权但“显示所有/保存所有”批量导出接口（showAllDetail.do）按 fileName 标识用户：遍历 fileName 批量读取并下载他人交易明细
type: scenario
domain: web
path: web/generic/auth
technique: transaction-showall-batch-export-filename-idor
tags:
- web
- auth
- idor
- banking
- transaction
- batch-query
- export
- filename
- enumeration
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1362
  verified_at: '2026-12-18T14:42:47+08:00'
  notes: 已对照原文全文及全部18张图片核对：图06/07 历史明细查询与保存/打印/显示所有/保存所有按钮；图08 POST /vip/showAllDetail.do body fileName=FILE01100010000731&_= 及 XML 响应（accno/subacct/date/time/amt 等 field）；图09 批次号/付款账号/总金额 200.00/总笔数 2/成功 2/下载；原文明确“详情”已鉴权而“显示所有”可按用户 id 批量查他人并保存下载，与卡片一致；卡片将 Host 与敏感值占位，无真实单位名/域名/作者名；原文未写受影响版本，无 CVE；dedup 候选均为 other sink（new）。
url: /docs/web/generic/auth/web-generic-auth-transaction-showall-batch-export-filename-idor/
draft: false
kb_aliases:
- 显示所有 越权
- showAllDetail.do
- 批量查询交易明细越权
- 保存所有 越权下载
- 犄角旮旯的越权
- FileName 参数遍历
- 批量明细导出越权
---

## 一句话结论

同一份账户交易明细里，逐条的“详情/查看明细”功能做了归属校验（改流水号查不到别人），但同页的“显示所有 / 保存所有”批量接口 `POST /vip/showAllDetail.do` 直接用请求体里的 `fileName`（为该用户/导出文件命名的标识，含用户或账号信息）查询全部明细并返回 XML、支持保存下载；后端不校验 `fileName` 归属，遍历该参数即可批量读取他人账户的交易记录并打包下载。

## 原理

- 历史交易明细查询页点“查询”后展示表格，底部有“保存”“打印”“显示所有”“保存所有”等按钮。一般“查看明细/详情”类功能对应某个流水单号，应用若在“详情”处做了鉴权，容易让人以为整个模块安全。
- 但“显示所有”走的是另一条批量查询链路：请求 `POST /vip/showAllDetail.do`，body 为 `fileName=FILE01100010000731&_=`。`fileName` 用于给保存的数据生成文档命名，实际携带了用户/账户维度的编号（前缀 FILE + 用户/账号数字 + 序号）。
- 服务端按该 `fileName`（或其内嵌账号/用户号）直接查交易明细，响应是含 `accno`、`subacct`、`date`、`time`、`amt`、余额等字段的 XML；没有校验这个文件/账号是否属于当前登录用户。
- 因此把 `fileName` 末几位改掉/遍历，就能批量拿到他人交易明细，再通过“保存所有”下载；后续“下载”页（批次号、总金额、总笔数、成功/失败笔数、下载按钮）可把批量结果打包带走。
- 核心教训：注意“犄角旮旯”的功能点——保存、打印、显示所有、导出、下载记录等看似无害的按钮，其接口的鉴权往往与“详情”不一致。

## 触发条件

- 存在“显示所有/保存所有/导出/打印”等批量功能按钮，其请求包含按用户或账户命名的标识（如 `fileName`、`userId`、`accountNo`）。
- 批量接口只按该客户端参数查数/导出，不校验对象归属；而逐条详情接口已有鉴权（形成反差）。
- 目标标识可猜测/可预测（含用户号、账号、序号，或连续递增）。

## 利用步骤

1. 登录后进入“账户管理 > 账户交易明细查询”，选“历史明细”，选择账户与日期范围点“查询”。
2. 先对单条记录点“详情”，抓包把流水号改成他人的值，确认被拒/查不到（说明单条已鉴权，排除误报）。
3. 点击“显示所有”，抓 `POST /vip/showAllDetail.do`，观察 body 中的 `fileName=FILE01100010000731&_=`。
4. 分析 `fileName` 构成（FILE + 用户/账号 + 序号），把其中的用户号/序号改动或按顺序遍历，看响应 XML 是否变成他人的交易明细（`accno`/`subacct`/`amt`/`date`/`time` 等字段）。
5. 用“保存所有”/“保存”触发批量结果与下载页（批次号、总金额、总笔数、下载按钮），把遍历结果下载留存。
6. 范围控制：只抽样验证，勿全量拖取。

## PoC

```http
POST /vip/showAllDetail.do HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest
Cookie: JSESSIONID=<own session>

fileName=FILE01100010000731&_=
```

响应（XML，字段名与结构来自截图，值已打码）：

```xml
<root>
  <field id="accno" value="...311"/>
  <field id="subacct" value="...570"/>
  <field id="date" value="2018-12-18"/>
  <field id="time" value="163127"/>
  <field id="amt" value="0.01"/>
  ...
  <field id="name" value="..."/>
</root>
```

遍历点：`fileName=FILE01100010000731` → 修改/递增其中用户或序号段。

## 变体与关联

- 同页批量结果页（批次号 / 付款账号 / 总金额 200.00 / 总笔数 2 / 成功笔数 2 / 失败笔数 0 / 下载 / 返回）是导出下载的另一入口，批次号同样可按规律遍历。
- 关联：[[web-generic-auth-unauth-cardgroupexport-card-password-xlsx]]（导出路由未鉴权）、[[web-generic-auth-userbatchdownload-servlet-unauth-userlist-xls]]（批量下载 servlet 未授权）、[[web-generic-auth-detail-key-and-teamid-idor-enumeration]]（详情/列表数值参数遍历）、[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]（前端接口挖掘与批量导出）、[[web-generic-auth-unauth-idor-account-agent-contact-role-chain]]。
- 变体：导出文件名、批次号、taskId 等“看起来只是命名”的参数经常直接映射到用户/账户，是优先测试点。

## 检测与防御

- 所有读取与导出接口统一从服务端会话取当前用户并校验对象归属；`fileName` 等导出命名不得承载身份/查询逻辑（导出任务用服务端生成的不可预测 ID，并绑定会话）。
- 批量/导出接口与单条接口使用同一套鉴权中间件，避免“详情鉴权、批量漏鉴权”。
- 检测：同一账号短时间内对 `fileName`/导出批次号高频遍历；单次导出条数异常；导出他人账号的响应。
- 防御：导出接口加限流、审计与二次确认；敏感明细脱敏。
