---
id: web-generic-auth-unauth-cardgroupexport-card-password-xlsx
title: 计费系统卡密导出路由 /rate/{id}/cardgroupexport 无登录校验：未授权按 id 下载含卡号/卡密码的 xlsx
type: scenario
domain: web
path: web/generic/auth
technique: unauth-export-endpoint-card-secret-xlsx
tags:
- auth
- unauth
- export
- card-secret
- xlsx
- spring
- data-exposure
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T15:33:28+08:00'
  notes: 已对照原文与图12-14核对：GET /rate/{id}/cardgroupexport 按 PathVariable id 查 TCardManage/TIsaleCard，无登录校验（tOperator 仅用于 if 判空后记录 lastDownOperator），导出 xlsx 字段含 cardPass，Content-Type application/msexcel、filename 生成卡.xlsx；图14 未登录访问 /rate/23/cardgroupexport.do 直接下载。PoC 与原文一致，无版本/CVE，无 sources 字段，路径 web/generic/auth 合法，无比赛名。未验证点：未实机复现，id 遍历原文未演示。
url: /docs/web/generic/auth/web-generic-auth-unauth-cardgroupexport-card-password-xlsx/
draft: false
kb_aliases:
- 未授权导出卡密
- 卡密导出接口未鉴权
- cardgroupexport 未授权下载
- 计费系统卡密泄露
- 导出接口无登录校验
---

## 一句话结论

计费系统的卡券导出路由 `/rate/{id}/cardgroupexport`（GET）没有对登录用户做任何状态判断，直接以路径参数 `id` 作为 `cardProdId` 查询 `TIsaleCard` 卡券表并生成 xlsx（表头：卡批号、卡编号、卡类型、卡密码、金额(分)、卡标志、操作时间、失效时间；字段包含 `cardPass`），响应头 `Content-Type: application/msexcel`、`Content-Disposition: attachment; filename=生成卡.xlsx`；未登录访问即可下载该批次全部卡号与卡密码，遍历 `id` 可拖取全量卡密。

## 原理

- 控制器 `@RequestMapping(value="/rate/{id}/cardgroupexport", method=GET) public String export(...)` 第一行就 `this.commonService.get(TCardManage.class, id)` 取卡批次，再 `queryList.add(Util.getQuery("cardProdId","=",id,null))`，`List<TIsaleCard> dataset = this.commonService.listAll(TIsaleCard.class, queryList, orderBy)` 查询该批次全部卡券——全程没有 session/登录态/角色判断，属于“程序调用接口”侧边界漏加防护。
- 导出字段 `String[] fields = {"cardProdId","cardId","cardFlag","cardPass","tcardManage.cardMoney","operatorFlag","cardChargeDate","tcardManage.expiryDate"}` 直接映射实体，含明文 `cardPass`（卡密码）与金额；由 `ExportExcel` 写入 `ServletOutputStream`，浏览器直接下载 `生成卡.xlsx`。
- 危害：卡密（充值卡/上网卡等）可被未授权批量读取，用于盗刷/兑换；`id` 为整数可遍历，覆盖所有批次。

## 触发条件

- 导出接口未做登录/鉴权（无全局拦截放行该路由或未判断 session）；
- 批次 `id`（`cardProdId`）为可枚举整数或可从页面/接口获得；
- 服务端可未登录访问。

## 利用步骤

1. 浏览器未登录直接访问导出路由（原文示例 `/rate/23/cardgroupexport.do`）；
2. 服务器返回 `生成卡.xlsx` 下载（firefox 弹“正在打开 生成卡.xlsx”）；
3. 打开 xlsx 即见该批次全部卡编号、卡密码、金额等字段；
4. 脚本遍历 `id=1..N` 批量拉取所有批次（注意：原文未演示遍历，逻辑上成立）。

## PoC

```http
GET /rate/23/cardgroupexport.do HTTP/1.1
Host: target
```

响应头（按源码）：

```
Content-Type: application/msexcel
Content-Disposition: attachment; filename=生成卡.xlsx
```

xlsx 列：卡批号 | 卡编号 | 卡类型 | 卡密码 | 金额(分) | 卡标志 | 操作时间 | 失效时间

## 变体与关联

- 同类“文档/导出接口未鉴权”案例：[[web-generic-auth-swagger-unauth-export-xlsx-pii-dump]]（Swagger 暴露未鉴权批量导出 xlsx 拖 PII）。
- 同系统其它未鉴权接口：[[web-generic-auth-unauth-checkuseridpassword-account-plaintext-password]]（读任意用户明文密码）、[[web-generic-auth-unauth-getindexchart-account-existence-enumeration]]（账号枚举）；共同的审计点是“只给页面交互加了鉴权，接口路由没加”。

## 检测与防御

- 所有导出/下载路由统一走登录鉴权与角色校验，并校验数据归属（如仅允许管理员导出本租户卡批次）；
- 敏感字段默认脱敏，卡密码只在业务需要时按单条解密展示，导出文件加密/水印并记录审计日志；
- `id` 使用不可枚举标识并加访问频率限制；对未登录访问导出路由返回 401/403 并告警。
