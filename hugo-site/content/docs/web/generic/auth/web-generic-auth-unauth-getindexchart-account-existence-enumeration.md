---
id: web-generic-auth-unauth-getindexchart-account-existence-enumeration
title: 未登录可调的 getindexchart 接口按账号存在性返回不同 errCode/errmsg 与首页数据：账号名枚举 oracle
type: scenario
domain: web
path: web/generic/auth
technique: unauth-api-account-existence-oracle-enumeration
tags:
- auth
- enumeration
- username
- account-existence
- oracle
- unauth
- spring
- web
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T15:33:31+08:00'
  notes: 已对照原文与图08/09/10/11核对：POST /self/getindexchart.do 按 accountId 查 TAccounts，无登录校验；存在返回 errCode 0 + errmsg 获取首页数据成功 + 首页数据，不存在返回 errCode -1 + errmsg 账号不存在,请检查账号的准确性（代码内 setErrCode('1')，实际响应截图 -1，卡内已如实并列）。PoC 与原文一致，无版本/CVE，无 sources 字段，路径 web/generic/auth 合法，无比赛名。未验证点：未实机复现。
url: /docs/web/generic/auth/web-generic-auth-unauth-getindexchart-account-existence-enumeration/
draft: false
kb_aliases:
- 未授权账号枚举
- getindexchart 用户名枚举
- 账号存在性探测接口
- 未登录枚举用户名
- errCode 区分账号是否存在
---

## 一句话结论

计费系统的 `/self/getindexchart.do` 接口只按请求体中的 `accountId` 查询 `TAccounts`，整个方法没有任何登录态判断：账号不存在时返回 `errCode:"-1"`、`errmsg:"账号不存在，请检查账号的准确性。"`；账号存在时返回 `errCode:"0"`、`errmsg:"获取首页数据成功"` 并附带首页账单/流量等数据，两种响应可清晰区分，攻击者未登录即可用字典批量枚举有效账号名。

## 原理

- 该接口本是登录用户首页图表（`getIndexChart`）的数据源：控制器 `@RequestMapping({"/getindexchart"}) public String getIndexChart(HttpServletRequest request, @RequestBody AccountReq req)` 读取 `req.getAccountId()`，直接 `TAccounts accounts = (TAccounts) this.commonService.get(TAccounts.class, accountId)` 查库。
- 代码只对 `accountId` 是否为空、`accounts == null` 做业务分支，**没有对 session/登录态做任何校验**：账号不存在分支设置 `errCode "1"`/`errmsg "账号不存在，请检查账号的准确性"`；存在分支组装 `baseInfo`/`baseUseVo`/`baseChartVo` 并设置 `errCode "0"`、`errmsg "获取首页数据成功"` 后回显。
- “存在/不存在返回不同内容”即账号存在性 oracle（响应差异 + 返回体大小/数据字段不同），配合字典即可枚举用户名。
- 边界：若站点加了统一登录拦截器、或前后端统一了不存在文案/响应码，则该 oracle 失效；此接口属于“程序调用接口漏加防护”的侧边界。

## 触发条件

- 接口可未登录访问（无全局登录拦截或该路由被放行）；
- 响应体对“账号存在/不存在”返回可区分的 `errCode/errmsg` 或数据（本例存在时还带首页数据）；
- 账号名可被字典/规则猜测（拼音、工号、手机号等）。

## 利用步骤

1. 抓包拿到首页接口 `POST /self/getindexchart.do`，请求体为 `{"accountId":"..."}`；
2. 不带任何 Cookie 分别发送存在与不存在的账号，比较响应；
3. 用字典批量重放，按 `errCode`（`0` 存在 / `-1` 或 `1` 不存在）筛出有效用户名；
4. 枚举结果可用于后续撞库、爆破、钓鱼或凭证填充。

## PoC

```http
POST /self/getindexchart.do HTTP/1.1
Host: target
Content-Type: application/json

{"accountId":"ad"}
```

不存在账号响应（原文截图）：

```json
{"baseChartVo":null,"baseInfoVo":null,"baseUseVo":null,"data":null,"errCode":"-1","errmsg":"账号不存在，请检查账号的准确性。","success":true}
```

存在账号响应（节选）：

```json
{"baseChartVo":{"allFlows":[...],"dates":["2019-03-04", ...]},"baseInfoVo":null,"baseUseVo":{...},"errCode":"0","errmsg":"获取首页数据成功","success":true}
```

## 变体与关联

- 同类存在性 oracle 的其它入口：登录接口报错差异、找回密码/短信发送接口（见 [[web-generic-auth-user-api-plaintext-password-phone-enumeration]] 这类未鉴权用户接口可用于横向遍历账号）。
- 未授权接口的挖掘思路：对前端 JS 里出现的 `*.do` 路由逐个去 Cookie 重放，关注“存在/不存在”“有数据/无数据”的响应差异。

## 检测与防御

- 需要登录的接口统一走鉴权拦截器，`/self/getindexchart.do` 应先校验 session；
- 对账号存在性类信息统一响应（不区分“账号不存在/密码错误”，统一 errCode 与文案）；
- 对查询接口加频率限制、验证码或审计告警；用统一错误页隐藏内部业务分支撑。
