---
id: web-generic-auth-unauth-checkuseridpassword-account-plaintext-password
title: 未登录可调 checkUserIdPassWord 接口按 accountId 返回 TAccounts 全字段：任意用户明文账号密码与密保答案读取
type: scenario
domain: web
path: web/generic/auth
technique: unauth-api-returns-entity-plaintext-password
tags:
- auth
- unauth
- password-leak
- plaintext-password
- entity-exposure
- spring
- data-exposure
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T15:33:26+08:00'
  notes: 已对照原文与图15-18核对：POST /user/checkUserIdPassWord 使用 @RequestParam accountId 调 listAll(TAccounts.class, queryList, null) 直接返回 List<IAccounts>，TAccounts 含 accountPwd 等字段，无需登录；图17/18 accountId=sxq、test 响应含 accountPwd。已按截图把卡内关联路由修正为 /system/{areaId}/areaManagementUpdate。无版本/CVE，无 sources 字段，路径 web/generic/auth 合法，无比赛名。未验证点：未实机复现，密码明文/可逆未在原文中确认。
url: /docs/web/generic/auth/web-generic-auth-unauth-checkuseridpassword-account-plaintext-password/
draft: false
kb_aliases:
- 未授权读取任意用户密码
- checkUserIdPassWord 未授权
- 接口返回明文密码
- TAccounts 密码泄露
- 未登录查任意账号密码
---

## 一句话结论

计费系统的 `/user/checkUserIdPassWord`（POST，`@RequestParam("accountId")`）没有任何登录状态判断，直接把 `commonService.listAll(TAccounts.class, queryList, null)` 的查询结果（`List<IAccounts>`）返回；而 `TAccounts` 映射账号表全部字段（`accountPwd` 账号密码、`securityQuestion/securityAnswer` 密保、`idCardNum`、`accountPhone/accountMobile`、`email` 等），因此未登录传任意 `accountId` 即可读到该用户的（明文/可逆）密码与密保答案，直接登录接管任意账号。

## 原理

- 控制器 `@RequestMapping(value={"/user/checkUserIdPassWord"}, method=POST) public List<IAccounts> checkUserIdPassWord(HttpServletRequest request, Model model, @RequestParam("accountId") String accountId)`：构造 `queryList.add(Util.getQuery("accountId","=",accountId,null))`，`List<IAccounts> tUsers = this.commonService.listAll(TAccounts.class, queryList, null)`，仅当 `tUsers.size()==0` 时记录日志，随后 `return tUsers;`——
  整个函数没有对请求做任何 session 或登录校验（文章点明“并没有对用户登录状态进行判断”）。
- 返回的是 ORM 实体 `TAccounts`（不是裁剪过的 DTO/VO）：`TAccounts` 的构造/setter 里包含 `accountPwd`（账号密码）、`securityAnswer`、证件号、手机号等字段，随 JSON 序列化一并输出，导致敏感字段外泄。
- 实测（Burp 截图）：`POST /user/checkUserIdPassWord.do` 带 `accountId=sxq` 或 `accountId=test`，响应体直接出现 `"accountPwd":"..."` 等账号全部字段。

## 触发条件

- 该接口可未登录访问（无全局鉴权或路由放行）；
- 入参只有 `accountId` 且无其它二次校验（如短信/密保）；
- 实体直接作为响应返回且包含密码/密保字段；密码在库中为明文或可逆加密。

## 利用步骤

1. 抓包得到前台“校验用户 ID/密码”类接口 `POST /user/checkUserIdPassWord.do`，参数 `accountId`；
2. 不带 Cookie 发送 `accountId=sxq`，观察响应是否为账号数组且含 `accountPwd`、`securityAnswer` 等；
3. 遍历账号名/工号字典（或从其它接口拿到账号列表）批量拉取全站账号与密码；
4. 用泄露的账号密码登录系统，或利用密保答案重置口令，接管高权限账号。

## PoC

```http
POST /user/checkUserIdPassWord.do HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 13

accountId=sxq
```

响应（节选，原文截图）：

```json
[{"accountId":"sxq","accountName":"...","accountPwd":"<明文或可逆密码>","securityQuestion":"...","securityAnswer":"...","idCardNum":"...","accountMobile":"...","email":"...","firstName":"...","...":"..."}]
```

换 `accountId=test` 同样返回该账号密码（原文两张截图均验证）。

## 变体与关联

- **同类未鉴权接口回明文口令**：[[web-generic-auth-user-api-plaintext-password-phone-enumeration]]（用户信息接口无鉴权且回明文 password/phone，按 id 遍历）、[[web-generic-auth-unauth-userinfo-default-password]]（未授权用户信息接口泄露默认密码）。
- **同系统未鉴权接口**：[[web-generic-auth-unauth-cardgroupexport-card-password-xlsx]]（未授权导出卡密）、[[web-generic-auth-unauth-getindexchart-account-existence-enumeration]]（未登录账号枚举）。
- **相关模式**：接口返回整个数据库实体而非 DTO，属“响应过度暴露（excessive data exposure）”。

## 检测与防御

- 接口加登录鉴权（至少校验 session，用户自助操作需绑定当前登录账号，不允许查他人）；
- 响应改用最小 DTO，永不返回 `password`、`securityAnswer` 等字段；日志与序列化层做敏感字段脱敏；
- 密码使用加盐慢哈希存储，密保答案哈希存储；账号密码不可逆；
- 排查所有 `@RequestMapping` 路由是否存在只记日志未 return 的登录校验缺口（同文 `/system/{areaId}/areaManagementUpdate` 即此问题）。
