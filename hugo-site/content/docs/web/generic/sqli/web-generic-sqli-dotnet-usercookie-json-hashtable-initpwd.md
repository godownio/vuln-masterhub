---
id: web-generic-sqli-dotnet-usercookie-json-hashtable-initpwd
title: .NET 密码重置页信任客户端 JSON Cookie：UserCookie 键值直拼 SQL 的注入点
type: scenario
domain: web
path: web/generic/sqli
technique: dotnet-usercookie-json-hashtable-sqli-password-reset
tags:
- sqli
- dotnet
- cookie
- json
- hashtable
- password-reset
- mssql
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:41:46+08:00'
  notes: 已对照原文与图 11/12 核对：GetCookieValue 从 UserCookie JSON→Hashtable 取 haschangeEmpid，initpwd confirmpwd 分支将其与 base64(oldpwd) 拼入 SELECT * FROM bfEMP WHERE EmpID='...' AND LoginPass='...'，图 12 报错回显与卡片一致。已修正 PoC：正常 Cookie 不会产生该报错，注明为原文改包令 EmpID 值含引号后的截图；最终任意密码重置为原文推断、未验证，卡片 confidence medium 与表述相符。第三方注入（trueFileName/FID/Base64 Name）判重成立：dedup 对合并目标 web-generic-sqli-dotnet-handler-mssql-param-concat-version 为 likely_duplicate/append_scenario（余弦 0.931），同属 .NET ashx 参数直拼 MSSQL + @@VERSION 报错原语，且原文中 SQLi 写 FileSaveName 实现任意文件下载的链未验证。
url: /docs/web/generic/sqli/web-generic-sqli-dotnet-usercookie-json-hashtable-initpwd/
draft: false
kb_aliases:
- initpwd.aspx SQL 注入
- UserCookie 注入
- haschangeEmpid 注入
- 客户端 Cookie JSON 拼 SQL
- 密码重置条件伪造
---

## 一句话结论

某 .NET 协同办公系统的 `initpwd.aspx` 在密码重置流程中从客户端 Cookie `UserCookie` 取 JSON 键值 `haschangeEmpid`，经 `JsonConvert.DeserializeObject<Hashtable>` 还原后直接拼进 MSSQL 查询 `SELECT * FROM bfEMP WHERE EmpID='<值>' AND LoginPass='...'`；Cookie 由客户端完全可控且未签名，改包即可注入，错误页验证了注入点，理论上可构造恒真条件绕过旧密码校验并重置任意账号密码（原文未完成该最终链）。

## 原理

- `UserCookie.GetCookieValue(key)` 取 `HttpContext.Current.Request.Cookies["UserCookie"]`，把 Cookie 值用 JSON 反序列化成 `Hashtable`，再返回 `hashtable[key].ToString()`；Cookie 内容形如 `{"haschangeEmpid":"2","corpId":"1","haschange":"no"}`，全部由客户端提交，无签名/加密/服务端会话校验。
- `initpwd.aspx` 在 `action=confirmpwd` 分支取 `cookieValue = GetCookieValue("haschangeEmpid")`，赋给 `text15`，再与 `oldpwd` 一起拼 SQL：
  `SELECT * FROM bfEMP WHERE EmpID='<text15>' AND LoginPass='<text17>'`。
- 修改 Cookie 中的 `haschangeEmpid` 为带单引号的 SQL 片段即可改变查询语义；详细错误页回显 `SELECT * FROM bfEMP WHERE EmpID='2" AND LoginPass='MQA='` 的引号错误，确认注入点。
- 危害路径（推断）：把条件构造成恒真（如闭合引号并注释掉 LoginPass 校验），让查询返回目标用户（如管理员）行，页面随后允许设置新密码，从而绕过旧密码重置任意账号；原文只验证到报错注入，未给出成功重置的响应。
- 该模式的可复用点在于“客户端保存的 JSON 状态被服务端当可信数据使用”：即使没有反序列化 gadget，键值也会成为注入源。

## 触发条件

- `initpwd.aspx` 可访问（找回/重置密码页面通常未登录可达）。
- 服务端信任 `UserCookie` 中的 JSON 键值，且未签名/加密。
- SQL 为字符串拼接（MSSQL），错误页开启或存在布尔差异。

## 利用步骤

1. 正常访问 `initpwd.aspx`，记录 `UserCookie` 结构（JSON 键值）。
2. 修改 `haschangeEmpid` 为测试载荷，提交 `action=confirmpwd`，观察错误页是否回显 SQL 与注入内容。
3. 构造恒真条件（闭合引号 + `or` + 注释）使 `SELECT * FROM bfEMP WHERE EmpID='...' AND LoginPass='...'` 返回目标账号。
4. 在页面继续提交新密码，验证是否完成重置；若页面逻辑依赖返回行的 `EmpID`，让其返回管理员行即可。
5. 若错误页关闭，改用布尔/时间盲注判断条件真假。

## PoC

```http
POST /initpwd.aspx HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: UserCookie={"haschangeEmpid":"2","corpId":"1","haschange":"no"}

action=confirmpwd&oldpwd=1
# 以上为正常请求结构；原文随后改包令 haschangeEmpid 的值在 SQL 中失衡（报错中的 EmpID 值为 2"）触发错误页
```

```text
错误页回显（原文改包后的截图）：
SELECT * FROM bfEMP WHERE EmpID='2" AND LoginPass='MQA='
附近有语法错误 / 字符串 '' 后的引号不完整

注入验证：按同样思路把 haschangeEmpid 改为 1' or '1'='1 等载荷，
使 WHERE 条件恒真并注释掉 LoginPass 比较（最终重置步骤原文未验证）。
```

## 变体与关联

- 同一系统的其他 SQL 注入点见 .NET ashx 参数直拼 MSSQL 卡。
- 通用模式：Cookie/Header/客户端 JSON 状态被当可信输入；类似风险常见于“remember me”“多步注册/找回密码”状态保存。
- 与 [[web-generic-sqli-tongda-oa-2015-retrieve-pwd-username-if-power-blind]] 同属“密码找回接口注入影响密码重置”，但本卡注入源是 Cookie 而非请求参数。

## 检测与防御

- 客户端 Cookie 只保存无意义的会话 ID，状态放服务端；Cookie 必须签名/加密并校验完整性，不能把业务字段直接反序列化后使用。
- 所有 SQL 参数化；密码重置流程中的用户标识来自服务端会话而非 Cookie。
- 关闭详细错误页；对 `initpwd.aspx` 的异常请求与 Cookie 结构变化做监控。
- 重置密码接口增加旧密码/验证码/令牌校验，并限制尝试频率。
