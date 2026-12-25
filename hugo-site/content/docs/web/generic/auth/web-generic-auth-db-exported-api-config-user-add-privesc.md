---
id: web-generic-auth-db-exported-api-config-user-add-privesc
title: 从 SQL 注入拖库获得接口配置后批量测试 /user/addUI.shtml 等接口越权创建管理员
type: scenario
domain: web
path: web/generic/auth
technique: dumped-api-config-bfla-user-create
tags:
- auth-bypass
- bfla
- user-management
- privesc
- spring
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V865
  verified_at: '2026-11-16T16:41:14+08:00'
  notes: 已对照原文与图12/13/14核对：sqlmap 拖库（图12）后从库中导出接口配置导入 Burp 批量请求，图13 显示 /user/addUI.shtml、/user/editUI.shtml、/role/addUI.shtml、/role/editUI.shtml 均 200，图14 sectest 以“系统管理员”登录；具体新增用户请求参数原文未展示，confidence medium 合理。已修正 BFLA 拼写。与既有未授权创建用户卡区别为：本卡需普通登录态+接口清单来源为 SQLi 拖库配置表，非同链；原文未具名产品/版本，未设 affected_versions；无 CVE、无 sources/source_url；未复跑
url: /docs/web/generic/auth/web-generic-auth-db-exported-api-config-user-add-privesc/
draft: false
kb_aliases:
- 越权添加用户接口
- addUI.shtml 添加管理员
- 接口配置导出 Burp 跑接口
- BFLA 用户管理
---

## 一句话结论

SQL 注入拖库拿到站点接口配置后，把接口清单导入 Burp 批量请求，发现 `/user/addUI.shtml`、`/user/editUI.shtml`、`/role/addUI.shtml`、`/role/editUI.shtml` 等用户/角色管理接口只做登录校验、没有管理员角色校验，普通会话即可新增管理员并登录后台。

## 原理

- 数据库中的接口配置包含 URL 与参数，导出后作为请求模板批量重放，比字典扫描更快命中隐藏接口。
- 用户/角色增改接口未做功能级授权（BFLA），低权限用户或任意登录用户可直接创建系统管理员。
- 原文成功创建 `sectest` 并显示“系统管理员”。

## 触发条件

- 已通过 SQLi 或其它方式获得接口清单/数据库权限；平台存在增改用户接口且缺少角色校验。

## 利用步骤

1. 从 SQLi 拖出的库中找到接口配置表，导出 URL/参数。
2. 导入 Burp Intruder/Repeater 批量请求，筛选 200 响应中的用户/角色管理接口。
3. 构造新增用户请求，设置管理员角色/权限字段，提交。
4. 用新账号登录后台验证管理员权限。

## PoC

```http
POST /user/addUI.shtml HTTP/1.1
Host: target
Cookie: JSESSIONID=<普通会话>
Content-Type: application/x-www-form-urlencoded

<按接口参数填写用户名/密码/角色>

POST /role/addUI.shtml HTTP/1.1
...
```

## 变体与关联

- 与 [[web-generic-auth-swagger-unauth-user-management]] 同类（用户管理接口无鉴权），本卡的区别是接口清单来源为 SQLi 拖库的接口配置表。
- 实际请求参数原文未完整展示，confidence medium。

## 检测与防御

- 所有用户/角色管理接口做服务端角色校验；接口配置表不落敏感 URL 或加密存储；最小权限。
