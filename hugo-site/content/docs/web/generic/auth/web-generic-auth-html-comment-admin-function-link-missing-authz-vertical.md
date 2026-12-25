---
id: web-generic-auth-html-comment-admin-function-link-missing-authz-vertical
title: 普通用户查看网页源码：HTML 注释里残留管理员功能链接，服务端未鉴权，普通用户可直接访问造成垂直越权
type: scenario
domain: web
path: web/generic/auth
technique: html-comment-admin-link-missing-authz-vertical-priv
tags:
- web
- auth
- vertical-privilege-escalation
- information-disclosure
- html-comment
- missing-authz
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1526
  verified_at: '2026-12-22T11:19:15+08:00'
  notes: 已对照原文文字核对：普通用户登录后查看网页源码，HTML 注释残留管理员功能链接，普通用户会话直接访问且服务端未做权限校验，构成垂直越权，与原文一致；原文未给具体链接，卡内已注明无 PoC；25 张外链图未下载，卡未依赖图内独有细节。未验证点：未复跑。
url: /docs/web/generic/auth/web-generic-auth-html-comment-admin-function-link-missing-authz-vertical/
draft: false
kb_aliases:
- HTML 注释 管理员链接
- 源码注释 越权
- 注释泄露管理功能
- 垂直越权 注释
- 页面注释 后台链接
---

## 一句话结论

以普通用户登录后查看页面源代码，HTML 注释里残留了一批「管理员功能」的链接（开发时隐藏入口的注释未删），直接以普通用户会话访问这些链接，服务端没有做权限校验，普通用户即可使用管理员功能，构成垂直越权。

## 原理

- **注释泄露隐藏入口**：开发者常用 HTML 注释临时屏蔽某些链接/按钮（如 `<!-- <a href="/admin/xxx">管理</a> -->`），注释不会渲染但随页面源码下发到浏览器，任何人查看源码即可看到。
- **隐藏 ≠ 鉴权**：页面不显示入口只是「前端隐藏」，服务端对应功能若只依赖入口不可见而没做角色校验，知道 URL 的人就能直接调用。
- **垂直越权**：普通用户用自己已登录的会话访问这些管理员链接，服务端按「已登录」放行，返回管理功能页面/操作结果，权限从普通用户提升到管理员能力。
- **为什么值得做**：查看页面源码/注释是零成本的测试动作，常能发现未公开的管理接口；结合「直接访问看是否鉴权」即可验证越权。

## 触发条件

- 存在多角色（普通用户/管理员）的 Web 系统；
- 页面源码（HTML 注释、隐藏表单、被注释掉的链接）残留管理功能入口；
- 服务端对这些功能只校验登录状态、不校验角色。

## 利用步骤

1. 以普通用户登录系统，查看各页面源代码，搜索注释中的链接、路径（`<!-- ... -->`、隐藏 `href`/`action`）。
2. 整理出形似管理员功能的 URL（如用户管理、配置、删除等）。
3. 保持普通用户的登录会话，直接请求这些 URL/接口，观察是否返回管理功能页面或操作成功。
4. 若成功，记录为垂直越权并评估可造成的实际影响（增删用户、改配置等）。

## PoC

无 PoC（原文仅文字描述，未给出具体页面与链接；实际操作即「查看源码 → 提取注释中的管理员链接 → 普通用户会话直接访问」）。

## 变体与关联

- 关联：[[web-generic-auth-frontend-js-key-param-userinfo-unauth]]（前端 JS 中路由/参数泄露 → 未鉴权访问）；[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]（JS 提取接口 → 未授权导出）；[[web-generic-auth-debug-config-credential-leak-hidden-resource-transition]]（隐藏资源/配置泄露）。
- 变体：隐藏入口也可能出现在 JS 注释、HTML 隐藏域、robots.txt、sitemap、前端路由表中；验证方式相同——直接访问看是否鉴权。
- 边界：服务端若对接口做角色校验（RBAC），知道 URL 也进不去；此时需要配合其他漏洞（如参数篡改、IDOR）。

## 检测与防御

- 发布前清理注释中的内部链接与调试信息；前端隐藏不能替代服务端鉴权，所有管理员功能必须在服务端校验角色。
- 检测：普通用户访问管理员 URL 的 4xx/2xx 日志；对敏感接口的越权访问告警。
