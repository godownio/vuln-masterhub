---
id: tools-burp-compare-site-maps-two-account-authz-diff
title: Burp Compare Site Maps 双账号越权排查：高权/低权账号分别浏览录制站点地图后对比差异，定位权限控制缺失的页面
type: scenario
domain: tools
path: tools/burp
technique: burp-compare-site-maps-two-account-authz-diff
tags:
- burp
- burp-pro
- authz
- idor
- bfla
- sitemap
- compare
- pentest
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:17:05+08:00'
  notes: 已对照原文 0x03-8.1 节核对：注册两个不同权限用户、高权用户浏览整个应用→退出→登录低权用户→用 Burp Compare Site Maps 测试哪些页面权限控制没做好，与卡片一致；卡内其余步骤（Repeater 低权 Cookie 重放确认等）为合理的常规补充；保留判定：属可迁移的越权排查方法论（双角色可达性快照差集），非纯按钮教程，且与既有 tools/burp 同族卡（tools-burp-autorize-low-priv-cookie-idor-compare 自动重放对比、tools-burp-auth-analyzer）有先例，保留；dedup 除自身外唯一 related 为 Autorize（0.9085，自动重放三列对比），机制不同，dedup_review 成立；原文为方法论无版本区间，未设 affected_versions；无 PoC 已在卡中注明；未本地复现。
url: /docs/tools/burp/tools-burp-compare-site-maps-two-account-authz-diff/
draft: false
kb_aliases:
- Compare Site Maps
- Burp 站点地图对比
- 双账号站点地图差集
- 高权低权 sitemap 对比
- 越权页面排查
- 权限控制缺失页面定位
---

## 一句话结论

排查越权时注册两个权限不同的账号：先用高权限账号把整个 Web 应用完整浏览一遍让 Burp 记录站点地图，退出高权、登录低权账号再浏览一遍（并对已知高权 URL 直接访问），然后用 Burp 的 Compare Site Maps 对比两份站点地图，找出低权账号仍能正常访问的高权功能页面/接口（或同一 URL 在两份地图中的响应差异），作为权限控制没做好的可疑点，再用 Repeater 以低权 Cookie 重放确认。

## 原理

- **越权判定的本质是比较「同一资源在不同身份下的可达性」**：垂直越权（功能级访问控制缺失，低权能做高权的事）与水平越权（IDOR，能访问他人对象）都表现为服务端只做了登录认证、没对当前身份做授权校验。
- **站点地图记录了浏览期间的全部请求/响应**：Burp 的 Site map 汇总经代理的每个 URL、参数、状态码与响应长度；用两种身份各录制一份，就得到两个"角色可达性快照"。
- **差集为什么能暴露问题**：对设计上仅高权可见的页面/接口（后台管理、用户管理、导出、配置等），如果低权账号直接访问仍返回正常响应（200 且内容非空），说明该端点缺授权校验；若高权 200、低权 302/403，则说明做了校验。高权地图同时提供了一份完整的端点清单，可据此把高权 URL 逐个换成低权 Cookie 重放。
- **为什么手工浏览**：页面型后台的越权入口常藏在菜单/按钮背后的 URL 里，低权界面可能不显示入口，但按高权地图里的 URL 直接请求时，Burp 会把低权的响应记进地图，对比时差异自然暴露；单页应用的请求是异步 AJAX，自动爬虫往往抓不全，手工浏览更可靠。

## 触发条件

- 有授权测试；应用可注册/获得两个不同权限等级的账号（如普通用户 vs 管理员、普通员工 vs 后台管理员）。
- 使用 Burp Suite Professional（Compare Site Maps 属 Burp Pro 的站点地图对比功能）；浏览器代理已指向 Burp 并信任其 CA 证书。
- 应用以页面/URL 划分权限（后台、各功能菜单），响应状态码/内容能反映授权结果。

## 利用步骤

1. 新建 Burp 项目（或清空 Site map / HTTP history），避免历史噪声。
2. 浏览器配置代理 127.0.0.1:8080（如 Firefox 用 FoxyProxy，仅影响 Firefox 不影响全局），信任 Burp 的 SSL 证书（访问 http://burp 下载导入）；登录**高权限**账号。
3. 人工完整浏览应用：每个菜单、表单、按钮、分页、导出等入口都点一遍，让 Site map 记录全部请求（原文建议 Mapping 阶段就装好 User Agent Switcher、Wappalyzer、FoxyProxy 等插件）。
4. 保存高权站点地图（Burp Pro 可保存 site map 供对比）。
5. 注销并登录**低权限**账号，同样完整浏览；对高权地图里的管理类 URL 也直接访问一遍，记录低权响应。
6. 用 Compare Site Maps 对比两份站点地图：重点看低权地图中仍返回正常内容的敏感页面/接口，以及同一 URL 在高权/低权地图中的状态码与长度差异。
7. 对可疑端点用 Burp Repeater 携带低权 Cookie 重放验证，确认越权后记录（对删除/支付等有副作用接口用只读参数或无害数据验证）。
8. 需要自动化时，可改用浏览时自动以低权 Cookie 重放的插件（Autorize 等）。

## PoC

无代码 PoC（Burp GUI 流程）；原文为方法论提示，未给出具体目标与命中示例。

```text
高权账号完整浏览            → Site map A（含 /admin/user/list 等管理端点）
注销 → 低权账号浏览/直访这些 URL → Site map B
Compare Site Maps(A, B)
  → B 中 /admin/user/list 仍 200 且内容非空 = 权限控制缺失嫌疑
Repeater + 低权 Cookie 重放确认
```

## 变体与关联

- 自动化变体：[[tools-burp-autorize-low-priv-cookie-idor-compare]]（以高权账号浏览时，插件自动把每条请求换成低权 Cookie 重放并按状态码/长度对比）；[[tools-burp-auth-analyzer-plus-cross-site-authz]]（Auth Analyzer 魔改支持跨站越权检测）。
- 多会话矩阵变体：[[web-generic-auth-multi-session-matrix-leakscore]]。
- 差异点：Compare Site Maps 是「两个角色各录一份地图再对比」的手工差集，靠 Burp Pro 内置功能；Autorize 是「一边浏览一边自动替换凭据重放」。
- 边界：低权访问时若被统一跳到登录/403，两份地图可能看不到内容差异，需结合高权 URL 清单手工 Repeater；对 JSON API 应用要逐条重放接口请求。

## 检测与防御

- 服务端对每个请求做对象级/功能级授权判定（默认拒绝，按角色+资源归属校验），不能只靠前端隐藏菜单。
- 管理与敏感端点加服务端角色检查，越权访问写审计日志。
- 测试侧：把「双账号站点地图对比」作为每次渗透的固定检查项。
