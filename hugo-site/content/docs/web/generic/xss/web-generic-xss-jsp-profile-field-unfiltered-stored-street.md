---
id: web-generic-xss-jsp-profile-field-unfiltered-stored-street
title: JSP 商城个人资料字段（customer.street 收货地址）服务端无任何 XSS 过滤：edit_SysUser.jsp / SysUserAction.save 原样入库，前台个人资料页与后台页面直接输出触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: stored-xss-jsp-profile-address-field-no-filter
tags:
- xss
- stored-xss
- jsp
- struts2
- profile-field
- code-audit
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:45:24+08:00'
  notes: 已对照原文及截图（edit_SysUser.jsp/SysUserAction.edit/save 无过滤、前台个人资料页 customer.street 的 input value 直接输出 script 并弹窗、后台和前台均触发）核对；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/web/generic/xss/web-generic-xss-jsp-profile-field-unfiltered-stored-street/
draft: false
kb_aliases:
- 个人资料字段存储型 XSS
- customer.street XSS
- edit_SysUser.jsp 存储型 XSS
- SysUserAction.save 未过滤
- 收货地址存储型 XSS
- 商城前台后台存储型 XSS
---

## 一句话结论

某商城系统通篇未对 XSS 做过滤：修改个人信息的 `edit_SysUser.jsp` 对应 `SysUserAction.save()`，直接把提交的用户字段（如 `customer.street` 收货地址）更新入库，前端与后台渲染时也未做 HTML 转义；在个人资料/收货地址字段写入 `<script>alert('XSS')</script>` 保存后，刷新个人资料页（前台）及后台查看该用户资料时均会执行脚本。

## 原理

- **源码证据**：`SysUserAction.edit()` 从 `edit_SysUser.jsp` 回填登录用户信息；`save()` 把 `this.sysUser` 交给 `sysUserService.insert/update` 入库。原文在文件中未看到任何过滤函数。
- **输出侧未转义**：个人资料页把字段值原样拼进 HTML（截图 Elements 面板可见 `input name="customer.street" type="text" ... value="<script>alert('XSS')</script>"`），`<script>` 被浏览器解析执行，弹窗 `XSS`。
- **为什么是存储型**：载荷随资料更新持久化到数据库，凡是渲染该字段的页面（前台个人资料页、后台用户信息页）都会重复触发；原文测试结果为"后台和前台"均触发。
- **面**：原文称系统"通篇没有过滤 XSS 的脚本"，可在商品收货地址、商品展示等写入点同样尝试，`edit_SysUser.jsp` 只是其中一个示例。
- **上下文**：截图显示的是前台个人资料页的 `customer.street` 输入框所在区域（`person_content`/`person06`），属于普通用户可自助修改的收货地址类字段。

## 触发条件

- 存在用户可修改、入库的个人资料字段（本例 `customer.street`），服务端未做 HTML 编码/过滤；
- 显示该字段的前台/后台页面未做输出转义；
- 提交者能写入字段并让页面（本人页或管理员后台页）渲染该值；若只有本人可见则偏自助型，后台用户管理展示时才会在管理员会话执行。

## 利用步骤

1. 登录普通用户，进入个人资料编辑页（`edit_SysUser.jsp` 对应表单）。
2. 在收货地址/街道字段（`customer.street`）填入 `<script>alert('XSS')</script>`，提交保存（`SysUserAction.save()`）。
3. 刷新个人资料页即可看到弹窗（截图 Elements 中可见该值出现在 input 的 value 中）。
4. 管理员在后台用户管理/资料页查看该用户时同样触发。
5. 实战将 `alert` 换为窃取 Cookie/Session 或代发请求的载荷；原文提示商品收货地址、商品展示等其它字段也可尝试。

## PoC

```text
POST /sysUser!save.do
Content-Type: application/x-www-form-urlencoded

sysUser.id=<uid>&sysUser.street=<script>alert('XSS')</script>
```

（原文截图中字段名为 `customer.street`、表单所在页面为 `edit_SysUser.jsp`，具体 action/参数前缀原文未完整给出；载荷为 `<script>alert('XSS')</script>`。）

## 变体与关联

- 变体：属性上下文内可用 `"><script>...` 闭合引号；其它用户可控字段（商品收货地址、商品展示）同理；后台列表/详情渲染时在管理员会话中触发。
- 关联：[[cookieshop-user-profile-stored-xss-admin-list]]（注册资料字段入库后后台列表直接渲染）；[[web-generic-xss-profile-biography-textarea-breakout-stored]]（个人资料字段存储型 XSS）。
- 边界：若输出做了 HTML 实体编码（JSTL `<c:out>`/`fn:escapeXml`）、有全局 XSS 过滤器或 CSP，简单 `<script>` 不生效，需要按上下文换用事件/编码绕过。

## 检测与防御

- 检测：资料更新请求参数中出现 `<script`、`onerror=`、`javascript:` 等特征；个人资料/后台页面响应里出现未实体编码的用户字段；后台用户管理页出现从用户资料回显的 script 标签告警。
- 防御：输出侧按上下文统一做 HTML 实体编码（JSTL `c:out`、ESAPI），属性值加引号；富文本用成熟 sanitizer 白名单；加 CSP；后台展示用户数据时同样转义。
