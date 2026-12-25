---
id: web-generic-xss-filter-include-url-scope-bypass
title: XSS 过滤器按 includes 白名单决定是否过滤：配置只含 */search.do 时其余页面全部绕过，任意功能点存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: xss-filter-include-url-scope-bypass
tags:
- xss
- filter
- waf-bypass
- stored-xss
- java
- springboot
- cms
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1182
  verified_at: '2026-12-13T19:18:14+08:00'
  notes: 已对照原文核对：XssFilter 的 if(!handleIncludeURL) 放行语义、includes 来自 webconfig 仅含 */search.do、匹配 search.do 返回 true 其余 false、非 search.do 页面修改标题可存储型 XSS，正文表述与原文一致。原文该节截图均为远程外链未随文下载，卡片按正文描述提炼并已标注无法核对最终弹窗，confidence medium 合理。
url: /docs/web/generic/xss/web-generic-xss-filter-include-url-scope-bypass/
draft: false
kb_aliases:
- XSS 过滤器路径范围绕过
- handleIncludeURL 绕过
- includes 只配置 search.do
- XssFilter 白名单覆盖不足
- 过滤器只拦搜索页
- 存储型 XSS 绕过滤器
---

## 一句话结论

应用自写的 XSS 过滤器把“是否过滤”做成基于 includes 列表的正向判断——`handleIncludeURL` 只对配置中列出的 URL 返回 true，过滤器逻辑又设计成 `!handleIncludeURL(...)` 时才放行；当 includes 只配置了 `*/search.do` 时，除搜索页外所有页面/功能（如编辑标题）都不经过 XSS 清洗，直接形成存储型 XSS。

## 原理

- **过滤器结构**：代码为 `if (!this.handleIncludeURL(req, resp)) { chain.doFilter(req, resp); }`——`handleIncludeURL` 返回 false 时直接进入下一个 Filter（跳过 XSS 处理），返回 true 时才执行清洗逻辑。即 includes 列表语义是“需要过滤的 URL 白名单”，而不是“例外放行名单”。
- **includes 来源**：列表来自 `webconfig` 配置，实际只添加了 `*/search.do`。`handleIncludeURL` 判断请求路径是否匹配 includes：匹配 `search.do` 返回 true（走过滤），其余路径返回 false（完全不过滤）。
- **为什么是安全缺陷**：安全控制本应默认过滤全部 HTML 输出/输入，仅对静态资源等做例外；这里方向相反——管理员必须穷举所有需要保护的路由，新增/遗漏的功能点默认处于无保护状态。开发者显然只把搜索页当“会回显用户输入”的页面，忽略了后台编辑标题等写库再展示的存储型入口。
- **利用**：在未被 includes 覆盖的功能（如修改分类/文章标题）提交 XSS 载荷，数据入库后由其他页面渲染时浏览器执行；过滤器完全不参与该请求。
- **审计要点**：遇到自定义 XssFilter，先看它决定“是否处理”的条件是黑名单（excludes）还是 includes 白名单，以及白名单是否有通配/前缀匹配缺陷；再枚举所有可写字段与回显页面。

## 触发条件

- 应用使用自写 XSS 过滤器，过滤范围由 includes（或等价白名单）配置决定，且配置只覆盖部分 URL。
- 目标功能（写标题、备注、名称等）不在 includes 覆盖范围内，且其值会在后台/前台页面未转义渲染。
- 攻击者能访问该功能（前台或后台账号）。

## 利用步骤

1. 审计 `XssFilter`：确认应走过滤时 `handleIncludeURL` 的返回值语义，以及 includes 的实际配置（如 `*/search.do`）。
2. 列出 includes 未覆盖的可写字段与渲染页面；优先选后台展示、他人可见的字段（分类名、文章标题、用户昵称）。
3. 在对应编辑请求中提交存储型载荷（如 `<script>alert(1)</script>` 或 `<img src=x onerror=...>`）。
4. 访问会渲染该字段的页面，确认脚本执行；若页面有其他转义，再按上下文改闭合方式。
5. 评估影响：后台存储型 XSS 可结合管理员访问，窃取会话/触发后台操作（CSRF）。

## PoC

```http
POST /ms/cms/category/update.do HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded

categoryTitle=<script>alert(document.domain)</script>&id=1
```

之后访问展示分类标题的页面触发；搜索页 `*/search.do` 因在 includes 中会被过滤，其他页面不经过 XSS 过滤器。原文通过修改标题在非 search.do 页面完成注入（文章截图托管于外链，未能本地核对最终弹窗）。

## 变体与关联

- 变体：过滤器用 excludes 黑名单时，找未列出的路径；includes 用简单后缀 `*.do`/前缀匹配时，用 `/search.dox`、`/x/search.do/..;/`、编码斜杠等差异绕过匹配。
- 变体：过滤器只处理 GET/POST 某一种、只过滤参数不过滤 Header/Cookie/JSON body，同样是范围缺口。
- 关联：[web-generic-xss-filter-bypass-encoding-obfuscation]（存在过滤但内容可绕）、[web-generic-xss-xsswrapper-businessexception-content-reflect]（框架包装导致过滤器未覆盖），本卡是“过滤范围本身没覆盖到该路由”。
- 审计关联：与认证过滤器“只保护某前缀路径”的缺陷同构（默认放行 vs 默认拒绝）。

## 检测与防御

- 修复：安全过滤器改为默认全量处理，includes 仅用于排除静态资源等确定安全路径；或直接去掉自写 XSS 过滤器，改用输出编码（模板自动转义）+ CSP。
- 审计：所有自写 Filter/Servlet 的 URL 范围判断必须核对“未匹配时的默认行为”；用 canary 载荷遍历全部路由与字段。
- 检测：非 search.do 路径出现尖括号/事件属性载荷；新增功能上线时按“未覆盖路径”清单做 XSS 回归。
