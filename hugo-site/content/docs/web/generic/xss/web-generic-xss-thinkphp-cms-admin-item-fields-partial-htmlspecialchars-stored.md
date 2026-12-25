---
id: web-generic-xss-thinkphp-cms-admin-item-fields-partial-htmlspecialchars-stored
title: ThinkPHP5 CMS 后台发布内容仅 content 字段 htmlspecialchars：title/tags/description/keywords 直存库，前端文章页/单页/友链原样输出致存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: thinkphp-cms-admin-item-multi-field-partial-filter-stored-xss
tags:
- xss
- stored-xss
- thinkphp
- cms
- code-audit
- htmlspecialchars
- admin
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1219
  verified_at: '2026-12-14T05:42:56+08:00'
  notes: 已对照原文与全部8张截图核对：itemAdd仅content经htmlspecialchars，title/tags/description/keywords直存库，前台文章页/单页/友链原样输出；原文未标版本，未设affected_versions正确；查重无同链卡
url: /docs/web/generic/xss/web-generic-xss-thinkphp-cms-admin-item-fields-partial-htmlspecialchars-stored/
draft: false
kb_aliases:
- 后台存储型 XSS
- CMS 字段过滤不一致存储型 XSS
- ThinkPHP5 内容发布存储型 XSS
- 标题字段直接触发 XSS
---

## 一句话结论

ThinkPHP5 系 CMS 的后台内容发布接口中，同一 `insert` 逻辑里只有 `content` 字段经 `htmlspecialchars` 过滤（且写入独立内容表），而 `title`、`tags`、`description`、`keywords` 等字段未做任何编码直接入库；前台文章页、自定义单页、友情链接等模板又原样输出这些字段，导致后台录入的 `<script>` 载荷在公开前台页面执行，形成存储型 XSS。

## 原理

- 数据流：`POST /index.php?s=/article/ApiAdminArticle/itemAdd` → `$this->request->post()` 取全部 POST 参数（过滤器参数为空，`input()` 的 `array_walk_recursive` 不施加任何过滤）→ 模型 `Articles::itemAdd($data,$fieldList)` → `db(...)->insertGetId([... 'title'=>$paramData['title'], 'description'=>..., 'keywords'=>...])` 原样入库；仅 `content` 在写 `itemContent` 表时经过 `htmlspecialchars($content)`。
- 为什么成立：XSS 防御依赖输出编码，而这里入库未编码、前端模板（ThinkPHP 默认模板引擎对普通变量输出不做 HTML 实体转义）也原样 echo，两个环节都没有编码，浏览器把库里的 `<script>` 当标签解析执行。
- 同一插入逻辑内"部分字段过滤、部分字段不过滤"是审计切入点：看到 `htmlspecialchars` 只包裹了 `content`，就应检查同一条 INSERT 里其余字段（title/tags/description/keywords）以及后续模板是否转义。
- 不同字段的输出上下文不同：`title` 通常直接落在 HTML 文本/标题处，`<script>` 即可触发；`description`、`keywords` 常被输出进 `<meta name="description" content="...">` 等属性或标签内部，需要先闭合已有标签/属性再注入；`content` 因已 `htmlspecialchars` 不能触发。
- 同类入口可复用同一手法：功能→单个页面（可自定义路由，标题直接触发）、友情链接（名称/网址/描述三字段均可直接触发，名称输出到前台首页）。
- 对照面：该 CMS 的 UGC 投稿版本在相同 `itemAdd` 里对 title/content/cid/tags/img_url/description/keywords 全部调用 `Htmlp::htmlp()`（HTMLPurifier），所以面向普通用户的投稿入口不可注入——漏洞只存在于后台发布路径。

## 触发条件

- 目标为 ThinkPHP5 系 CMS，后台具备内容发布/单页/友情链接管理功能；
- 攻击者拥有后台内容管理权限（或借助 CSRF/弱口令/其他漏洞进入后台）；
- 前台存在渲染这些字段的页面（文章详情、自定义单页路由、首页友链），且模板未对输出做 `htmlspecialchars`/转义；
- `content` 字段因服务端已实体化，不能作为注入点。

## 利用步骤

1. 登录后台，进入 内容→全部内容→添加，在标题填入 `<script>alert(1)</script>`（标签字段同样可直接触发），提交保存。
2. 访问前台对应文章页（如 `/index.php?s=/html/21.html`），脚本执行弹出 alert。
3. 描述、关键词字段需按输出上下文闭合后注入（如输出在 meta 属性内时用 `"><script>...</script>`，原文未给出具体闭合载荷，需按实际模板调整）；内容字段已过滤，放弃。
4. 同法在 功能→单个页面 提交标题（前台自定义路由如 `/index.php?s=/test.html` 触发），在 友情链接 用名称字段注入（前台首页触发）。
5. 将 alert 换成窃取 Cookie/发起后台操作的载荷，即可对访问前台的用户或同后台的其他管理员实施攻击。

## PoC

```http
POST /index.php?s=/article/ApiAdminArticle/itemAdd HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

title=<script>alert(1)</script>&cid=1&content=test&tags=test&description=test&keywords=test
```

保存后访问前台文章页 `/index.php?s=/html/21.html` 触发；单页入口为后台"功能→单个页面"（标题字段），友链入口为后台"功能→友情链接"（名称/网址/描述字段），均在公开前台页面弹窗。

## 变体与关联

- 单页与友链入口只是不同的后台表单，本质相同：后台字段未过滤入库 + 前台模板原样输出；审计时应把同一 CMS 内所有"后台表单 → 数据库 → 前台模板"链路批量核对。
- 若描述/关键词输出在属性内，需做属性闭合（`"` 或 `'`），与直接落在文本节点的标题字段载荷不同。
- 后台存储型 XSS 的放大路径：低权限编辑账号注入 → 超级管理员浏览后台/前台触发 → 窃取会话或借管理员身份操作；同类思路见 [[web-generic-xss-spring-rbac-user-dept-name-stored]]、[[web-generic-xss-h3blog-username-xff-log-stored-xss]]。
- 同一 CMS 的 UGC 投稿入口因 HTMLPurifier 全字段过滤不可注入，说明修复只需把后台路径同样接入统一过滤/输出编码。

## 检测与防御

- 修复：所有入库字段统一走 HTMLPurifier/白名单过滤，或在模板输出处统一 `htmlspecialchars`（ThinkPHP 可用 `{$var|htmlspecialchars}`）；不要只过滤富文本内容字段。
- 审计/检测：搜索后台控制器中 `request->post()` 直传模型 insert 的字段，对比同一 INSERT 内各字段的过滤差异；检查前台模板对 title/description/keywords/友链名称的输出是否转义。
- 防御：后台表单同样按不可信输入处理；对后台账号启用最小权限与二次认证，降低后台 XSS 的会话劫持收益。
