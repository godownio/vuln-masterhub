---
id: web-generic-csrf-wordpress-comment-csrf-rel-nofollow-attribute-concat-xss
title: WordPress 评论 CSRF（无 nonce + kses 降级）配合 wp_rel_nofollow_callback 属性重拼接：未认证诱导管理员创建存储型 XSS 评论
type: scenario
domain: web
path: web/generic/csrf
technique: wordpress-comment-csrf-kses-rel-nofollow-attribute-concat-xss
tags:
- web
- csrf
- xss
- stored-xss
- wordpress
- comment
- kses
- attribute-injection
- cve-2019-9787
cve:
- CVE-2019-9787
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1243
  verified_at: '2026-12-14T10:52:38+08:00'
  notes: 已对照原文核对：CVE-2019-9787 的 CSRF+kses 降级+wp_rel_nofollow_callback 双引号重拼链与图02/03/04 代码一致；原文未给受影响版本区间，未设 versions；PoC 为按原文描述构造，未实测。
url: /docs/web/generic/csrf/web-generic-csrf-wordpress-comment-csrf-rel-nofollow-attribute-concat-xss/
draft: false
kb_aliases:
- CVE-2019-9787
- WordPress 评论 CSRF 存储型 XSS
- wp_rel_nofollow_callback 属性注入
- rel 属性重拼接 XSS
- 评论 kses 降级
---

## 一句话结论

WordPress 评论提交没有 CSRF 校验，且具有 `unfiltered_html` 能力的管理员在 nonce 缺失/无效时评论只降级用 `wp_filter_post_kses()` 过滤（该函数允许 `rel` 属性）；而评论渲染时 `wp_rel_nofollow_callback()` 把 `<a>` 属性解析成数组后统一用双引号重新拼接、不做转义——两处缺陷组合，攻击者诱导已登录管理员访问恶意页面即可跨站创建携带 `onmouseover` 等属性的评论，形成未认证 CSRF 到管理员存储型 XSS，并可进一步借后台主题/插件编辑器升级为 RCE。

## 原理

- 评论功能可拆成组件链：XSS 过滤组件（`wp_filter_kses`）→ SEO 优化组件（`wp_rel_nofollow_callback`）→ 数据库 → 主题渲染。上游过滤后，任何下游"取出评论字符串再修改/重拼接"的组件都可能破坏过滤时的安全假设，这是本链的审计切入点。
- 属性重拼接缺陷（`wp-includes/formatting.php` 的 `wp_rel_nofollow_callback`）：先用 `shortcode_parse_atts($matches[1])` 把 `<a>` 标签的属性串解析为 `name => value` 数组（3004 行）；随后 `foreach ($atts as $name => $value) { $text .= $name . '="' . $value . '"'; }`（3017-3018 行）把每个属性统一用双引号包裹重拼，且不对 `$value` 做转义。
- 解析阶段属性值可以用单引号包裹，因此值内部可以合法携带双引号；重拼阶段却改用双引号包裹。值中的双引号会提前闭合属性，其后的内容被浏览器解析为新的属性——实现任意 HTML 属性注入。例如 `title='XSS" onmouseover=evilCode() id="'` 经重拼后变成 `title="XSS" onmouseover=evilCode() id=""`。
- 该缺陷的触发前提：只有属性数组里存在 `rel`（`if (!empty($atts['rel']))`，3013 行）才会进入上述处理分支。普通评论经 `wp_filter_kses()` 过滤会删除 `rel`，所以单看这个缺陷不可达——这正是它长期未被报出的原因。
- CSRF 与 kses 降级（`wp-includes/comment.php` 3239-3247 行）：评论表单历史上没有 CSRF 保护（为不破坏 trackback/pingback）。管理员提交评论时若带有效 nonce（`wp_unfiltered_html_comment`）则不清理直接入库；nonce 无效或缺失时，`current_user_can('unfiltered_html')` 分支内用 `wp_filter_post_kses()` 清理（3242 行），非管理员则用 `wp_filter_kses()`。`wp_filter_post_kses()` 比 `wp_filter_kses()` 宽松得多，且允许 `rel` 属性——攻击者用 CSRF 提交（拿不到有效 nonce）恰好落在这个分支，`rel` 得以保留，从而激活上游的属性重拼接缺陷。
- 自动执行放大：展示新评论的页面没有 `X-Frame-Options` 头，攻击者可以把评论页面嵌入隐藏 iframe，管理员打开攻击者站点时评论被渲染、事件属性被浏览器执行，无需额外点击（原文示例用 `onmouseover`，也可换用能自动触发的事件变体）。
- 拿到管理员上下文的 JS 后，可利用后台插件安装、主题/插件文件编辑器写入 PHP（若未禁用），或叠加其他 RCE 漏洞获得服务器权限。

## 触发条件

- 目标 WordPress 启用评论功能（默认启用），且运行在存在该缺陷的版本行为下（评论提交不校验 CSRF/Origin，nonce 失效时降级过滤而非拒绝）。
- 受害者是已登录、具有 `unfiltered_html` 能力的管理员（或编辑者）账号；攻击者能让其访问自己控制的页面（在博客评论中留外链诱导审核点击，或任意社工）。
- 评论展示页无 `X-Frame-Options`/`frame-ancestors` 限制时可在 iframe 中自动触发；否则需要受害者悬停等交互。
- 目标未禁用评论、未部署严格 CSP（禁止 inline 事件处理器）。

## 利用步骤

1. 在目标博客文章下留一条"指向攻击者站点"的无害评论（如"很喜欢你的文章，我转载到了 http://attacker/"），管理员审核/查看该评论时必然处于登录状态。
2. 管理员点击链接打开攻击者页面，页面自动跨站提交表单到 `/wp-comments-post.php`（不携带有效 nonce）。
3. 评论内容包含精心构造的锚点：`title` 用单引号包裹并在值内嵌入双引号，同时带 `rel` 属性使 SEO 优化组件进入处理分支，例如 `<a title='XSS" onmouseover=alert(1) id="' rel="nofollow">x</a>`。
4. 服务端因 nonce 缺失走 `wp_filter_post_kses()` 分支，`rel` 与单引号 `title` 原样入库；评论渲染时 `wp_rel_nofollow_callback()` 用双引号重拼属性，`title` 被提前闭合，`onmouseover` 成为新属性写入最终 HTML。
5. 攻击者页面用隐藏 iframe 加载评论所在页面（无 `X-Frame-Options`），事件属性随渲染生效；或等管理员在后台审核评论时触发。
6. XSS 在管理员会话中执行后，调用后台功能安装/编辑插件主题写 PHP，或结合其他 RCE 链拿到代码执行。

## PoC

攻击者页面（自动向目标评论接口提交带 `rel` 的锚点评论，依据原文描述构造，未本地复现）：

```html
<form action="https://target/wp-comments-post.php" method="POST" id="f">
  <input name="comment_post_ID" value="1">
  <input name="author" value="guest">
  <input name="email" value="guest@example.com">
  <input name="url" value="">
  <textarea name="comment"><a title='XSS" onmouseover=alert(1) id="' rel="nofollow">x</a></textarea>
</form>
<iframe src="https://target/?p=1" style="width:0;height:0;border:0"></iframe>
<script>document.getElementById('f').submit()</script>
```

期望结果：评论入库内容保持单引号 `title` 原文；渲染时被重拼为 `title="XSS" onmouseover=alert(1) id=""`，浏览器把 `onmouseover` 当作独立事件属性执行。

## 变体与关联

- 缺陷模式泛化：任何"解析属性 → 重组字符串"的 sanitizer 在解析与重拼两个阶段使用不同引号风格且不转义，都可产生属性注入（如其他 CMS 的 link rel 处理、编辑器属性重写、模板后处理回调）。
- WordPress 内同族点：`wp_rel_nofollow` 及后续 `wp_targeted_link_rel` 系列对 `<a>` 属性的正则捕获与重写逻辑，应逐一检查引号处理。
- CSRF 半段可独立复用：评论提交无 CSRF 校验还能以管理员身份创建含更丰富标签/属性的评论（`wp_filter_post_kses` 放行面比普通评论大），与短代码、富文本、oEmbed 等其他渲染缺陷组合。
- 自动触发依赖缺 `X-Frame-Options`，属点击劫持类条件；有 CSP 时需改用无需交互的事件或寻找 CSP 允许的 gadget。
- 管理员 XSS 升级 RCE 的路径：后台插件安装/主题编辑器写 PHP；原文还提及贡献者→RCE 提权链（CVE-2018-20152）作为另一条入口，仅给链接未展开。

## 检测与防御

- 评论提交校验 Origin/Referer 或加入 CSRF token；nonce 无效时直接拒绝请求，而不是降级为更宽松的过滤分支。
- `wp_rel_nofollow_callback` 重拼属性时用 `esc_attr()` 转义值，或保留原始引号风格、用 HTML 解析器而不是字符串拼接重写标签。
- 响应头增加 `X-Frame-Options: DENY` 或 `Content-Security-Policy: frame-ancestors 'self'`，阻断 iframe 自动触发。
- 单站点可 `define('DISALLOW_UNFILTERED_HTML', true)` 收缩 `unfiltered_html` 面；`DISALLOW_FILE_EDIT` 禁用后台编辑器，降低 XSS→RCE。
- 检测思路：审计 `comment.php` 中 nonce 校验与 kses 分支逻辑、搜索 `wp_rel_nofollow_callback` 的属性重拼代码；日志关注来自外部 Referer 的 `/wp-comments-post.php` 提交与评论内容中的异常属性引号。
