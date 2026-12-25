---
id: web-generic-xss-wordpress-comment-shortcode-escape-sequence-javascript-href
title: 'WordPress 评论属性 shortcode_parse_atts 解码 C 风格转义：\x3a 还原成冒号，管理员重存评论后 javascript: 链接生效'
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-comment-shortcode-parse-atts-c-escape-javascript-href
tags:
- web
- xss
- stored-xss
- wordpress
- comment
- shortcode
- escape-sequence
- javascript-scheme
- kses
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:39:29+08:00'
  notes: 已对照原文与图04核对：changeset 45990 将 wp_rel_nofollow_callback 的 shortcode_parse_atts 属性解析改为 wp_kses_hair，攻击者评论 href=javascript\x3aalert(1); 经 kses 放行、回调补 rel、管理员后台重存评论时解码 \x3a 为冒号，流程与原文三步一致。原文只写 5.2.3 修复，未明确受影响区间，未设 affected_versions。未验证点：未在 WordPress 实例复现。
url: /docs/web/generic/xss/web-generic-xss-wordpress-comment-shortcode-escape-sequence-javascript-href/
draft: false
kb_aliases:
- shortcode_parse_atts 转义解码
- \x3a javascript 绕过
- wp_rel_nofollow_callback 重拼接
- 评论重存 XSS
- C 风格转义序列 XSS
- rel nofollow 属性回写
---

## 一句话结论

WordPress 评论保存时 `wp_rel_nofollow_callback` 会给链接补 `rel="nofollow"`，其属性解析改用 `shortcode_parse_atts`——短代码解析器支持 C 风格转义序列（如 `\x3a` 还原为 `:`）；攻击者提交含 `href="javascript\x3aalert(1);"` 的评论（无字面冒号，kses 协议检查放行），管理员在后台打开评论编辑视图并原样重新保存后，转义被解码、属性被重新拼回评论，`href` 变成 `javascript:alert(1)`，点击即在管理员会话执行脚本。

## 原理

- **短代码解析器的转义语义**：`shortcode_parse_atts()` 除解析 `name="value"` 外，还支持 C 风格转义序列（`\xNN`、`\n` 等），解析时会把属性值中的 `\x3a` 解码成 `:`。这是短代码（[gallery] 等）继承自 PHP 字符串语法的特性，普通 HTML 标签解析器没有。
- **属性值被重新拼回评论**：`wp-includes/formatting.php` 的 `wp_rel_nofollow_callback` 在评论保存/重存时处理 `<a>` 标签：用 `shortcode_parse_atts($matches[1])` 得到属性数组，识别到 `rel` 后把解码后的属性值重新拼回最终评论 HTML。解码发生在过滤之后、回写之前，等于给已经过 kses 的内容做了一次"还原"。
- **绕过点**：kses 的协议检查按字面 `:`/带分号实体判断，`javascript\x3aalert(1);` 中没有冒号，被当作普通相对 URL 保留；`\x3a` 只在后续 shortcode 解析时才变成冒号。
- **为什么要管理员重存**：该属性解析/回写发生在后台评论编辑保存路径；管理员打开评论编辑视图、不做修改直接重新保存，会强制脚本解码该标签所有属性中的转义序列，`href` 落库为 `javascript:alert(1)`，评论渲染后点击链接执行。
- **前置交互**：普通游客不能直接提交 `rel` 属性（`wp_kses` 不明确允许该属性），需要回调自动补 `rel` 或走特定保存路径；整体利用需要管理员重存评论这一步，属有交互限制的存储型 XSS。原文将其归入 WordPress 5.2.3 安全更新中对评论区存储型 XSS 的分析（changeset 45990 修改了 `wp_rel_nofollow_callback` 的属性解析方式）。

## 触发条件

- 目标 WordPress 的评论处理使用 `wp_rel_nofollow_callback` 且其属性解析走 `shortcode_parse_atts`（含 C 风格转义解码）。
- 攻击者可提交评论（普通访客即可），评论中的锚点 URL 用 `\x3a` 代替冒号以通过 kses。
- 管理员在后台打开该评论的编辑视图，并不做修改地重新保存（原文攻击流程的关键一步）。
- 最终由管理员或访客点击该链接触发脚本。

## 利用步骤

1. 在目标文章下发布评论，内容含锚点：`<a href="javascript\x3aalert(document.domain);">详情</a>`。
2. 评论入库时 kses 未见字面协议，`href` 原样保存；`wp_rel_nofollow_callback` 为该链接补充 `rel="nofollow"`。
3. 管理员进入后台评论编辑视图，不做修改直接重新保存：`shortcode_parse_atts` 解码 `\x3a`，属性被重拼回评论，`href` 变为 `javascript:alert(document.domain);`。
4. 管理员（或查看评论的访客）点击链接，脚本执行。

## PoC

```html
<!-- 攻击者提交的评论内容：用 \x3a 代替冒号，避开入库时的协议检查 -->
<a href="javascript\x3aalert(document.domain);">点击查看详情</a>

<!-- 管理员后台重存评论后，属性解析器把 \x3a 解码为 : 并回写 -->
<a href="javascript:alert(document.domain);" rel="nofollow">点击查看详情</a>
```

## 变体与关联

- 同一函数上另有一条属性注入链：`shortcode_parse_atts` 解析后统一用双引号重拼且不转义属性值，可用单引号包裹的值内嵌双引号实现属性逃逸（对应独立的历史 CVE 分析卡）；本卡的机制是**转义序列解码**，与引号重拼接不同。
- 通用模式：把"支持转义/编码的解析器"（shortcode、JSON、PHP 字符串语法）用于安全过滤后的回写路径，会引入"过滤时看不到、渲染时还原"的解码层数差。
- 防御侧应避免对已过滤内容做二次解析回写；必须回写时用上下文转义并重新走协议白名单。

## 检测与防御

- 评论属性回写前重新执行协议白名单（对解码后的值判断），或不对已过滤评论做属性级重解析。
- 升级到修复后的 WordPress 版本；对评论内容统一做 `esc_attr`/`wp_kses` 二次过滤。
- 部署 CSP 限制 `javascript:` 伪协议；对评论编辑保存路径做审计，关注 `shortcode_parse_atts` 被用于安全相关解析的调用点。
