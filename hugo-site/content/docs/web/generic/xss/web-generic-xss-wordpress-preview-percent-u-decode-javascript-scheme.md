---
id: web-generic-xss-wordpress-preview-percent-u-decode-javascript-scheme
title: WordPress 文章预览把 %uXXXX 解码为 HTML 实体：投稿者存储 javascript%u003A 链接，管理员预览点击触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-preview-percent-u-decode-javascript-scheme
tags:
- web
- xss
- stored-xss
- wordpress
- preview
- url-encoding
- javascript-scheme
- kses
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:39:26+08:00'
  notes: 已对照原文与图01-03核对：post-template.php 预览路径 preg_replace_callback '/%u([0-9A-F]{4})/'→_convert_urlencoded_to_entities（Since 3.1.0），载荷 javascript%u003Aalert(1); 预览后变 javascript&#58;alert(1);，5.2.3 changeset 45935 移除，均与原文一致。原文只写 5.2.3 修复、未明确受影响区间，未设 affected_versions。未验证点：未在 WordPress 实例复现。
url: /docs/web/generic/xss/web-generic-xss-wordpress-preview-percent-u-decode-javascript-scheme/
draft: false
kb_aliases:
- '%uXXXX 预览解码'
- _convert_urlencoded_to_entities
- 预览路径协议绕过
- javascript%u003A
- 投稿者预览 XSS
- 预览转换破坏 kses 假设
---

## 一句话结论

WordPress 的文章预览路径有一段旧兼容代码，用 `preg_replace_callback('/%u([0-9A-F]{4})/', '_convert_urlencoded_to_entities', $output)` 把正文里的 `%uXXXX` 转成 HTML 数字实体；投稿者（contributor）可以在被 kses 过滤后仍保留的链接里存 `javascript%u003Aalert(1)`（没有字面冒号，协议检查放行），管理员点"预览"时预览代码把它变成 `javascript&#58;alert(1)`，浏览器再解码实体即得到 `javascript:alert(1)`，点击链接在管理员会话中执行脚本——一条依赖预览路径额外转换的存储型 XSS。

## 原理

- **kses 的协议检查看的是字面量**：`wp_kses`/`esc_url` 判断链接协议时按 `:`、`&#58;`、`&#x3a;`（带分号）等切分文本；`javascript%u003A...` 中没有字面冒号，也不匹配带分号的实体，于是被当成相对 URL 放行并入库。
- **预览路径的额外转换破坏安全假设**：`wp-includes/post-template.php` 中有一段自 3.1.0 起的预览兼容代码，目的是解决"外文 JavaScript bug"：预览输出前把 `%uXXXX` 形式的 URL 编码还原成 HTML 实体（`%u003A` → `&#58;`）。这段转换只作用于预览渲染，不作用于正常前台输出。
- **浏览器解码实体**：HTML 属性中的 `&#58;` 会被浏览器解码为 `:`；因此预览页里的 `href="javascript&#58;alert(1)"` 实际是 `javascript:alert(1)`。kses 入库时看到的是 `javascript%u003A...`（安全），预览渲染后变成可执行伪协议（危险），过滤与渲染两阶段的解码不一致是根因。
- **危害形态**：恶意内容持久化在"陷阱帖"里，管理员在后台预览该帖并点击链接时脚本在管理员会话执行；需要 contributor 级账号 + 管理员预览并点击，属有交互限制的存储型 XSS。
- 5.2.3 安全更新（changeset 45935）移除了预览路径的这段 `%uXXXX` 转换及 `_convert_urlencoded_to_entities` 函数。

## 触发条件

- 目标 WordPress 运行在包含该预览转换逻辑的版本（该函数自 3.1.0 引入，5.2.3 移除）。
- 攻击者拥有可创建/编辑文章的 contributor 级账号（或任何能把内容存进待预览文章的入口）。
- 管理员在后台打开该文章的预览并点击其中的恶意链接。
- 链接的协议值不含字面 `javascript:`（用 `%u003A` 代替冒号）以通过 kses。

## 利用步骤

1. 投稿者新建文章，正文放入锚点：`<a href="javascript%u003Aalert(document.domain);">详情</a>`。
2. 提交后 kses 看不到字面协议，链接原样保存。
3. 管理员在后台点击"预览"：预览代码把 `%u003A` 转成 `&#58;`，输出 `href="javascript&#58;alert(document.domain);"`。
4. 管理员点击该链接，浏览器把 `&#58;` 解码为 `:` 并执行 `javascript:` 脚本。

## PoC

```html
<!-- 投稿者提交的文章正文（%u003A 代替冒号，绕过入库时的协议检查） -->
<a href="javascript%u003Aalert(document.domain);">点击查看全文</a>

<!-- 预览渲染后的实际 HTML（浏览器把 &#58; 解码为 :） -->
<a href="javascript&#58;alert(document.domain);">点击查看全文</a>
```

## 变体与关联

- 同类根因：任何"入库时按原文过滤、渲染/预览时再做一层编码转换"的路径都可能把被过滤掉的危险内容重新还原——预览、摘要生成、RSS 输出、邮件模板都是高发点。
- 与 `%uXXXX` 类似的手法还包括双重 URL 编码、HTML 实体编码后交给会在渲染期解码的组件；与本卡不同的是本例转换发生在服务端预览路径而非浏览器侧。
- 修复侧注意：移除或收紧预览转换后，仍需保证所有输出路径的协议白名单一致。

## 检测与防御

- 升级到已移除该预览转换的版本（5.2.3+），或对预览输出同样执行 `wp_kses`/协议白名单复核。
- URL 属性统一用白名单协议（仅 http/https）判断，且判断前先做实体/URL 解码归一化，避免"过滤与渲染解码层数不一致"。
- 对 contributor 投稿启用预览审批流程时，提醒管理员不要直接点击预览中的链接；部署 CSP 限制 inline/伪协议脚本。
