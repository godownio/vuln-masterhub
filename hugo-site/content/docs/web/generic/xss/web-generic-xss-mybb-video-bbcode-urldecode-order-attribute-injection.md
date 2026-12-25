---
id: web-generic-xss-mybb-video-bbcode-urldecode-order-attribute-injection
title: MyBB <= 1.8.20 的 [video] bbcode 先转 iframe、其余 bbcode 后展开：urldecode 绕过嵌套正则，在 src 属性里注入 [url] 引入双引号闭合属性并注入 onload → 私信/帖子的存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: mybb-video-bbcode-urldecode-parse-order-attribute-injection
tags:
- web
- xss
- stored-xss
- mybb
- bbcode
- php
- parser-differential
- attribute-injection
- urldecode
- private-message
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
affected_versions: MyBB <= 1.8.20（1.8.21 修复）
verification:
  verified_by: V1307
  verified_at: '2026-12-15T19:58:29+08:00'
  notes: 已对照原文与截图核对：MyBB 三段渲染（先转义 HTML/双引号→[video]转 iframe→其余 bbcode 转 HTML）、inc/class_parser.php mycode_parse_video 的 @parse_url(urldecode($url))（截图 02）、URL 编码 [url] 绕过嵌套正则、展开后引号闭合 src 注入 onload、私信/帖子存储型 XSS 均与原文一致；PoC 标注为示意。原文明确写 MyBB <= 1.8.20 受影响、1.8.21 修复，已 set-versions。
url: /docs/web/generic/xss/web-generic-xss-mybb-video-bbcode-urldecode-order-attribute-injection/
draft: false
kb_aliases:
- MyBB [video] bbcode XSS
- bbcode 解析顺序属性注入
- mycode_parse_video urldecode
- 视频 bbcode 嵌套 url 绕过正则
- MyBB 私信存储型XSS
- BBCode 嵌套过滤 urldecode 绕过
---

## 一句话结论

MyBB <= 1.8.20 对帖子/私信/主题做三段渲染：①先转义所有 HTML 标签与双引号；②把 `[video]` mycodes 转成嵌入视频的 `<iframe>`；③再把其余 bbcode（`[url]`、`[quote]`、`[email]`…）转成 HTML 标签。②早于③，且 `[video]` 回调对视频 URL 调用 `urldecode()`（`inc/class_parser.php` 的 `mycode_parse_video`：`$parsed_url = @parse_url(urldecode($url));`），因此把 `[url]...[/url]` URL 编码后塞进 `[video]` 的 URL 即可绕过“禁止 bbcode 嵌套”的正则：步骤③展开 `[url]` 生成的 `<a href="...">` 双引号会闭合 iframe 的 `src="..."` 属性，从而把 `onload=...` 注入 `<iframe>`，iframe 加载即自动执行恶意 JS（无需用户交互）。任意账号向管理员发恶意私信或发帖即完成存储型 XSS。

## 原理

- **三段渲染流程**：MyBB 解析 posts/topics/PMs 时 ① 转义全部 HTML 标记和双引号；② 把所有 `[video]` mycodes 转为嵌入视频的 `<iframe>` 标签（单独一步是因为管理员可禁用视频 bbcode，默认启用）；③ 把 `[url]`、`[quote]`、`[email]` 等其余 mycode 转成 HTML 标记。
- **解析顺序差造成属性注入**：②生成的 `<iframe src="用户URL">` 里如果还留着未展开的 `[url]`，③会把它替换成含双引号的 `<a href="...">`。例如 `[video]` 的 URL 写成 `youtube.com/xyz[url]http://onload=evilCode()[/url]`，步骤③后得到 `<iframe src="youtube.com/xyz<a href="http://onload=evilCode()">.."></iframe>`：注入的 href 与其双引号关闭了 `src` 属性，`onload` 事件处理器被注入到 `<iframe>` 标签上。
- **嵌套 bbcode 的正则被 urldecode 绕过**：MyBB 本来用正则防止在一个 bbcode 内嵌套另一个 bbcode，但 `[video]` 的渲染回调 `mycode_parse_video($video, $url)` 对 URL 先做 `urldecode()`。把 `[url]` 写成 `%5Burl%5D ... %5B/url%5D` 时，正则阶段看不到 `[url]`（不阻止），urldecode 后变成真正的 `[url]` 标签进入步骤③展开。
- **无需交互触发**：`onload` 挂在 iframe 上，iframe 一加载就触发；原文说"不需要用户交互来触发恶意 JS 代码"。
- **利用面**：任意论坛账号发送带该 payload 的私信给管理员（或发主题帖），管理员打开私信/查看帖子时在管理员（前/后台）会话内执行 JS。

## 触发条件

- MyBB <= 1.8.20（1.8.21 修复）。
- 论坛启用 video bbcode（默认启用）；`[video]` 解析在其它 bbcode 之前、且回调对 URL 做 urldecode。
- 攻击者拥有论坛账号，可发送私信或发帖；管理员会查看该内容。
- 渲染输出未在属性上下文对二次展开生成的引号做编码（漏洞所在）。

## 利用步骤

1. 构造 payload：在 `[video]` 的 URL 中注入 URL 编码的 `[url]` 短代码，让步骤③展开出带双引号的 `<a href=...>` 并顺带 `onload`——概念形态 `youtube.com/xyz[url]http://onload=evilCode()[/url]`，实际提交时把 `[`/`]` 编成 `%5B`/`%5D` 绕过嵌套正则（由 urldecode 还原）。
2. 登录任意论坛账号，向管理员发送私信（或发表主题/回帖），内容包含该 `[video]` payload。
3. 管理员打开恶意私信/帖子，MyBB 按 ①②③ 渲染：②生成 iframe（src 中带编码的 `[url]`），③展开 `[url]` 破坏 src 属性并注入 `onload`；iframe 加载即执行 `evilCode()`。
4. JS 在管理员会话中运行，可窃取会话/CSRF 调用管理面板等；原文用它进一步触发管理面板样式表文件名截断的 RCE（见关联卡）。

## PoC

```text
# 私信/帖子内容（示意；提交时把 [ ] 做 URL 编码以绕过嵌套 bbcode 正则）
[video=youtube]youtube.com/xyz%5Burl%5Dhttp://onload=alert(document.domain)%5B/url%5D[/video]

# 渲染结果（步骤②的 iframe 中被步骤③展开 [url]，引号闭合 src 属性并注入 onload）：
<iframe src="youtube.com/xyz<a href="http://onload=alert(document.domain)">.."></iframe>
```

## 变体与关联

- 关联：[[web-generic-file-upload-mybb-theme-stylesheet-import-filename-truncation-php-write]]（MyBB 同篇文章的另一半：管理面板样式表 XML 导入文件名超长 → MySQL varchar(30) 截断绕过 `.css` 检查写出 PHP shell；本条 XSS 是把它从任意论坛账号升级为 RCE 的前置）；
- 关联：[[web-generic-xss-split-script-end-tag-across-params-filter-bypass]]（同为“过滤器按单段看无害、拼起来成合法标签/语法”的分段差异思路）；
- 变体：解析顺序差是通用模式——较早生成的 HTML 属性里若残留稍后才展开的短代码/占位符，即可被二次展开引号闭合属性；嵌套过滤可试 urlencode/大小写/换行等变体；`onload` 可换其他自动触发事件。

## 检测与防御

- 修复：升级 MyBB 1.8.21+；对 `[video]` URL 先 urldecode 再检查并禁止任何 bbcode 残留（或在正则检查前解码），bbcode 渲染顺序改为先统一解析短代码并转义后再拼标签；输出属性按上下文编码（ENT_QUOTES / htmlspecialchars）。
- 检测：私信/帖子的 BBCode 源码含嵌套 `[video]` + `[url]`/`%5Burl`、`onload=`/`%5Burl%5D`；渲染后 `<iframe ... onload` 或 iframe 属性内出现 `<`、双引号；
- 防御：WAF 对 `%5B...%5D` 与 `[video` 组合的帖文入库做告警；限制管理员在未审阅私信前不自动渲染含视频 bbcode 的内容。
