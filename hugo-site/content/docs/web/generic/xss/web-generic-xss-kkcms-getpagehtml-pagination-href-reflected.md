---
id: web-generic-xss-kkcms-getpagehtml-pagination-href-reflected
title: KKCMS 分页链接生成未编码：m/page/cat/area 参数经 getpageHtml 拼进 <a href> 造成反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: kkcms-getpagehtml-pagination-href-reflected-xss
tags:
- php
- kkcms
- xss
- reflected
- href-injection
- attribute-breakout
- pagination
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1187
  verified_at: '2026-12-13T20:32:24+08:00'
  notes: 已对照原文全文与46张图核验：movie.php include 与 $xtcms_bdyun（图23-26）、movie.php 中 m 解析（图27）、getpageHtml 分页 href 拼接（图30/31）、tv.php?m="><img src=1 onerror=alert(/xss/)> 与 movie.php cat 参数弹窗（图32/33/34）均与原文一致；原文未标注版本，affected_versions 留空正确。未验证点：未复跑。
url: /docs/web/generic/xss/web-generic-xss-kkcms-getpagehtml-pagination-href-reflected/
draft: false
kb_aliases:
- KKCMS 反射型 XSS
- getpageHtml XSS
- movie.php m 参数 XSS
- 分页 href 属性逃逸
- cat 参数 XSS
---

## 一句话结论

KKCMS 的影视列表页（`movie.php`/`tv.php`/`zongyi.php`/`dongman.php` 等）在生成分页链接时调用 `system/function.php` 的 `getpageHtml($page,$fenye,'movie.php?m='.$_GET['m'].'&page=')`，把用户可控的 `m`（以及 `page`、`cat`、`area` 等）直接拼进 `<a href="...">` 输出且未做 `htmlspecialchars`；提交 `tv.php?m="><img src=1 onerror=alert(/xss/)>` 即可闭合 href 属性注入标签执行 JS，`movie.php?...&cat=1"><img src=1 onerror=...>`、`area` 参数同理。

## 原理

- **数据流**：模板 `template/wapian/movie.php`（及 tv/zongyi/dongman）里写有 `<?php echo getpageHtml($page, $fenye, 'movie.php?m='.$_GET['m'].'&page='); ?>`；`page` 来自 `$_GET['page']`，`m` 来自 `$_GET['m']`（movie.php 中还用 `$b=(strpos($_GET['m'],'rank=')); $ye=substr($_GET['m'],$b+5);` 解析排序参数）。
- **输出点未编码**：`getpageHtml`（system/function.php）内部用字符串拼接生成分页 HTML，如 `$var_67 = '<li><a href="'. $var_62 . $var_68 . '">'...`，`$var_62` 即调用方传入的基础 URL（含 `$_GET['m']`）。函数只做页码计算，没有对 `$var_62`/`$var_68` 做 HTML 属性编码。
- **注入形态**：`m` 参数中出现双引号即可闭合 `href` 属性（`href="tv.php?m="` 后接 `>`），随后注入 `<img src=1 onerror=alert(/xss/)>` 等标签；页面返回后浏览器执行脚本。原文在 `tv.php?m="><img...>`、`movie.php?age=1&m=/dianying/list.php?cat=1"><img...>` 均成功弹窗，`cat`、`area` 参数同原理（分页基础 URL 分别拼接 `cat=`、`area=`）。
- **为什么过滤没拦住**：`inc.php` 的 `addslashes` 只处理引号转义（且作用于 `$_GET` 等数组值），对 HTML 输出编码毫无作用——`"` 被 `addslashes` 变成 `\"` 后仍会进入 HTML 输出（反斜杠在 HTML 中不具转义意义），浏览器解析时 `\"` 中的 `"` 仍可闭合属性；另外输出点根本没有调用 `htmlspecialchars`。
- **危害**：反射型 XSS 可用于钓鱼（伪造登录框）、结合后台 CSRF 执行管理操作、窃取会话 Cookie（若未 HttpOnly）；影视站的 `m` 参数常出现在分享链接中，易于诱导点击。

## 触发条件

- 目标为 KKCMS/xtcms（文中未标注具体版本）。
- 前台影视列表页可访问，且 `m`/`page`/`cat`/`area` 参数参与分页链接拼接。
- 浏览器未强制 CSP 阻止内联脚本；受害者点击构造好的链接。

## 利用步骤

1. 打开任意影视列表页（如 `tv.php`），观察分页区域链接形如 `tv.php?m=1111&page=2`，说明 `m` 被拼进分页 href。
2. 构造 payload 闭合 href 属性并注入标签：
   ```text
   http://target/tv.php?m="><img src=1 onerror=alert(/xss/)>
   http://target/movie.php?age=1&m=/dianying/list.php?cat=1"><img src=1 onerror=alert(/xss/)>
   ```
3. 访问后脚本执行（原文弹窗 `/xss/`）；把 `alert` 换成窃取 Cookie、构造登录表单或发起后台操作的 JS。
4. 验证 `page`/`cat`/`area` 参数：分别替换为 `"><script>...` 形态，确认同一点位同样输出未编码。

## PoC

```text
GET /cms/kkcms/tv.php?m="><img%20src=1%20onerror=alert(/xss/)> HTTP/1.1
Host: target
```

```text
GET /cms/kkcms/movie.php?age=1&m=/dianying/list.php?cat=1"><img%20src=1%20onerror=alert(/xss/)> HTTP/1.1
Host: target
```

原文实测两者均弹窗 `/xss/`；页面源码分页 `<a href="tv.php?m="><script>1111</script>&page=5">` 可见属性被闭合。

## 变体与关联

- 变体：`page`、`cat`、`area` 参数在同一 `getpageHtml` 拼接点注入，payload 结构相同；也可用 `onmouseover`、`svg onload` 等替代 `img onerror`。
- 变体：若目标对双引号有限制，可尝试反引号/无引号属性上下文或 `javascript:` 伪协议（取决于拼接位置）。
- 关联：[[web-generic-xss-kkcms-book-youlian-stored-front-admin]]（同 CMS 的存储型 XSS，输入过滤相同薄弱）；与库内其它分页/翻页参数反射型 XSS 卡为同类输出点。
- 边界：若站点对 `m` 参数做 URL 白名单/HTML 编码，或部署阻止内联脚本的 CSP，则失效；`addslashes` 不构成防护。

## 检测与防御

- 检测：`m`/`page`/`cat`/`area` 参数中出现 `"><`、`<script`、`onerror` 等标签/事件特征；分页链接响应源码出现非预期标签；同一链接被大量不同来源请求（分享型钓鱼）。
- 防御：对所有输出到 HTML（尤其是属性上下文）的数据使用 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')`；分页基础 URL 对参数做 `urlencode` 后仅拼接白名单参数；不要依赖 `addslashes` 做 XSS 防护；部署 CSP 限制内联脚本；会话 Cookie 设置 HttpOnly。
