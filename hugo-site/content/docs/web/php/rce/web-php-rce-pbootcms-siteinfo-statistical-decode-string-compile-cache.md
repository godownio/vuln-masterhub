---
id: web-php-rce-pbootcms-siteinfo-statistical-decode-string-compile-cache
title: PbootCMS 后台统计代码字段 HTML 实体经 decode_string 解码写入模板编译缓存执行 PHP
type: scenario
domain: web
path: web/php/rce
technique: pbootcms-siteinfo-decode-string-compile-cache-php-execution
tags:
- php
- pbootcms
- cms
- rce
- backend
- decode-string
- html-entity
- template-compile
- cache
cve: []
severity: high
confidence: medium
affected_versions: PbootCMS 3.2.10（GitHub 最新版）与 3.2.5（Gitee 最新版），原文测试均可利用
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1020
  verified_at: '2026-12-10T02:42:57+08:00'
  notes: 已对照原文与图03/04/05核对：handle.php decode_string(stripcslashes+htmlspecialchars_decode+preg_replace_r)被ParserController::parserSiteLabel第244/250行用于statistical/copyright，解码后内容进入runtime/cache/compile/*.php编译缓存，图04缓存中可见<?php system("calc"); ?>，清理缓存后访问首页两次触发执行；版本原文明确3.2.10/3.2.5实测，affected_versions保留正确；与siteinfo-copy-webshell卡同字段但版本/触发条件/payload不同，dedup_review成立；无sources/URL；未实测PoC
url: /docs/web/php/rce/web-php-rce-pbootcms-siteinfo-statistical-decode-string-compile-cache/
draft: false
kb_aliases:
- PbootCMS 后台统计代码 RCE
- PbootCMS decode_string 代码执行
- PbootCMS 编译缓存 RCE
- PbootCMS 统计代码 PHP 代码
- PbootCMS 后台 getshell
---

## 一句话结论

PbootCMS 后台“站点信息”的统计代码（statistical）/版权信息（copyright）字段在渲染时会被 `decode_string()` 做 `stripcslashes` + `htmlspecialchars_decode` 解码，解码后的内容直接替换进模板并写入 `runtime/cache/compile/*.php` 编译缓存文件；因此提交 HTML 实体编码的 `<?php ... ?>` 可以穿过录入侧 `htmlspecialchars`，在缓存生成后被 PHP 解释执行，形成后台到 RCE。

## 原理

- **录入侧过滤**：PbootCMS 的 `get()`/`post()` 统一走 `helper.php` 的 `filter()` → `handle.php` 的 `escape_string()`，对输入执行 `htmlspecialchars($string, ENT_QUOTES)`（防 XSS）与 `addslashes($string)`（防 SQL 注入）。直接提交 `<?php system("calc"); ?>` 会被编码成 `&lt;?php ... ?&gt;`。
- **渲染侧二次解码**：`core/function/handle.php` 的 `decode_string()` 对字符串做 `stripcslashes()` + `htmlspecialchars_decode($string, ENT_QUOTES)`，把实体还原；再用 `preg_replace_r('/pboot:if/i', 'pboot@if', $string)` 防模板标签绕过。`apps/home/controller/ParserController.php` 的 `parserSiteLabel()` 在解析站点信息标签时调用它：`$data->statistical`（统计代码，约 244 行）与 `$data->copyright`（版权信息，约 250 行）经 `decode_string()` 后直接 `str_replace` 进页面内容。
- **写入编译缓存**：页面内容（含解码后的字段）被模板引擎编译写入 `runtime/cache/compile/<md5>.php`。`decode_string` 还原出的 `<?php system("calc"); ?>` 作为模板缓存文件的一部分被 PHP 解析，访问首页即执行。
- **为什么可行**：编码发生在“入库/请求过滤”阶段，解码发生在“模板渲染”阶段，两个表示不一致（类似二次解码）；而 `pboot:if → pboot@if` 的防护只针对模板标签，不针对原文中直接出现的 `<?php` 代码标签。

## 触发条件

- 已获得 PbootCMS 后台管理员权限（如通过前台 SQL 注入读 `ay_user` 哈希破解、弱口令、备份拖库等）。
- 目标版本存在 `decode_string()` 对 statistical/copyright 的二次解码（原文 3.2.10 与 3.2.5 实测）。
- `runtime/cache/compile/` 可写（默认安装要求该目录可写）。
- 提交的载荷经过录入侧 `htmlspecialchars` 后仍能在解码后还原为 `<?php ... ?>`（即用 HTML 实体形式提交，或该字段录入路径未做编码）。

## 利用步骤

1. 登录后台，进入“基础内容 → 站点信息”。
2. 在“统计代码”字段提交 HTML 实体形式的 PHP 载荷（如 `&lt;?php system("calc"); ?&gt;`），提交保存；若录入侧未编码，则直接提交 `<?php system("calc"); ?>`（原文截图即为后者）。
3. 点击右上角“清理缓存”（清理所有缓存）。
4. 访问网站首页，页面渲染时 `decode_string()` 解码载荷并写入 `runtime/cache/compile/<md5>.php` 编译缓存。
5. 再次访问首页（或触发同模板页面），缓存文件被加载执行，`system("calc")` 等代码运行。

## PoC

```text
# 后台 → 站点信息 → 统计代码，提交：
<?php system("calc"); ?>

# 或 HTML 实体形式（穿过录入侧 htmlspecialchars）：
&lt;?php system("calc"); ?&gt;

# 随后：清理缓存 → 访问首页两次 → 代码执行
```

```php
// 缓存文件 runtime/cache/compile/<md5>.php 中可见的内容片段
<?php system("calc"); ?>
```

## 变体与关联

- 变体：同理解码后进入模板的字段还有版权信息（copyright）、站点描述等；载荷可换成 `phpinfo()`、一句话、文件写入等任意 PHP 代码。
- 变体：`decode_string` 还会 `stripcslashes`，可用反斜杠转义形式表达特殊字符；`pboot:if` 会被替换为 `pboot@if`，因此走 `<?php` 原生代码而非模板标签表达式。
- 关联：后台权限可来自前台 `{pboot:list}` SQL 注入读取的 `ay_user` 密码哈希（见同文章的前台 SQL 注入场景卡）；亦可见同 CMS 的后台站点信息写 PHP/动态缓存执行、`pboot:if` 模板注入等场景卡。

## 检测与防御

- 检测：后台“站点信息”等配置提交内容中出现 `<?php`、`<?=`、`system(`、`eval(`、`assert(` 等；提交值中含 `&lt;?php` 等实体编码的 PHP 标签。
- 检测：`runtime/cache/compile/*.php` 中出现用户配置内容的 PHP 标签；缓存文件生成时间与后台操作时间吻合。
- 修复：升级到修复版本；对 statistical/copyright 等字段输出前做严格 HTML 白名单过滤，禁止 `<?php`/`<?=`；编译缓存写入前对用户内容做转义。
- 加固：后台强口令 + MFA/IP 白名单；`runtime/` 目录权限最小化；部署 WAF 检查后台提交中的 PHP 标签。
