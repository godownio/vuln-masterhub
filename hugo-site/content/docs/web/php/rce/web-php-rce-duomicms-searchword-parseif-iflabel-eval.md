---
id: web-php-rce-duomicms-searchword-parseif-iflabel-eval
title: DuomiCMS 3.0 前台 search.php searchword 注入模板 {if:} 标签：{duomicms:searchword} 占位符替换后进 parseIf，条件表达式被拼进 @eval("if(...)") 执行 PHP
type: scenario
domain: web
path: web/php/rce
technique: duomicms-searchword-parseif-if-eval
tags:
- php
- duomicms
- cms
- rce
- eval
- template-injection
- code-audit
- blacklist-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T12:58:37+08:00'
  notes: 已对照原文及 26 张图片核对：search.php searchword 过滤（RemoveXSS(stripslashes()) + addslashes(cn_substr(...,20))）、{duomicms:searchword} 占位符替换后 parseIf 进 @eval 条件、20 字符截断后实际为 {if:phpinfo()}phpinf 并靠模板自带 {end if} 闭合、phpinfo 回显均与原文截图一致；原文称“测了几个版本，都有影响”未列具体版本故未填 affected_versions；与 web-php-rce-template-parseif-eval-placeholder-reassembly 为不同入口/机制，dedup_review 理由成立；PoC 未在本机执行
url: /docs/web/php/rce/web-php-rce-duomicms-searchword-parseif-iflabel-eval/
draft: false
kb_aliases:
- DuomiCMS 前台代码执行
- DuomiCMS searchword RCE
- parseIf eval 注入
- '{if:} 模板标签代码执行'
- '{duomicms:searchword} 注入'
- search.php 代码执行
---

## 一句话结论

DuomiCMS 3.0 前台 `search.php` 把用户传入的 `searchword`（仅经 `RemoveXSS(stripslashes())` 与 `addslashes(cn_substr($x, 20))` 处理）直接替换进模板占位符 `{duomicms:searchword}`，随后对整份模板内容调用 `parseIf()`；`parseIf` 用正则 `{if:(.*?)}(.*?){end if}` 抓出条件表达式拼进 `@eval("if(".$strIf."){...}")`，在条件里放 `phpinfo()` 等短表达式即可前台代码执行。请求 `search.php?searchword={if:phpinfo()}phpinfo(){end` 即弹出 phpinfo 页面。

## 原理

- **sink**：`duomiphp/core.class.php` 的 `parseIf($content)`：
  - `$labelRule = buildregx("{if:(.*?)}(.*?){end if}", "is"); preg_match_all($labelRule, $content, $iar);`
  - `$strIf = $this->parseStrIf($iar[1][$m]); $strThen = $this->parseSubIf($iar[2][$m]);`
  - `@eval("if(".$strIf."){\$ifFlag=true;}else{\$ifFlag=false;}");`（else 分支同样 `@eval("if(".$strIf.") { ... } else { ... }")`；`parseSubIf` 内还有对 else/elseif 的同类 eval）
  - 即模板里的 `{if:表达式}` 的“表达式”原样进入 `eval` 的 `if(...)` 条件位置。
- **入口链**：`search.php`：
  - `$searchword = RemoveXSS(stripslashes($searchword));`
  - `$searchword = addslashes(cn_substr($searchword, 20));`（只保留 20 字符）
  - 取 `data/cache/parse_search_*.inc` 模板缓存，`str_replace("{duomicms:searchword}", $searchword, $content)` 等占位符替换
  - `$content = $mainClassObj->parseIf($content);`
- **前置过滤为何不拦**：`duomiphp/common.php` 用 `foreach(Array('_GET','_POST','_COOKIE') as $request){ foreach($$request as $k=>$v) $$k = _RunMagicQuotes($v); }` 把请求参数注册成全局变量（`_RunMagicQuotes` 在非 magic_quotes 环境下做 `addslashes`）；`duomiphp/webscan.php` 的 `$getfilter/$postfilter/$cookiefilter` 正则针对 SQL/JS 关键字（union/select/sleep/benchmark/load_file/outfile/alert 等），而 `{if:phpinfo()}` 不含这些关键字、不含引号，`addslashes` 也无从转义；`$cfg_notallowstr` 黑名单同样不命中。
- **20 字符截断下如何闭合**：`{if:phpinfo()}` 只有 14 字符，20 字符截断后实际进模板的是 `{if:phpinfo()}phpinf`（14+6）；原文调试信息显示 `parseIf` 捕到的 `$strIf = "phpinfo()"`、`$strThen = "phpinf-多米(DuomiCms)-Power by DuomiCms</title>..."` —— 即 `(.*?)` 一路匹配到模板自身后续已有的 `{end if}` 块，正是这个现成的 `{end if}` 充当了闭合标签。
- **为什么成立**：模板引擎把“模板语法 parse 结果”直接拼进 `eval`，而不是受限表达式求值；用户输入可通过模板变量占位符进入被解析的模板文本，等于任意 PHP 表达式进入 if 条件。

## 触发条件

- DuomiCMS 3.0（原文称“测了几个版本，都有影响”）前台 `search.php` 可访问、无登录要求。
- 搜索页模板含 `{duomicms:searchword}` 占位符，且模板中该位置之后存在 `{end if}`（模板自带的 IF 块即可）。
- `data/cache` 模板缓存可正常生成（正常安装即有）。
- PHP 未禁用相关函数（`phpinfo`、`system` 等）。

## 利用步骤

1. 源码审计：全局搜 `eval` 定位 `duomiphp/core.class.php` 的 `parseIf`/`parseSubIf`；再搜 `parseIf` 调用点，选 `search.php`（`$searchword` 来源简单）。
2. 确认过滤：`webscan.php` 的 `$getfilter` 正则与 `common.php` 的 `_RunMagicQuotes`；确认 payload 不含其关键字。
3. 构造 payload `searchword={if:phpinfo()}phpinfo(){end`（原文完整串；20 字符截断后实际生效部分为 `{if:phpinfo()}phpinf`，闭合用模板自带的 `{end if}`）。
4. 发送请求，响应中出现 `PHP Version 5.6.27` 的 phpinfo 页面即代码执行成功。
5. 将条件表达式换成需要的短函数调用（受 20 字符限制，`phpinfo()` 占 9 字符；更长逻辑需用短函数名/变量函数或另寻其他入口参数）。
6. 原文另提示一条前台 getshell 路线：借 `common.php` 的变量覆盖伪造 admin 身份后写入 webshell（详见其另一篇文章，本卡不含）。

## PoC

```http
GET /search.php?searchword={if:phpinfo()}phpinfo(){end HTTP/1.1
Host: target
```

```text
# 响应出现 PHP Version 5.6.27 的 phpinfo 页面；
# 调试显示：$strIf = "phpinfo()"
#           $strThen = "phpinf-多米(DuomiCms)-Power by DuomiCms</title>\r\n<meta ..."
#           第 3052 行 @eval("if(".$strIf."){$ifFlag=true;}else{$ifFlag=false;}")
```

说明：原文经 Burp 重放与 PhpStorm 调试确认（PHP 5.6.27 / Apache 2.4.23）；本卡未在本机复现。

## 变体与关联

- 变体（同 sink 的另一路绕过）：过滤在占位符替换之前、可把 `{if:` 拆到多个参数经 `{haha:type}` 等占位符重新拼合，绕 RemoveXSS 黑名单与 20 字符限制，见 [[web-php-rce-template-parseif-eval-placeholder-reassembly]]。
- 变体（同类思路）：苹果CMS 前台 `{if-...}` 模板标签经 `ifex()` 正则提取条件后 `@eval`，见 [[web-generic-ssti-maccms-ifex-template-tag-eval-injection]]。
- 关联：[[web-generic-auth-duomicms-variable-override-session-forge]]（DuomiCMS common.php 变量覆盖伪造管理员会话）、[[web-generic-sqli-duomicms-ajax-addfav-uid-checksql-clean-bypass]]（同 CMS 前台 SQL 注入）。
- 边界：模板中无 `{end if}` 时需自行补齐闭合（但被 20 字符截断卡住时不可行）；`disable_functions` 禁用目标函数、或模板变量被 `htmlspecialchars` 转义 `{` 时失效。

## 检测与防御

- 检测：访问日志中 `searchword`/搜索参数出现 `{if:`、`{end if}`、`{duomicms:`、`(){` 等模板标签特征；页面出现非预期的 phpinfo/报错。
- 防御：不要把用户可控变量 `str_replace` 进待 `parseIf` 的模板文本——替换前先对 `{`、`}`、`:` 做转义；模板表达式不用 `eval`，改用白名单受限求值；`RemoveXSS` 等黑名单不能代替参数化/转义；升级/停用受影响的 DuomiCMS 版本；`disable_functions` + `open_basedir` 降低影响。
