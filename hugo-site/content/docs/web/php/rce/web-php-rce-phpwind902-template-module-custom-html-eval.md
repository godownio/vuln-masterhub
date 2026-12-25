---
id: web-php-rce-phpwind902-template-module-custom-html-eval
title: phpwind 9.0.2 后台模板管理添加模块：自定义 html 写入数据库（含 PHP 标签），在“调用代码”被引用时执行
type: scenario
domain: web
path: web/php/rce
technique: phpwind-template-module-custom-html-code-exec
tags:
- php
- phpwind
- rce
- template
- admin
- module
- code-execution
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
affected_versions: phpwind 9.0.2
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:45:32+08:00'
  notes: 已对照原文及 9 张图核对：门户→模板管理→模块管理 属性页（其它模型/自定义html/aaa/<?php phpinfo(); ?>）、调用代码页站内 <code id="D_mod_4" role="module"></code> 与站外 script（index.php?m=design&c=api&token=...&id=4&format=script）、执行回显 PHP Version 5.5.38 均一致；原文称撞已知洞未分析 sink，卡内已注明机制待源码确认，confidence medium 合适；affected_versions=phpwind 9.0.2 有标题/后台截图依据；dedup 仅 phpems 模板求值卡 related 非同链
url: /docs/web/php/rce/web-php-rce-phpwind902-template-module-custom-html-eval/
draft: false
kb_aliases:
- phpwind 后台代码执行
- 模板管理添加模块 自定义html
- phpwind 调用代码 代码执行
- design module 代码执行
- 后台门户 模块管理 getshell
---

## 一句话结论

phpwind 9.0.2 后台“门户 → 模板管理 → 添加模块”可新建数据模型为“其它模型”、类型“自定义html”的模块，在“自定义html”里写 `<?php phpinfo();?>` 提交后被存入数据库；再到“模板管理 → 调用代码”取该模块的站内/站外调用代码（`<code id="D_mod_4" role="module"></code>` 或 `index.php?m=design&c=api&...&id=4&format=script`），请求它即可让数据库里的自定义 html 被当 PHP 执行（实测回显 phpinfo，PHP 5.5.38）。原文称该洞为已知公开漏洞（“撞洞了”），未继续分析 sink 源码。

## 原理

- **后台功能链**：门户 → 模板管理 → 添加模块（模块管理 → 添加模块），数据模型选“其它模型”、类型“自定义html”，模块名称如 `aaa`，自定义 html 填 `<?php phpinfo();?>`，提交——内容被写入数据库。
- **调用代码**：“模板管理 → 调用代码”页面给出两种引用方式：
  - 站内调用代码：`<code id="D_mod_4" role="module"></code>`
  - 站外调用代码：`<script type="text/javascript" src="http://host/index.php?m=design&c=api&token=<...>&id=4&format=script"></script>`
- **为什么执行**：模板模块的“自定义 html”最终会进入模板编译/求值路径（design 模块渲染或 api 接口输出时），管理员写入的 `<?php ... ?>` 被 PHP 引擎解析，即可执行任意代码；这是“管理员可控的 html 内容未转义、直接进入模板求值”的典型问题。
- 原文作者在群内分享时被告知该漏洞已公开存在，故未对执行 sink 的函数做进一步定位（本卡按原文给出的复现步骤与回显记录，机制细节待结合源码确认）。

## 触发条件

- phpwind 9.0.2 后台管理员权限。
- 模块自定义 html 内容未过滤 PHP 标签，且“调用代码”的渲染/接口路径会把内容按模板编译执行。

## 利用步骤

1. 登录后台 → 门户 → 模板管理 → 添加模块。
2. 数据模型选“其它模型”，类型“自定义html”，模块名称填 `aaa`，自定义 html 写入 `<?php phpinfo();?>`（或 webshell 代码），提交。
3. 进入 模板管理 → 调用代码，复制该模块的站内调用代码或站外 script URL（含 token、id）。
4. 访问站外调用 URL（`index.php?m=design&c=api&token=...&id=4&format=script`），phpinfo 被执行回显。
5. 将内容换成一句话 webshell 或命令执行代码继续利用。

## PoC

载荷（写入“自定义html”文本框）：

```php
<?php phpinfo();?>
```

原文“调用代码”页展示的引用（节选）：

```html
<code id="D_mod_4" role="module"></code>
```

```html
<script type="text/javascript" src="http://127.0.0.1/index.php?m=design&c=api&token=<TOKEN>&id=4&format=script"></script>
```

访问该 URL 后页面输出 phpinfo（PHP Version 5.5.38）。

## 变体与关联

- 同 CMS 的任意文件删除：[[web-php-phpwind902-appcenter-delfile-arbitrary-file-delete]]、[[web-php-phpwind902-backup-batchdelete-folder-traversal]]。
- 同类“后台模板/模块内容被当 PHP 执行”：[[web-php-rce-empirecms-admin-template-plan-php-webshell]]、[[web-php-rce-dedecms-backend-template-runphp-eval-webshell]]、[[web-php-rce-eyoucms-backend-template-php-exec-webshell]]、[[web-php-rce-ourphpcms-template-editor-system-tag]]。
- 边界：原文未分析具体执行 sink（“撞洞了”），模板模块渲染的具体函数/表名需按源码确认；本卡只记录已验证的复现路径与回显。

## 检测与防御

- 修复：模块/模板自定义内容输出前转义，禁止 PHP 标签进入模板求值（过滤 `<?php`、`<?=`）；后台模板编辑加文件白名单与二次确认。
- 检测：模块内容字段出现 `<?php`、`eval`、`system(` 等；后台添加模块操作审计；对 `index.php?m=design&c=api` 带异常 token 的请求做日志告警。
- 权限：管理员账号最小化、后台二次认证。
