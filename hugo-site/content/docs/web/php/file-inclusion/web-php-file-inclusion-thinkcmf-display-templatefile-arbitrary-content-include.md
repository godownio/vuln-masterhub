---
id: web-php-file-inclusion-thinkcmf-display-templatefile-arbitrary-content-include
title: ThinkCMF 前台 a=display 任意模板文件包含：templateFile 经 parseTemplate 的 is_file 直通模板编译，可渲染任意文件或配合上传执行代码
type: scenario
domain: web
path: web/php/file-inclusion
technique: thinkcmf-display-templatefile-arbitrary-include
affected_versions: ThinkCMF X1.6.0、X2.1.0、X2.2.0、X2.2.1、X2.2.2、X2.2.3
tags:
- php
- thinkcmf
- thinkphp
- file-inclusion
- template
- parse-template
- lfi
- framework
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:36:35+08:00'
  notes: 已对照原文核对：受影响版本 X1.6.0/X2.1.0/X2.2.0-X2.2.3 与原文 0x02 节一致；a=display&templateFile=README.md、parseTemplate is_file 直通、HomebaseController public 方法、修复改为 protected 均与原文及截图一致；未实机复现。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-thinkcmf-display-templatefile-arbitrary-content-include/
draft: false
kb_aliases:
- ThinkCMF display 任意内容包含
- a=display templateFile
- HomebaseController display public
- parseTemplate is_file
- ThinkCMF X2.2.3 文件包含
- ThinkCMF X1.6.0 任意包含
---

## 一句话结论

ThinkCMF 前台路由允许通过 `a` 参数调用父类 `HomebaseController` 的 public 方法；请求 `?a=display&templateFile=README.md` 时，`display()` 把 `templateFile` 交给 `parseTemplate()`，后者发现文件存在即原样返回，模板引擎随即把该文件内容当模板编译执行，形成任意文件内容包含——可直接渲染/读取任意文件，若存在可控上传或写文件点，包含其中的 PHP 代码即可 RCE。

## 原理

- **路由可达**：ThinkCMF 基于 ThinkPHP 3.2.3，`g`/`m`/`a` 参数分别指定分组/模块/方法；`a` 参数可以直接调用 `Portal\IndexController` 父类 `HomebaseController` 中所有 public 方法，而 `display()`、`fetch()`、`parseTemplate()` 恰好都是 public。
- **display 直通模板引擎**：`HomebaseController::display($templateFile, $charset, $contentType, $content, $prefix)` 内部执行 `parent::display($this->parseTemplate($templateFile), ...)`，`templateFile` 完全来自请求。
- **parseTemplate 的 is_file 短路**：`parseTemplate($template)` 先判断 `is_file($template)`，为真则原样返回该路径；因此任意已存在文件（相对路径如 `README.md`、`data/config.php`，或绝对路径）都会被当作模板文件交给模板引擎。
- **模板编译即代码执行**：ThinkPHP 模板引擎读取该文件内容，编译成 PHP 缓存文件后 include；文件里的模板标签/原生 PHP 代码会被执行，因此「包含可控文件」等价于代码执行。原文用 `?a=display&templateFile=README.md` 直接渲染出 README 内容作为验证。
- **为什么是漏洞**：框架把「模板渲染」这类内部方法暴露为前台 public 路由，且模板路径未做白名单/目录限制，攻击者无需登录即可让服务器读取并编译任意文件。

## 触发条件

- 目标为 ThinkCMF X1.6.0、X2.1.0、X2.2.0–X2.2.3（原文列出的受影响版本）。
- `index.php` 前台入口可达，`a` 参数未被应用层白名单限制。
- `HomebaseController` 的 `display`/`fetch` 仍为 public（未按修复方案改为 protected）。
- 纯文件包含只需文件存在；RCE 还需存在攻击者可控内容的文件（上传图片/日志/会话等）且模板引擎会编译其中代码。

## 利用步骤

1. 识别 ThinkCMF 与版本（安装向导页、`ThinkCMFX/` 路径、静态资源与后台路由风格）。
2. 请求 `?a=display&templateFile=README.md`，页面渲染 README 内容即确认任意文件包含。
3. 读取敏感文件：把 `templateFile` 换成 `data/config.php`、`application/Common/Conf/config.php` 等相对/绝对路径，观察渲染结果或报错差异。
4. 配合上传：先上传含模板标签/PHP 代码的文件（图片、日志等），再让 `templateFile` 指向该文件路径，模板编译时执行代码。
5. 也可改走 `a=fetch&content=<php>...</php>` 直接写 Webshell（见关联卡）。

## PoC

```http
GET /index.php?a=display&templateFile=README.md HTTP/1.1
Host: target
```

原文在 ThinkCMF X2.2.3 环境执行后页面渲染出 README 全文，证明任意文件被当作模板包含。RCE 形态（原文未给出完整上传链 PoC）：

```http
GET /index.php?a=display&templateFile=./uploads/可控文件.jpg HTTP/1.1
Host: target
```

## 变体与关联

- 变体：同一入口的 `fetch` 方法在 `content` 可控时形成模板内容注入，可直接 `<php>file_put_contents(...)</php>` 写马：[[web-php-framework-thinkcmf-fetch-content-rce]]（该卡为写文件 RCE，本卡为 display 任意文件包含，入口与方法不同）。
- 关联：`parseTemplate` 的 `is_file` 短路机制在其它 TP3.2 系统中的同类利用 [[web-php-framework-thinkphp32-parse-template-isfile-uploaded-image-rce]]；`_empty` 把方法名当模板路径交给 display 的变体 [[web-php-file-inclusion-thinkphp32-empty-display-runtime-log-include]]。
- 关联：ThinkPHP 3.2 `show()/fetch()` 内容 eval 的框架级原理 [[web-php-framework-thinkphp32-show-fetch-content-eval-rce]]。
- 边界：修复版将 display/fetch 改为 protected 后入口不可达；`templateFile` 被白名单限制在模板目录时只能读模板文件；RCE 依赖可控文件内容能被模板编译执行。

## 检测与防御

- 检测：访问日志出现 `a=display` 且 `templateFile` 指向 README、配置文件、上传目录或绝对路径的请求；同一 IP 大量尝试不同 `templateFile` 值；模板缓存目录出现异常编译文件。
- 防御：升级 ThinkCMF 到修复版本；按官方修复把 `HomebaseController`/`AdminbaseController` 的 `display`、`fetch` 修饰符改为 protected；`templateFile` 做模板目录白名单与路径规范化；上传目录禁止脚本解析，文件不可被模板引擎包含。
