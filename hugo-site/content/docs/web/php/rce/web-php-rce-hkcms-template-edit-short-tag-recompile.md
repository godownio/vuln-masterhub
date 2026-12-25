---
id: web-php-rce-hkcms-template-edit-short-tag-recompile
title: HkCms 后台模板编辑 PHP 短标签绕过语法黑名单：写入 <?= 代码触发模板重编译执行
type: scenario
domain: web
path: web/php/rce
technique: hkcms-template-edit-php-short-tag-bypass
tags:
- php
- cms
- hkcms
- template
- file-write
- filter-bypass
- short-tag
- rce
- admin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1058
  verified_at: '2026-12-11T02:58:17+08:00'
  notes: 已对照原文与20张图核对：editTheme仅允许html等后缀、黑名单拦截<?php/{php/{:phpinfo、content=<?= phpinfo();未命中、保存成功、前台show_product渲染回显phpinfo均一致；dedup top候选为ljcms Smarty模板链，非同一链；原文未写版本未填affected_versions
url: /docs/web/php/rce/web-php-rce-hkcms-template-edit-short-tag-recompile/
draft: false
kb_aliases:
- HkCms 模板编辑 RCE
- editTheme 短标签绕过
- 模板内容 PHP 过滤绕过
- <?= phpinfo()
- 模板重编译 RCE
- 后台模板 GetShell
- Appcenter 模板编辑
---

## 一句话结论

HkCms 后台「Appcenter」的模板编辑功能（`editTheme`）只允许模板文件后缀为 ini/html/json/js/css，并对 html 内容用黑名单拦截 `<?php`、成对的 `<?`+`?>`、`{php`、`{:phpinfo` 等 PHP 语法；但 PHP 短 echo 标签 `<?= phpinfo();`（无 `?php` 字面量、无闭合 `?>`）不命中任何一条规则，保存后模板文件 mtime 变化触发模板引擎重新编译（`file_get_contents` 读模板 → 编译写入缓存 → 执行），访问对应前台页面即执行任意 PHP 代码。

## 原理

- **功能与限制**：后台模板编辑接口按 `filename` 定位模板文件，检查扩展名 ∈ {ini, html, json, js, css}，并将 `path` 各段限制为 `alphaDash`、校验最终路径以模板根为前缀（防目录穿越）。对 `.html` 内容额外做 PHP 语法黑名单：
  - `#<([^?]*)\?php#i`：`<` 与非 `?` 字符后接 `?php`；
  - `#<\?#i` **且** `#\?>#i`：同时出现 `<?` 与 `?>` 才拦截；
  - `#\{php#i`、`#\{:phpinfo#i`：模板引擎的 `{php` / `{:phpinfo` 标签。
- **绕过点**：`<?= phpinfo();`（PHP 短 echo 标签）中：`<` 后是 `?=` 而不是 `?php`，第一条不匹配；只有 `<?` 没有 `?>`，第二条要求两者同时出现也不匹配；不含 `{php`/`{:phpinfo`，后两条不匹配。PHP 5.4 起 `<?=` 恒可用（不受 `short_open_tag` 影响），模板编译后等价于 `echo phpinfo();`。
- **重编译执行链**：控制器 `show()` 渲染时调用 `$this->view->fetch('show/'.$template[0])` → 模板引擎 `fetch()` 计算模板缓存文件名，`checkCache` 发现模板文件已更新（缓存失效）→ `file_get_contents($template)` 读取被篡改的模板 → `compiler()` 把内容编译成 PHP 缓存文件 → `storage->read($cacheFile, $this->data)` 引入并执行 → `<?=` 中的代码在渲染时执行。因此只要模板文件内容被改动，无需等待缓存过期，下一次访问页面即触发。
- **黑名单 vs 语义缺口**：该防护思路是“匹配已知危险片段”，而 PHP 执行入口远不止 `<?php`：短 echo 标签、模板引擎自身的标签语法都是等价的执行入口；黑名单天然漏掉未列举的等价形式。
- **前提**：需要已登录后台管理员会话（模板编辑入口）；但这是“后台被设计为不得引入 PHP 代码”的安全边界，绕过使其从内容编辑升级为 Web 用户任意代码执行，后续可写 webshell、读配置/数据库、横向。

## 触发条件

- 目标为含该 Appcenter 模板编辑逻辑的 HkCms 版本，攻击者已获得后台管理员会话（CSRF token 有效）。
- 可编辑的模板文件为 `html` 且会被前台页面渲染（如商品详情模板 `show_product.html`）。
- `<?=` 短标签在目标 PHP 环境中可用（PHP ≥ 5.4 恒可用）。
- 模板引擎按文件 mtime/内容变化重编译缓存（本例成立）；若缓存永不失效或需手动清缓存，则需额外触发。

## 利用步骤

1. **确认模板与渲染入口**：后台模板编辑器中查看默认模板目录结构，确定前台会渲染的模板（如 `show/show_product.html`），并找到对应前台 URL（如 `/index.php/index/show?id=<文章id>&catname=<栏目>`）。
2. **构造绕过内容**：把模板内容改为 `<?= phpinfo();`（验证阶段）或任意 PHP 代码，不包含 `?php`、不成对出现 `?>`。
3. **提交保存**：向 `POST /admin.php/appcenter/editTheme.html` 发送表单（`name=default&t=tpl&old_path=/show&path=/show&filename=show_product.html&content=...&__token__=<csrf>`）。
4. **触发重编译**：访问渲染该模板的前台页面，模板 mtime 变化使缓存失效，`file_get_contents` 读取新内容并编译执行，页面回显 phpinfo 或命令输出。
5. **升级利用**：改为写入 webshell 代码或命令执行语句，按需读取配置、数据库口令，进一步横向。

## PoC

```http
POST /admin.php/appcenter/editTheme.html HTTP/1.1
Host: <target>
Cookie: <admin session>
Content-Type: application/x-www-form-urlencoded
X-Requested-With: XMLHttpRequest

name=default&t=tpl&old=show_product.html&old_path=%2Fshow&path=%2Fshow&filename=show_product.html&content=%3C%3F%3D+phpinfo()%3B&__token__=<csrf>
```

```text
# 保存成功后访问该模板渲染的前台页面
GET /index.php/index/show?id=<文章id>&catname=<栏目>
# 页面输出 PHP 信息页，证明模板内代码被执行
```

说明：原文在本地环境完整复现（修改模板保存成功、访问商品详情页回显 phpinfo）；验证时使用 phpinfo 无危害载荷。

## 变体与关联

- **同黑名单的其它等价入口**：模板引擎标签 `{php}`/`{:` 系列中未被列入黑名单的函数调用形式（原文只拦 `{php` 与 `{:phpinfo`），思路与短标签一致——找未列举的执行语法。
- **模板写入类 RCE**：zip 模板包上传、模板重命名、模板应用写文件等见 [[web-generic-file-upload-php-mall-theme-zip-html-template-php-rce]]、[[web-php-rce-cmseasy-cve-2021-42643-template-save-file-write]]、[[web-php-rce-cms-template-mb-newline-inject-htaccess-sethandler-getshell]]。
- **关联**：后台其他“内容过滤”绕过最终落到文件写/模板编译的场景，可与上传、缓存投毒组合。
- **边界**：无后台权限时不可用；模板文件非 html 或不被渲染、模板缓存机制不随文件变化失效、`<?=` 被禁用（PHP < 5.4 且 short_open_tag=Off）时链不成立。

## 检测与防御

- **文件监控**：监控模板目录内 html 文件的内容变化（尤其新增 `<?`、`=`、`{:` 等标记），与发布基线比对；模板文件修改应只允许通过受控发布流程。
- **权限**：生产环境禁用后台在线模板编辑，或改为“只读展示”；模板编辑接口加二次认证与变更审计。
- **过滤加固**：模板内容校验改为白名单/语义级（编译前解析 AST，拒绝任何 PHP 执行语义），而不是正则黑名单；至少同时拦截 `<?=`、`<%`、`{:` 等全部等价入口。
- **检测**：审计日志中出现对 `appcenter/editTheme` 的模板内容提交且包含 `<?` 序列；随后前台页面出现 `phpinfo`/异常输出；结合 webshell 告警。
- **响应**：还原模板文件与缓存、清除编译缓存、轮换数据库口令、排查模板变更后的全部访问与文件落地。
