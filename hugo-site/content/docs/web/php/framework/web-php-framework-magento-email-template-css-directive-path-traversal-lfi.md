---
id: web-php-framework-magento-email-template-css-directive-path-traversal-lfi
title: Magento 邮件模板 {{css file="..."}} 指令路径遍历：cssDirective → getCssFilesContent 不做 ../ 校验，低权限管理员读任意本地文件并回显进模板
type: scenario
domain: web
path: web/php/framework
technique: magento-email-template-css-directive-path-traversal-lfi
tags:
- web
- php
- magento
- cms
- e-commerce
- lfi
- path-traversal
- file-read
- email-template
- low-privilege-admin
cve: []
severity: high
confidence: high
status: verified
affected_versions: < 2.3.0, < 2.2.7, < 2.1.16
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1365
  verified_at: '2026-12-18T14:56:34+08:00'
  notes: 已对照原文全文核对：cssDirective（getParameters 取 file 参数）与 getCssFilesContent（createAsset 后 isExist→readFile / getContent）代码与原文一致，全程无 ../ 校验；PoC {{css file="../../../../../../../../../../../../../../../etc/passwd"}} 与原文一致。affected_versions 按原文所写补丁版本 2.3.0/2.2.7/2.1.16 保留 < 2.3.0, < 2.2.7, < 2.1.16。原文无 CVE。dedup 仅自身命中，related 仅为同篇另一漏洞卡与 Magento 其他 sink，非同链；无比赛名/来源残留。
url: /docs/web/php/framework/web-php-framework-magento-email-template-css-directive-path-traversal-lfi/
draft: false
kb_aliases:
- Magento 邮件模板 LFI
- Magento css 指令路径遍历
- Magento {{css file=}}
- Magento 低权限管理员 本地文件读取
- Magento 2 文件读取 邮件模板
- Magento 模板指令 任意文件读取
---

## 一句话结论

Magento 邮件模板支持 `{{css file="路径"}}` 指令把 CSS 文件内容嵌入邮件；`cssDirective()` 解析出 `$params['file']` 后交给 `getCssFilesContent([$file])` → `_assetRepo->createAsset($file, $designParams)` → 按 `pubDirectory->isExist()` 走 `readFile` 或 `asset->getContent()` 读取文件，全程不检查 `../` 等路径遍历字符。能创建/编辑邮件模板的低权限管理员（Marketing 用户）新建模板并写入 `{{css file="../../../../../../../../../../../../../../../etc/passwd"}}`，触发模板渲染即可把服务器任意可读本地文件读进模板输出。

## 原理

- **邮件模板指令**：Magento 邮件模板允许 `{{...}}` 指令，`{{css file="..."}}` 负责把 CSS 文件内容加载进邮件。处理入口 `cssDirective($construction)`：
  - `$params = $this->getParameters($construction[2]); $file = isset($params['file']) ? $params['file'] : null;`（纯文本模式 `isPlainTemplateMode()` 时直接返回空）；
  - `$css = $this->getCssProcessor()->process($this->getCssFilesContent([$params['file']]));`；
  - 有内容则返回 `$css` 直接进入邮件模板输出。
- **无路径校验**：`getCssFilesContent(array $files)` 对每个文件调 `$this->_assetRepo->createAsset($file, $designParams)` 得到 asset，`$pubDirectory = $this->getPubDirectory($asset->getContext()->getBaseDirType());`，若 `$pubDirectory->isExist($asset->getPath())` 就 `$pubDirectory->readFile($asset->getPath())`，否则 `$asset->getContent()` —— 两个函数都不检查 `../`，所以 `file` 参数里的相对路径会一路穿越到文件系统任意位置。
- **回显**：读取内容被当作 CSS 放进模板（非 plain 模板渲染时出现在输出里），可用报错/渲染后的模板页面读回。
- **为什么成立**：低权限管理员拥有 Email Template 编辑权限即可控制指令参数；指令到文件读取之间缺少白名单/规范化校验；服务进程可读 `/etc/passwd`、`env.php` 等配置文件。

## 触发条件

- Magento 2（原文：补丁在 2.3.0、2.2.7、2.1.16 发布，之前版本受影响）。
- 攻击者有创建/编辑 Email Template 的低权限管理员账号（如 Marketing 用户）。
- 模板以非 plain text 模式渲染，且攻击者能触发该模板渲染/预览（原文只说创建模板触发）。
- 服务进程对目标文件有读权限。

## 利用步骤

1. 用低权限管理员登录后台。
2. 新建 Email Template，在模板内容中写入 `{{css file="../../../../../../../../../../../../../../../etc/passwd"}}`（路径可按当前模板/发布目录深度增减 `../` 层数）。
3. 保存并触发模板渲染/预览，指令读到文件内容并作为 CSS 输出到模板结果中。
4. 逐文件读取配置/凭据（如 `app/etc/env.php`、`local.xml` 等）。

## PoC

```text
{{css file="../../../../../../../../../../../../../../../etc/passwd"}}
```

## 变体与关联

- 关联：[[web-php-framework-magento-product-layout-xml-fetchview-traversal-phtml-rce]]（同一篇文章的另一个漏洞：产品 Design 布局 XML 调 fetchView 路径遍历 + 上传 phtml → RCE）；[[web-php-framework-symfony-debug-profiler-open-arbitrary-file-read]]（框架调试接口任意文件读）；[[web-generic-file-inclusion-template-substring-check-dotdot-read-write]]（模板路径只做子串检查被 ../ 绕过）。
- 变体：`{{css}}` 指令不是唯一能读文件的模板指令（如 `{{var}}`、`{{block}}` 等由同一模板过滤器链处理，审计 `getParameters`/`getCssFilesContent` 类似的无校验 file 参数）；绝对路径或不同深度 `../` 都试；推送到邮件/预览页面的回显点随部署而异。
- 防御：升级到 2.3.0 / 2.2.7 / 2.1.16；`cssDirective` / `getCssFilesContent` 对 `file` 做 `realpath` 归一化并限制在 `pub/static` 等 CSS 白名单目录内；限制 Marketing 角色对 Email Template 的编辑权限；最小权限运行 PHP 进程。

## 检测与防御

- 检测：Email Template 内容出现 `{{css` 且参数含 `../` 或绝对路径；模板渲染请求触发对 `/etc/passwd`、`env.php` 等非常规文件的读取（文件访问日志/opcache 追踪）；低权限管理员账号新增/修改邮件模板。
- 防御：升级修复版本；对指令中的文件参数做白名单 + `realpath` 前缀校验、禁止 `..`；限制低权限管理员的模板编辑权限；敏感文件权限收紧（web 进程不可读 `env.php` 之外的凭据）；错误信息不回显文件内容/路径。
