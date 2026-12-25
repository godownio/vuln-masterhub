---
id: web-generic-xss-installer-company-name-stored
title: 安装向导「公司名称」未编码回显：<script>alert(1)</script> 写入后登录页持久弹窗
type: scenario
domain: web
path: web/generic/xss
technique: installer-company-name-stored-xss
tags:
- web
- xss
- stored-xss
- php
- installer
- cms
- zentao
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V888
  verified_at: '2026-11-17T03:41:59+08:00'
  notes: 已对照原文与图片核对：img/02-06 定位 module/install/lang/zh-cn.php 的 $lang->install->company 与 step4.html.php 未编码 echo；img/07-09 公司名称填 <script>alert(1)</script> 后访问 /z/z/www/index.php?m=user&f=login 弹窗 1。据 img/03 zentao.net 与后续 zentaosid 判定产品为禅道 ZenTao，已在卡内补充；原文称写入数据库，属存储型。未验证点：安装向导锁定后未授权触达性因环境而异。
url: /docs/web/generic/xss/web-generic-xss-installer-company-name-stored/
draft: false
kb_aliases:
- 安装向导存储型XSS
- 公司名称 XSS
- installer company XSS
- 安装页 lang 变量输出
- 建站系统安装 XSS
- 禅道安装向导 XSS
---

## 一句话结论

PHP 应用（本例为禅道 ZenTao，安装模块 `module/install/`）安装向导的「公司名称」字段被原样保存（原文称写入数据库），并在安装步骤页/登录页通过 `<?php echo $lang->install->company;?>` 这类未转义输出回显；安装时填入 `<script>alert(1)</script>`，之后访问登录页即持久弹窗（存储型 XSS）。

## 原理

- 安装向导收集站点信息（公司名称、管理员帐号/密码等），模板 `module/install/view/step4.html.php` 中直接把语言/配置变量输出到 HTML：
  ```php
  <th class="..."><?php echo $lang->install->company;?></th>
  ```
  同一安装模块的 `module/install/lang/zh-cn.php` 中 `$lang->install->company = '公司名称';` 说明该变量既被当作表单标签，也与保存后的站点名称共用。
- 安装提交的公司名称没有经过 `htmlspecialchars` 等输出编码就进入页面。攻击者（安装阶段的操作者，或在安装未完成/可重装的目标上）提交 HTML 标签，内容被持久保存，随后所有渲染该字段的页面（如 `index.php?m=user&f=login` 登录页）都会执行脚本。
- 代码审计定位方法：审计工具中按界面文案（“公司名称”）做全局内容搜索，命中文案定义后找变量名，再搜 `echo $变量` 找输出点；输出点没有编码函数即疑似 XSS，实战验证弹窗即可确认。
- 危害取决于谁能触达安装流程/该字段：安装向导未锁定时可被未授权写入；安装完成后字段通常只有管理员可改，但脚本会对所有访问登录页的用户（含管理员）执行。

## 触发条件

- 目标使用带 Web 安装向导的 PHP 建站系统，安装步骤中的站点/公司名称等字段被保存并回显。
- 回显点未做 HTML 实体编码（模板中直接 `echo` 变量）。
- 攻击者能提交安装表单或在后台修改该字段；被写入的值被其他页面（登录页等）复用输出。

## 利用步骤

1. 进入安装向导“设置帐号”步骤，表单中有“公司名称”等可自定义字段。
2. 用审计工具全局搜索界面文案“公司名称”，定位语言包与模板文件，例如 `module/install/lang/zh-cn.php` 与 `module/install/view/step4.html.php`。
3. 跟踪变量 `$lang->install->company` 的输出点：模板里直接 `<?php echo $lang->install->company;?>`，无 `htmlspecialchars`。
4. 在公司名称输入 `<script>alert(1)</script>` 并保存完成安装。
5. 访问安装完成后的页面（本例 `index.php?m=user&f=login`），脚本被持久触发，弹出 1，证明存储型 XSS。

## PoC

```text
表单字段：公司名称 = <script>alert(1)</script>
保存后访问：/index.php?m=user&f=login&referer=<...>
浏览器弹窗：127.0.0.1 显示 1
```

```php
<!-- module/install/view/step4.html.php 中的未编码输出 -->
<th class="..."><?php echo $lang->install->company;?></th>
```

## 变体与关联

- 变体：安装向导中的站点名称/版权信息/自定义标题等同类字段，只要保存后未编码回显均可复现；输出点可能在登录页 `<title>`、页脚或安装完成页。
- 变体：后台“站点设置”修改同类字段可造成对管理员/访客的存储型 XSS（后台字段低权可写时危害升级）。
- 关联：[[web-generic-xss-yxcms-html-in-html-out-decode-stored-xss]]——入库实体化、输出再解码导致存储型 XSS。
- 关联：[[web-generic-xss-spring-rbac-user-dept-name-stored]]——低权写入、管理员查看触发的存储型 XSS。
- 边界：输出点做了 HTML 编码、或字段保存时被过滤（实体化/白名单）则失效。

## 检测与防御

- 所有输出统一做上下文相关编码（HTML 实体、属性/JS 上下文）；安装向导模板同样不能例外。
- 安装完成后锁定 install 目录/流程；站点名称等配置字段做输入校验与输出编码。
- 检测：安装参数中出现 `<script`、`onerror=`、`<svg` 等标签；配置值在登录页/安装页被原样输出。
