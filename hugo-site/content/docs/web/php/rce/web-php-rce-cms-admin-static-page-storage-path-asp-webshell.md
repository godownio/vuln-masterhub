---
id: web-php-rce-cms-admin-static-page-storage-path-asp-webshell
title: CMS 后台静态页生成设置改「自定义静态页面存储主路径」为 1.asp + 文章正文放木马 → 重新生成静态页面即写 ASP WebShell（后台弱口令 → 任意后缀静态文件生成）
type: scenario
domain: web
path: web/php/rce
technique: cms-admin-static-page-storage-path-asp-webshell
tags:
- web
- php
- cms
- rce
- webshell
- static-page
- admin
- file-write
- asp
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1507
  verified_at: '2026-12-22T05:49:46+08:00'
  notes: 已对照原文正文核对：弱口令进后台、生成静态站、自定义静态页面存储主路径改为 1.asp、文章正文放木马、重新生成静态页面 GetShell、82 端口不支持 aspx/不能执行 cmd/不能跨目录到 umail 均与原文一致；卡内未写 CMS 产品名（原文正文亦未给出，图片未落盘）；PoC 段已注明仅为流程摘要、未依赖图内独有细节；confidence low、未设 affected_versions；dedup 仅自身 duplicate，related 为其它后台写文件卡，非同链；路径沿用 web/php/rce 现有节点（无 ASP 专层）。
url: /docs/web/php/rce/web-php-rce-cms-admin-static-page-storage-path-asp-webshell/
draft: false
kb_aliases:
- 静态页面存储主路径 1.asp
- 生成静态站 GetShell
- 后台静态生成 webshell
- 静态页生成任意后缀
- 自定义静态页面路径 木马
- CMS 后台弱口令 静态页 getshell
---

## 一句话结论

CMS 后台（原文经弱口令进入）有一个「生成静态站」的功能，其「自定义静态页面存储主路径」决定生成的静态文件名/路径；攻击者把它改成 `1.asp`，再编辑一篇文章、正文放入木马代码，点「重新生成静态页面」——静态生成器把文章内容当作静态文件写到 `1.asp`，该文件落在 Web 目录、以 `.asp` 后缀被服务器解析执行，直接 GetShell。

## 原理

- **入口是后台的可配置生成路径**：CMS 后台的静态页生成器把文章渲染成「静态页」写盘；文件名/落点来自后台设置项（原文设置项名：「自定义静态页面存储主路径」）。把该项从默认的 html 路径改成 `1.asp`，生成出来的就不再是普通静态页，而是可被 Web 容器解析的服务器脚本。
- **内容可控**：攻击者此时已是后台用户，可编辑文章正文；把 ASP 木马（`<% … %>` 一段）写进文章，生成静态页时正文被原样写进 `1.asp`。
- **为什么能执行**：生成结果以 `.asp` 后缀落在 Web 目录（原文 82 端口的站点），IIS 等容器按 ASP 解析其中的脚本；原文该服务器不支持 aspx、不能执行 cmd，所以选择 `1.asp` + ASP 木马刚好可用。
- **同类的本质**：不是上传/模板漏洞，而是「后台可控输出路径/后缀的静态生成 → 任意文件写（任意内容） → 任意脚本后缀落盘 → WebShell」。
- **原文限制**：原文未给出该 CMS 的名称/版本；只说该 82 端口服务器不支持 aspx、不能执行 cmd、不能跨目录到 umail。

## 触发条件

- 已进入 CMS 后台（原文为弱口令进后台）。
- 后台存在可配置输出文件路径/文件名/后缀的「生成静态站」类功能（原文为「自定义静态页面存储主路径」）。
- 目标 Web 容器支持所改后缀的脚本解析（原文选 `.asp`；该机不支持 `.aspx`）。
- 攻击者可在后台编辑文章正文（放入木马）。

## 利用步骤

1. 弱口令等进入 CMS 后台。
2. 找到「生成静态站」/静态页面设置，把「自定义静态页面存储主路径」改为 `1.asp`。
3. 编辑一篇文章，正文放入 ASP 木马代码（按目标站点路径/执行条件写），保存。
4. 点「重新生成静态页面」（或等其生成）。
5. 访问生成的 `http://<host>:82/1.asp`（或对应路径）连接 WebShell。

## PoC

无原文可复现 PoC：CMS 名称、生成功能菜单路径与木马代码原文未写出（相关界面在未下发的图片里）。原文流程：

```text
弱口令进后台 → 生成静态站 → 「自定义静态页面存储主路径」改为 1.asp
→ 编辑文章正文放入木马 → 重新生成静态页面 → 访问 1.asp 即 GetShell
```

## 变体与关联

- [[web-php-rce-dedecms-makehtml-homepage-position-file-write]]：DedeCMS 后台 makehtml_homepage 的 `position` 路径穿越写 tags.php（同类「后台生成静态 → 任意文件写」）。
- [[web-php-rce-dedecms-v6-column-freelist-field-php-page]]、[[web-php-rce-dedecms-v6-template-rand-string-mix-param-file-write]]：DedeCMS 其它后台写文件 getshell 变体。
- 变体：输出路径可改时也可写成 `.php`/`.aspx` 等任意支持的脚本后缀，或写到其它目录覆盖文件；若设置只能填「文件名」也可以改成 `1.asp` 同一思路。

## 检测与防御

- 后台操作审计：静态页生成设置（存储路径/文件名/后缀）被改成脚本后缀；文章正文出现 `<%`、`eval`、`request(` 等特征。
- 文件完整性：Web 目录出现非预期的 `.asp`/`.php` 静态生成文件；静态生成目录禁止脚本执行（IIS 关闭脚本解析、Nginx location 限制）。
- 权限：后台强口令/二步验证；不使用默认弱口令；静态生成配置项做白名单（路径、后缀固定）。
- 审计/排查：批量检查静态生成目录下是否存在与文章标题无关的脚本文件。
