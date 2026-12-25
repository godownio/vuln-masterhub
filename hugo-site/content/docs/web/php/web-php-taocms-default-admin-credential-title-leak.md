---
id: web-php-taocms-default-admin-credential-title-leak
title: taoCMS 后台默认口令泄露：登录页源码 title 属性写明"默认为admin/默认为tao"，直接登录后台
type: scenario
domain: web
path: web/php
technique: taocms-default-admin-credential-login-page-title-disclosure
tags:
- php
- cms
- taocms
- default-credential
- weak-password
- information-disclosure
- backend
- initial-access
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1072
  verified_at: '2026-12-11T18:00:54+08:00'
  notes: 已对照全文与14张图片核对：图01源码确认title="默认为admin"/"默认为tao"与表单提交目标admin.php；已按图修正隐藏字段与PoC(action=frame/ctrl=checkUser，原稿写反)；图02/03确认后台新建test.php与蚁剑连接，图04/11/14确认flag与域信息；未实际复跑登录
url: /docs/web/php/web-php-taocms-default-admin-credential-title-leak/
draft: false
kb_aliases:
- taoCMS 默认口令
- 默认为admin 默认为tao
- 登录页源码泄露默认密码
- input title 属性泄露凭据
- taoCMS 后台弱口令
---

## 一句话结论

taoCMS 后台登录页 `/admin/admin.php?action=frame&ctrl=login` 的表单源码中，用户名输入框带 `title="默认为admin"`、密码输入框带 `title="默认为tao"`，把默认管理员账号与口令直接暴露给任何查看页面源码的人；目标未改默认口令时，用 `admin`/`tao` 即可登录后台，进而使用后台文件管理新建 PHP 文件写入 Webshell（该后台任意文件写能力另有卡片覆盖）。

## 原理

- **源码泄露默认值**：taoCMS 登录模板在 `<input name="name" ... title="默认为admin">` 与 `<input type="password" ... title="默认为tao">` 中把安装默认值写进了 HTML 属性。title 属性在浏览器中悬停即显示，且查看源码/开发者工具时完整可见；这是开发者留给部署者的提示，但生产环境未移除。
- **默认口令未强制轮换**：taoCMS 安装后管理员账号固定为 `admin`、口令默认为 `tao`，系统不强制首次登录修改口令，管理员常直接沿用，导致"源码提示 + 默认值仍有效"直接构成认证绕过式的初始访问。
- **后续利用**：进入后台即可用其文件管理功能在 Web 根新建/写入 `.php` 文件（`File::create`/`File::save` 路径可控且不校验扩展名），形成命令执行 WebShell；该后台文件写入链已有独立卡片详述，本卡只负责前段的默认口令入口。
- 该问题与漏洞利用无关，属于产品默认配置与信息暴露叠加：即使不看源码，按产品默认口令字典尝试 `admin/tao` 同样成立，源码泄露只是让这一默认值变得"自证"。

## 触发条件

- 目标为 taoCMS（登录入口 `/admin/admin.php?action=frame&ctrl=login`），管理员仍使用默认口令 `admin`/`tao`。
- 登录页可匿名访问（无需前置认证），后台未启用验证码、登录失败锁定或 IP 白名单等额外限制。
- 后台具备文件管理/模板编辑等可写文件的功能（用于后续 Getshell）。

## 利用步骤

1. 访问后台登录页 `http://target/admin/admin.php?action=frame&ctrl=login`。
2. 查看网页源码（右键/开发者工具），在登录表单中发现 `title="默认为admin"` 与 `title="默认为tao"`，得到默认账号口令。
3. 提交 `name=admin&pwd=tao`（表单 `action="admin.php"`，另有隐藏字段 `action=frame`、`ctrl=checkUser`，按页面实际字段提交）登录后台。
4. 登录成功后进入「文件管理」，在 Web 根新建 `test.php` 并写入 WebShell 内容，浏览器/蚁剑访问验证执行（后台文件操作细节见关联卡）。
5. 若默认口令已改，可将 `admin/tao` 及产品默认口令作为字典项进入常规弱口令尝试流程，但本卡的确定性入口点是"源码直接泄露的默认值"。

## PoC

登录页源码关键片段：

```html
<input name="name" type="text" title="默认为admin" id="loginname" tabindex="1">
<input name="pwd"  type="password" title="默认为tao" id="loginpwd" tabindex="2">
```

登录请求（字段名以目标模板为准）：

```http
POST /admin/admin.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<session>

name=admin&pwd=tao&action=frame&ctrl=checkUser
```

## 变体与关联

- 同 CMS 的后台文件管理任意文件读写删（`File::create/save/download/del`）、分类缓存数组包含、config 写入转义逃逸等 Getshell 链均已独立成卡，本卡是它们的初始访问前置。
- 通用审计点：登录/安装页面的 HTML 注释、placeholder、title 属性、JS 变量中常残留默认账号、测试账号、内网地址；渗透测试中应习惯性查看页面源码而非只看渲染结果。
- 与产品默认口令字典攻击的关系：本场景是"泄露让默认值可确认"，字典攻击是"盲试默认值"；二者触发条件相同（默认口令未改），可互为补充。

## 检测与防御

- 安装/初始化流程强制设置新口令并删除所有默认账号提示；登录模板中不得保留 `title`/注释形式的默认值。
- 对后台启用验证码、登录失败锁定、异常 IP 告警与 MFA；默认口令在首次登录时强制修改。
- 资产侧排查：对使用 taoCMS 的站点批量检查登录页源码是否含 `默认为` 关键字，并尝试默认口令（授权前提下）。
- 日志侧：监控对 `/admin/admin.php` 使用 `admin` 账号的登录尝试与失败频率，以及登录成功后立即访问文件管理/新建 .php 文件的行为。
