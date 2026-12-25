---
id: web-generic-file-upload-jspgou-admin-resource-manager-upload-webshell
title: JSPGOU 单店版后台「界面 → 资源管理 → 资源列表」上传文件无限制：管理员可上传任意文件（含 JSP）到站点目录 getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: jspgou-admin-resource-manager-unrestricted-upload
tags:
- web
- file-upload
- jspgou
- admin
- webshell
- unrestricted-upload
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T11:09:33+08:00'
  notes: 已对照原文全文与 7 张截图核对：后台『界面 → 资源管理 → 资源列表』（/jeadmin/jspgou/index.do#/resourcelist）、当前目录 /r/gou/www、新建文件/上传文件/新建目录按钮、目录列表 css/images/img/js/mobile/tpl/u、『上传文件可轻松 Getshell 无限制』均与原文/截图一致；原文未给受影响版本区间（『理论通杀该 CMS 所有版本』为笼统表述，v6.0 仅为测试目标版本），affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/靶场名/来源 URL/文章 ID；未在本机复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-jspgou-admin-resource-manager-upload-webshell/
draft: false
kb_aliases:
- JSPGOU 资源管理 Getshell
- JSPGOU 后台上传 webshell
- 资源列表 上传文件
- 界面 资源管理 上传文件
- JSPGOU 任意文件上传
---

## 一句话结论

JSPGOU 单店版 v6.0 后台「界面 → 资源管理 → 资源列表」自带的资源管理功能可直接上传文件，不做后缀/类型限制：拿到管理员会话后，在资源列表当前目录（界面显示 `/r/gou/www`，含 css/images/img/js/mobile/tpl/u 等目录）点「上传文件」上传 JSP 即落地 WebShell（附近还有「新建文件」「新建目录」按钮），是组合链的最后一步 GetShell。

## 原理

- **后台内置资源管理（文件管理器）**：导航「界面 → 资源管理 → 资源列表」，URL 形如 `/jeadmin/jspgou/index.do#/resourcelist`；顶部按钮「新建文件 / 上传文件 / 新建目录」，界面显示当前目录 `/r/gou/www`。
- **上传无限制**：该功能对上传文件不做扩展名/内容类型校验（「无限制」），可上传任意文件（含 `*.jsp`）到当前目录；结合 Tomcat 等能解析 JSP 的容器即可 GetShell。
- **入口门槛**：需要管理员会话（后台权限）。原文的链条：前台存储型 XSS 偷 sessionKey → Burp 响应体替换登陆为管理员 → 本卡。
- 原文评价：「通过后台=>界面=>资源管理=>上传文件可轻松Getshell 无限制」。

## 触发条件

- 已获得 JSPGOU 管理员会话（后台权限）。
- 后台资源管理允许上传任意类型文件，且上传目录位于 Web 可访问/可解析的路径。
- 服务器/容器能解析上传的脚本类型（如 Tomcat 解析 JSP）。

## 利用步骤

1. （前置）通过前台存储型 XSS 偷 sessionKey + 登录响应替换拿到管理员会话（见关联）。
2. 进入后台：界面 → 资源管理 → 资源列表（`/jeadmin/jspgou/index.do#/resourcelist`）。
3. 在当前目录（界面显示 `/r/gou/www`）点「上传文件」，选择 JSP WebShell 上传（也可用「新建文件/新建目录」）。
4. 访问上传后的 JSP 路径执行命令，GetShell。

## PoC

无自动化 PoC，界面路径与截图要点：

```text
后台导航：界面 → 资源管理 → 资源列表
页面按钮：新建文件 / 上传文件 / 新建目录
当前目录：/r/gou/www   （列表：css images img js mobile tpl u）
操作：上传文件 → 选择 jsp webshell → 上传 → 访问 webshell
```

## 变体与关联

- 前置进入管理员：[[web-generic-auth-login-response-replace-stolen-sessionkey-admin]]、[[web-generic-xss-jspgou-product-consultation-stored-localstorage-sessionkey-theft]]
- 同类后台文件管理器上传/编辑 getshell：[[web-generic-file-upload-dedecms-v6-file-manager-unfiltered-php]]、[[web-generic-file-upload-jspxcms-filemanager-zip-slip-war-webapps-getshell]]、[[web-generic-file-upload-mrcms-file-manager-jspf-traversal-webshell]]
- 变体：资源管理的「新建文件 / 新建目录」同样可用于直接写脚本；上传成功后的访问路径由当前目录决定。

## 检测与防御

- 上传按后缀/内容白名单校验，文件名服务端随机化；上传目录禁止脚本解析或移出 webroot。
- 后台文件管理功能限管理员并记录审计日志；最小权限。
- 检测：资源管理目录出现新的 `.jsp` 文件；后台上传接口出现 webshell 特征。
