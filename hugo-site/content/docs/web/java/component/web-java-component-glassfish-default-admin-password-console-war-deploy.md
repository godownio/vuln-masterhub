---
id: web-java-component-glassfish-default-admin-password-console-war-deploy
title: GlassFish 2 默认口令 admin/adminadmin 登录 4848 管理控制台部署 WAR 获取 WebShell（GlassFish 3/4 远程需先启用 Secure Admin）
type: scenario
domain: web
path: web/java/component
technique: glassfish-default-admin-password-console-war-deploy
tags:
- java
- glassfish
- default-password
- admin-console
- war-deploy
- webshell
- '4848'
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1531
  verified_at: '2026-12-22T12:57:20+08:00'
  notes: 已对照原文核对：GlassFish 2 默认 admin/adminadmin、管理控制台 4848、GlassFish 3/4 远程报 Secure Admin must be enabled to access the DAS remotely 与原文一致；控制台部署 WAR 为按原文 GetShell 截图与同类服务器路径的合理推断（原文无文字步骤，置信度 low 合理）；未设置受影响版本（原文无版本区间）；作者名未入卡；外链图未本地化未能核对截图。
url: /docs/web/java/component/web-java-component-glassfish-default-admin-password-console-war-deploy/
draft: false
kb_aliases:
- GlassFish 默认口令
- GlassFish admin adminadmin
- GlassFish 4848 管理控制台
- GlassFish 部署 war getshell
- GlassFish 2 默认密码
---

## 一句话结论

GlassFish 2 的管理控制台默认监听 4848，默认管理账号为 `admin`、密码 `adminadmin`；用默认口令登录后台后可通过控制台部署含 JSP 的 WAR 应用获取 WebShell。GlassFish 3/4 默认只允许本机自动登录，远程访问会报 `Secure Admin must be enabled to access the DAS remotely`，需管理员先启用 Secure Admin 才能远程进入控制台。

## 原理

- GlassFish 的管理控制台（Admin Console）默认端口 4848；GlassFish 2 的默认管理员为 `admin/adminadmin`。
- 管理控制台具备部署应用的权限：登录后上传 WAR 即由容器部署，war 内 JSP 以 GlassFish 进程权限执行。
- GlassFish 3/4 改进了默认安全：未配置管理员时仅本机自动登录；远程访问管理控制台（DAS）需先启用 Secure Admin，否则返回 Configuration Error。
- 原文把 GlassFish 的 GetShell 作为「默认配置 → 后台部署 war」链的一环，与 Tomcat/WebLogic/WebSphere 的同类路径并列。

## 触发条件

- 目标为 GlassFish 2.x，管理控制台 4848 可远程访问；
- 管理员未修改默认口令 admin/adminadmin；
- 攻击者能上传 WAR 并访问部署后的上下文路径。

## 利用步骤

1. 访问 `http://target:4848/`（管理控制台），用 `admin / adminadmin` 登录。
2. 在控制台 Applications → Deploy 上传含 JSP 马的 war 包，指定 context root。
3. 访问 `http://target:8080/<context>/<shell>.jsp` 验证执行。
4. GlassFish 3/4：远程直接访问 4848 会提示 `Secure Admin must be enabled to access the DAS remotely`，默认口令路径不成立，需先由管理员启用 Secure Admin（原文未给绕过）。

## PoC

无完整请求 PoC（原文仅以截图展示 GetShell 过程，截图未本地化）。最小复现：`curl -u admin:adminadmin http://target:4848/` 登录控制台后，用控制台上传 war。

## 变体与关联

- 关联：[[web-java-component-websphere-61-admin-default-war-deploy-webshell]]（WebSphere 默认 admin 登录 9043/9060 控制台部署 WAR）；[[web-java-component-weblogic-console-weak-password-war-deploy-shell]]（WebLogic 7001/console 弱口令部署 WAR）；[[web-java-component-tomcat-manager-basic-weak-auth-war-deploy]]（Tomcat manager 弱口令 + WAR 部署）；
- 边界：GlassFish 3/4 远程默认关闭（Secure Admin 未启用）；默认口令仅适用于未改密的 GlassFish 2；原文未给出控制台部署的具体文字步骤，置信度低。

## 检测与防御

- 修改默认管理员口令；不将 4848 管理控制台暴露公网；
- 限制管理端口来源 IP；监控 4848 的异常登录与部署操作；
- GlassFish 3/4 保持 Secure Admin 未启用（或启用后强口令 + 访问控制）。
