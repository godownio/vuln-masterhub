---
id: web-java-component-resin-admin-console-ssl-deploy-war-webshell
title: Resin 管理后台（resin-admin）部署 WAR：默认仅本机访问（resin_admin_external=false）、密码 MD5+Base64/SSHA 不可逆、Resin 4 需先启用 HTTPS 8443 才能 Web Deploy
type: scenario
domain: web
path: web/java/component
technique: resin-admin-console-ssl-deploy-war-webshell
tags:
- java
- resin
- resin-admin
- war-deploy
- webshell
- console
- https
- weak-password
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1536
  verified_at: '2026-12-22T14:51:49+08:00'
  notes: 已对照原文及关键截图核对；resin_admin_external、密码哈希、HTTPS 8443 与部署 URL 均与原文及截图一致
url: /docs/web/java/component/web-java-component-resin-admin-console-ssl-deploy-war-webshell/
draft: false
kb_aliases:
- Resin 管理后台 部署 war
- resin-admin Deploy new application
- resin_admin_external
- Resin 4 resin.properties https 8443
- Resin 密码 PasswordDigest
- Resin SSHA admin_password
- Resin webapps 自动部署
- Resin 后台 getshell
---

## 一句话结论

Resin 的管理后台默认只允许本机访问（`resin.conf` 里 `<resin:set var="resin_admin_external" value="false"/>`，改 `true` 才能外部访问），管理员密码在配置里以不可逆哈希保存（Resin 3 为 MD5+Base64 的 `PasswordDigest`，Resin 4 为 `{SSHA}`），拿到配置文件也解不出口令；在能进后台的前提下，Resin 4 的 resin-admin 远程部署（Web Deploy WAR）必须走 SSL（`https://host:8443/resin-admin/...`，而 `resin.properties` 里 `# https : 8443` 默认被注释，需取消注释启用 HTTPS），部署成功访问 `/<上下文>/<jsp>` 即得 webshell；Resin 3 则把 WAR 放进 `webapps` 目录会自动部署。

## 原理

- **默认仅本机访问**：`resin.conf`/`resin.xml` 里 `resin_admin_external` 默认为 `false`，禁止外部 IP 访问管理后台；只有改成 `true` 才能远程访问 resin-admin。
- **密码哈希不可逆**：Resin 3 管理密码存为 `PasswordDigest`（`com.caucho.server.security.PasswordDigest`，MD5+Base64，例如 admin 加密后形如 `yCGkvrQHY7K8qtlHsgJ6zg==`，并不是 admin 的 base64 `YWRtaW4=`）；Resin 4 改为 SSHA（`admin_password : {SSHA}XwNZqf8vxNt5BJKIGyKT6WMBGxV5OeIi`）。所以即使读到配置文件也无法直接还原登录口令。
- **Resin 4 的 Web Deploy 要 SSL**：resin-admin 的 Deploy 页提示 "Actions can only be performed on a local server and over a secure connection (SSL)"，部署动作只能在本地且经 SSL 执行；`conf/resin.properties` 默认 `# https : 8443` 被注释（8443 未开），取消注释后才能在 HTTPS 上进入后台执行 Web Deploy。
- **部署流程**：登录 resin-admin（`https://host:8443/resin-admin/index.php?q=deploy&s=0`）→ Deploy new application → 选择 `.war` → 填 Name（上下文根）→ Deploy → 应用部署成功（Resin 4.0.0 起支持向集群共享仓库远程部署）→ 访问 `http://host:8080/<上下文>/<jsp>`。
- **Resin 3**：需手动配置 `web-app-deploy`；最省事的办法是把 WAR 放进 `webapps` 目录（如 `resin-pro-3.1.13/webapps`），运行中也会自动部署，不影响已有应用。
- **配置定位**：`resin.conf`（3.1.x）/ `resin.xml`（4.0.x）是主配置（类似 Tomcat 的 server.xml）；搜 `database` 找数据源、搜 `host` 找域名绑定与 `root-directory`、搜 `management` 找管理口令配置。
- **为什么成立**：resin-admin 的 Deploy 是正常的管理能力，拿到后台访问权并满足 SSL 条件后即可上传任意 WAR；Resin 3 的 webapps 目录自动部署则把"能写该目录"直接变成"能部署应用"。

## 触发条件

- 目标为 Resin（Resin 3.1.x / 4.0.x；原文测试 resin-pro-4.0.28 与 resin-pro-3.1.13）。
- 已有管理后台凭据（弱口令/泄露），且 `resin_admin_external=true`（默认 false，远程不可访问）。
- Resin 4 走 Web Deploy 时需 HTTPS 8443 已启用；Resin 3 需能写入 `webapps` 目录（或已配置 web-app-deploy）。
- 已构造含 JSP webshell 的 WAR。

## 利用步骤

1. 读配置确认：`resin.conf`/`resin.xml` 中 `resin_admin_external` 是否为 `true`；搜 `management` 看管理口令（哈希不可逆）。
2. Resin 4：在 `conf/resin.properties` 取消 `# https : 8443` 注释并重启；登录 `https://<host>:8443/resin-admin/index.php?q=deploy&s=0`。
3. Deploy new application：选择 GetShell.war，Name 填上下文根（如 GetShell）→ Deploy；页面显示 "Successfully deployed application Name:/GetShell"。
4. 访问 `http://<host>:8080/GetShell/Customize.jsp` 得 webshell。
5. Resin 3：把 WAR 放到 `webapps` 目录（运行中也会自动部署），访问 `http://<host>:8080/<war名>/<jsp>`。

## PoC

```text
# Resin 4 关键配置（conf/resin.properties）
# https : 8443        <- 取消注释，启用 HTTPS 8443

# resin-admin 部署（需 SSL）
https://<host>:8443/resin-admin/index.php?q=deploy&s=0
  -> Deploy new application
  -> Application archive file: GetShell.war
  -> Name: GetShell
  -> Deploy
  -> "Successfully deployed application Name:/GetShell"
  -> http://<host>:8080/GetShell/Customize.jsp

# Resin 3：WAR 放入 webapps 自动部署
cp GetShell.war <resin>/webapps/
```

## 变体与关联

- 变体：Resin 4 远程部署走集群共享仓库（在任一 triad 服务器部署后同步到整个集群）。
- 变体：Resin 3 的 `web-app-deploy` 需手动配置；直接投放 webapps 目录最省事。
- 关联：[[web-java-component-resin-filter-memshell-webapp-addfiltermapping]]、[[web-java-component-resin-servlet-memshell-webapp-addservletmapping]]（Resin 内存马）；[[web-java-component-glassfish-default-admin-password-console-war-deploy]]、[[web-java-component-websphere-61-admin-default-war-deploy-webshell]]（同类"控制台部署 WAR"）。
- 边界：默认 `resin_admin_external=false` 时远程打不到后台；密码哈希不可逆，没拿到明文口令就无法登录；Resin 4 未启用 HTTPS 时 Deploy 不可用。

## 检测与防御

- 加固：保持 `resin_admin_external=false`，管理后台仅本机/管理网访问；使用强口令；不要把 8443 管理口暴露到公网；Resin 3 的 webapps 目录不要开放给可写用户。
- 检测：resin.properties 被改（https 行取消注释）、resin-admin 的 Deploy 访问日志、webapps 下新增 war/jsp。
- 检测（文件）：webapps 中出现非预期 WAR；部署的 JSP 含 `Runtime.exec`。
