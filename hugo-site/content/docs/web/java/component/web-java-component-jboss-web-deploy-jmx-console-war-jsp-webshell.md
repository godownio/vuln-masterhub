---
id: web-java-component-jboss-web-deploy-jmx-console-war-jsp-webshell
title: JBoss AS 双部署目录差异：admin-console/web-console 404 或 war 部署不生效时，直接把 JSP 上传到 server\web\deploy\jmx-console.war\ 即被解析为 WebShell
type: scenario
domain: web
path: web/java/component
technique: jboss-web-deploy-jmx-console-war-jsp-webshell
tags:
- jboss
- java
- webshell
- jsp
- war
- deployment
- web-console
- admin-console
- pentest
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1471
  verified_at: '2026-12-21T13:20:13+08:00'
  notes: 已对照原文及图 01/02 核对：/admin-console/ 404（JBoss Web/2.1.3.GA）、server\default\deploy 与 server\web\deploy 双目录及 admin-console/web-console 在 server\web\deploy 被删除、常规 war 部署访问 404、将 exploit.jsp（8975 字节）写入 server\web\deploy\jmx-console.war\ 后访问成功，均与原文一致；原文未贴 JSP 内容，卡标无 PoC 符合；卡内未含作者博客名、内网主机名与账号；为什么可行一段为对 JBoss 展开（exploded）war 目录行为的合理补充解释；未本机复跑；frontmatter 无 sources/source_url。
url: /docs/web/java/component/web-java-component-jboss-web-deploy-jmx-console-war-jsp-webshell/
draft: false
kb_aliases:
- JBoss server\web\deploy 上传 JSP
- JBoss 双部署目录
- jmx-console.war 目录写 JSP
- JBoss admin-console 404 原因
- JBoss war 部署 404
- JBoss 解压 war 目录 getshell
---

## 一句话结论

JBoss AS 有两个部署相关目录——`server\default\deploy`（默认部署 war 目录）与 `server\web\deploy`（部署 war 对应的编译生成/解压目录）；当 `/admin-console/`、`/web-console/` 返回 404（管理员在 `server\web\deploy` 删掉了 admin-console.war/web-console.war，而 `server\default\deploy` 里 war 还在），或常规 war 部署上传成功却访问 404（`server\web\deploy` 下没有生成对应目录）时，直接把 JSP 上传到 `server\web\deploy\jmx-console.war\`（已解压的 war 目录）即可被访问解析，成功拿到 WebShell（原文 exploit.jsp）。

## 原理

- **双目录结构**（原文列举）：
  - `server\default\deploy` —— 默认部署 war 目录；
  - `server\web\deploy` —— 部署 war 对应的编译生成目录。
- **现象与判断**：访问 `/admin-console/` 得到 `HTTP Status 404`（JBoss Web/2.1.3.GA）。按常理 admin-console、web-console 即使不可访问也不应是 404，于是翻目录对比，发现 `server\web\deploy` 中缺少 `admin-console` 和 `web-console` —— 管理员安装 JBoss 后为安全在 `server\web\deploy` 删除了 `admin-console.war` 与 `web-console.war`；`server\default\deploy` 下 war 包仍在但编译目录不存在，所以 404。
- **常规 war 部署失效**：做常规 war 部署时 war 上传成功但访问 404，去 `server\web\deploy` 看没有生成对应文件夹（原文："原因暂时未知"）。
- **绕法**：直接把 JSP 写进 `server\web\deploy\jmx-console.war\`（该目录是已解压的 war 目录，JBoss 直接对外提供静态/动态解析），访问即执行；而写到 `server\default\deploy\jmx-console.war\` 的上传访问失败（原文对比）：

  ```text
  server\default\deploy\jmx-console.war\  # 上传访问失败
  server\web\deploy\jmx-console.war\      # 上传访问成功（exploit.jsp 8975 字节）
  ```

- **为什么可行**：JBoss 对部署目录下的"展开（exploded）WAR 目录"直接作为 Web 应用提供访问，目录里新增 JSP 不需要重新走部署流程。

## 触发条件

- 已拿到目标 JBoss 服务器的文件写入能力（如反序列化 RCE 后的文件管理、已有 Web 上传点或低权限 WebShell 的目录浏览上传）。
- 服务器为 JBoss AS 时代版本（原文 JBoss Web/2.1.3.GA，Windows 路径）。
- `server\web\deploy\jmx-console.war\` 等已解压 war 目录存在且可写、对外可访问。

## 利用步骤

1. 观察 `/admin-console/`、`/web-console/` 是否 404；对照 `server\default\deploy` 与 `server\web\deploy` 内容，判断管理员是否在编译目录删了 console war。
2. 常规 war 部署若访问 404，检查 `server\web\deploy` 是否生成目录。
3. 直接上传 JSP 到 `server\web\deploy\jmx-console.war\exploit.jsp`（原文成功路径）。
4. 访问对应 URL（如 `/jmx-console/exploit.jsp`）即得 WebShell。

## PoC

无 PoC（原文仅给出目录与文件管理截图，未贴 JSP 内容）。

```text
# 目录对照（原文）
server\default\deploy\jmx-console.war\   # 上传访问失败
server\web\deploy\jmx-console.war\       # 上传 exploit.jsp 后访问成功
```

## 变体与关联

- JBoss 其它 getshell 路径：[[web-java-component-jboss-jmx-console-deploymentfilerepository-store-jsp-write]]（MBean store 写 JSP）、[[web-java-component-jboss-jmx-console-addurl-war-deploy-rce]]（addURL 远程 war 部署）。
- 同文其它步骤：域内主机/账号信息收集（net user / net group / net view / ipconfig / systeminfo）见 [[pentest-ad-domain-member-recon-dc-locate-enum]]。
- 变体：若 web\deploy 目录不可写，可走 jmx-console MBean 的 store/addURL；若 console war 被删，可在 server\web\deploy 下其它已解压 war 目录里落 JSP。

## 检测与防御

- 检测：部署/解压目录内出现新增或修改的 JSP（exploit.jsp 等）；对 `server\web\deploy\*\` 的写入与异常 JSP 访问；WebShell 特征流量。
- 防御：JBoss 以低权限账号运行并收紧部署目录写权限；删除 console 后确保 web 服务不可达与访问控制；定期比对部署目录完整性；升级/迁移旧版 JBoss AS。
