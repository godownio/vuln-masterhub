---
id: web-java-framework-shiro-anon-wildcard-dotdot-semicolon-unauth-file-download
title: Shiro anon 通配目录 + ..;/ 路径穿越绕过鉴权：未授权访问后台备份下载 fileName 路径穿越，实现前台任意文件下载
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-anon-wildcard-semicolon-path-differential-unauth-file-download-chain
tags:
- java
- shiro
- spring-boot
- auth-bypass
- path-traversal
- arbitrary-file-download
- ant-path
- access-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V879
  verified_at: '2026-11-16T22:41:20+08:00'
  notes: 已对照原文与全部10张图核对：ShiroConfig /images/** 等 anon 规则（图09）、dst-admin 1.3.0/Spring Boot 2.1.18/shiro 1.4.0（图08）、管理员基线 /backup/download?fileName=../../../etc/passwd 返回200+passwd（图04）、未登录基线同接口302（图05）、未登录 /images/..;/backup/download 返回200+passwd（图10，与图05同一未认证JSESSIONID）均一致；/;/、/;a/、尾斜杠、/fdsf;/../ 均302与原文一致。已修正原理中 '? 一段' 为 '? 一个字符'，并按原文引用的 freebuf 分析补充 Shiro 在 ';' 处截断 URI（/images/.. 仍命中 /images/**）的机制。未复现目标环境；未设 affected_versions（pom 版本为目标环境，非原文声明的受影响区间）。
url: /docs/web/java/framework/shiro/web-java-framework-shiro-anon-wildcard-dotdot-semicolon-unauth-file-download/
draft: false
kb_aliases:
- 前台任意文件下载
- Shiro 通配 anon 绕过
- /images/..;/backup/download
- 备份下载未授权
- dst-admin 任意文件下载
- Shiro ..;/ 链到文件下载
---

## 一句话结论

当 Shiro 的 filterChainDefinitionMap 中存在以 `**` 结尾的 anon 目录（如 `/images/**`），而应用又有一个只对管理员开放的备份下载接口（`/backup/download?fileName=` 直接拼路径）时，未登录请求 `/images/..;/backup/download?fileName=../../../../../../etc/passwd` 即可：Shiro 侧把该路径按 `/images/**` 匹配放行，Spring/容器侧去掉 `;` 路径参数并把 `..` 规范化后路由到 `/backup/download`，从而在未授权状态下下载 `/etc/passwd`、源码与配置文件——即前台任意文件下载。

## 原理

- **两套路径解析的差异**：Shiro 用 Ant 风格规则（`?` 一个字符、`*` 段内任意、`**` 任意多段）匹配请求路径，并会按原文引用的公开分析在 `;` 处截断 URI 后再匹配（`/fdsf;/../hello/1/` 视为 `/fdsf`）；Servlet 容器/Spring 把 `;` 之后的内容当路径参数，在路由前去掉并规范化 `..`。同一原始 URI 在两侧得到不同路径，鉴权与路由错位。
- **本应用的具体形态**：ShiroConfig 中 `/images/**` 为 anon。请求 `/images/..;/backup/download` 时：
  - Shiro 侧在 `;` 处截断得到 `/images/..`，按 Ant 规则仍被 `/images/**` 的 `**` 通配命中，按 anon 放行；
  - Spring/容器侧把 `..;` 段的 `;` 后缀去掉得到 `..`，规范化为 `/images/../backup/download` → `/backup/download`，进入受保护的控制器。
- **为什么必须选带 `**` 的 anon 目录**：该应用对不符合任何目录的路径直接 302 跳转；公开的一般 payload（`/;/`、`/;a/`、末尾加 `/`、`/fdsf;/../`）都因首段目录不存在而 302。只有以 `**` 结尾的真实 anon 目录（原文为 `/images/**`，另有 `/css/**`、`/js/**`、`/lib/**`）能让 Shiro 对截断后的路径（`/images/..`）仍匹配放行。
- **sink：后台备份下载的路径穿越**：`/backup/download?fileName=<name>` 把 `fileName` 直接拼到备份目录后读取并以下载头（`Content-Disposition: attachment`、`Content-Type: application/octet-stream`）返回，未过滤 `../`；登录管理员用 `fileName=../../../../../../etc/passwd` 即可越权读任意文件（原文基线截图 200 + /etc/passwd 内容）。
- **组合效果**：Shiro 绕过负责“免登录到达接口”，fileName 穿越负责“读任意文件”，两步都只依赖应用自身逻辑，无需口令；原文在真实目标上用未登录请求 `/images/..;/backup/download?fileName=../../../../../../etc/passwd` 得到 200 和 /etc/passwd，证明前台任意文件下载成立。
- **环境**：原文目标为 dst-admin 1.3.0（com.tugos.dst），pom 显示 Spring Boot 2.1.18.RELEASE、Shiro 1.4.0；该组合的路径处理差异与公开的 Shiro+Spring `..;/` 绕过家族同源（具体 CVE 号原文未标注）。

## 触发条件

- Shiro + Spring/Spring Boot 应用，Shiro 以 Ant 风格 URL 规则做鉴权，且 Shiro 与 Spring/容器的路径规范化行为不一致（原文 Shiro 1.4.0、Spring Boot 2.1.18）。
- 存在以 `**` 结尾的 anon 目录规则（原文 `/images/**`），且该目录在应用路由中真实存在——否则 Shiro 侧不会命中、或被应用 302。
- 存在受保护且有危害的接口，原文为 `/backup/download`，fileName 直接拼接导致路径穿越。
- 目标对未知目录直接重定向（302），排除了不以 anon 目录开头的通用 payload。
- 攻击者可发送原始 HTTP 请求以携带 `..;/`（浏览器可能自动规范化，需用 Burp/脚本）。

## 利用步骤

1. 指纹与源码：应用后台介绍处泄露 GitHub 地址，拉源码；pom 确认 Spring Boot 2.1.18.RELEASE、Shiro 1.4.0；ShiroConfig 可见 `/images/**`、`/css/**`、`/js/**`、`/lib/**` 为 anon。
2. 基线：用弱口令进入后台，抓 `/backup/download?fileName=...` 请求，改 `fileName=../../../../../../etc/passwd`，确认 200、`Content-Disposition: attachment`、正文为 passwd——确认任意文件下载 sink。
3. 退出登录（或换无会话客户端）直接访问 `/backup/download?...` 确认被 302 拦截；依次尝试 `/;/`、`/;a/`、末尾 `/`、`/fdsf;/../` 等变体，均 302。
4. 选真实存在的 anon 通配目录构造：`GET /images/..;/backup/download?fileName=../../../../../../etc/passwd`。
5. Burp 发包返回 200 且为附件下载，正文为 `/etc/passwd` → 前台任意文件下载成立；继续读源码、`application.yml`/数据库配置、日志等敏感文件。

## PoC

```http
### 基线：管理员会话下的任意文件下载
GET /backup/download?fileName=../../../../../../etc/passwd HTTP/1.1
Host: target
Cookie: JSESSIONID=<admin session>
```

```http
### 未登录：anon 通配目录 + ..;/ 绕过鉴权后下载
GET /images/..;/backup/download?fileName=../../../../../../etc/passwd HTTP/1.1
Host: target
```

响应：`HTTP/1.1 200`，`Content-Disposition: attachment; filename=...`，正文为 `root:x:0:0:root:/root:/bin/bash` 等 /etc/passwd 内容（原文截图）。

## 变体与关联

- [[web-java-framework-shiro-spring-path-auth-bypass]]：同属 Shiro+Spring 路径解析差异（`..;/` 等）的通用绕过卡；本卡在其基础上给出「必须存在 `**` 结尾的 anon 真实目录」这一应用侧前提，并把它链到文件下载 sink，PoC 与最终危害不同。
- [[web-java-framework-shiro-static-suffix-anon-pathvariable-bypass]]：另一种「anon 规则 + Spring 路由语义差异」绕过（静态后缀变体），可互相对照选择切入点。
- [[web-generic-file-inclusion-backup-downfile-name-traversal-read]] 等：后台备份下载 fileName 路径穿越的通用 sink 卡（PHP 场景），本卡是 Java/Shiro 场景下经鉴权绕过到达同一类 sink 的链式利用。
- 变体：可换 `/css/**`、`/js/**`、`/lib/**` 等 anon 通配目录作为绕过前缀；`..;/` 后可接其他受保护接口；若目标 Shiro/Spring 版本或容器拒绝 `;`，该链失效。
- 边界：Shiro 规则若为精确路径/无 `**` anon 目录、或应用对 `..;/` 额外校验，绕过不成立；下载接口若用 `basename`/白名单/固定目录则 sink 失效。

## 检测与防御

- 检测：请求路径出现 `..;/`、`;` 路径参数后跟敏感接口（尤其以静态 anon 目录为前缀）；未登录会话访问 `/backup/download` 等后台接口；下载参数含 `../` 或绝对路径。
- 防御：升级 Shiro 至修复版本并避免只依赖其 URL 规则做鉴权；annon 规则避免使用 `**` 前缀通配，改为精确路径；在容器/框架层统一路径规范化并拒绝含 `;`、`..` 的路径；下载接口用 `basename`/白名单/`realpath` 校验固定目录，并在 Shiro 之外对敏感接口做二次鉴权；数据库/文件系统账号最小权限。
