---
id: web-generic-auth-userbatchdownload-servlet-unauth-userlist-xls
title: web.xml 枚举到 /userDownload：UserBatchDownloadServlet 无鉴权直接回写 userlist.xls，未登录下载全量账号表（登录名/密码/部门/MAC/手机号）
type: scenario
domain: web
path: web/generic/auth
technique: userbatchdownload-servlet-unauth-userlist-export
tags:
- java
- servlet
- web-xml
- auth
- missing-auth
- unauthorized
- file-download
- userlist
- pii
- credential-leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1025
  verified_at: '2026-12-10T05:08:52+08:00'
  notes: '已对照原文核对：img17 web.xml 显示 AppLibUploadServlet/AppUpgrade/*、UserBatchUploadServlet/userImport、UserBatchDownloadServlet/userDownload，img18 反编译 download(String, resp, inline) 走 new File→BufferedInputStream(FileInputStream)→ServletOutputStream，按 inline 设 attachment/inline Content-Disposition，未见 session/角色校验，img19 直接访问 /userDownload 下载 userlist-1.xls(22KB)/userlist.xls(408KB)，img20 字段含登录名/姓名/密码/部门/认证方式/IP地址/IP绑定/MAC/手机号，与卡一致。同文 Struts2 RCE 已由 verified 卡 web-java-framework-struts2-s2-016-legacy-version-ognl-rce 覆盖（2.1.8.1 在 2.0.0–2.3.15 区间，img07/08 redirect: OGNL 回显 root），不建新卡成立；FTP 硬编码凭据半链排除合理。未验证点：外部 Filter 覆盖情况原文未完整展示，PoC 未在本机执行。'
url: /docs/web/generic/auth/web-generic-auth-userbatchdownload-servlet-unauth-userlist-xls/
draft: false
kb_aliases:
- userDownload 未授权下载
- UserBatchDownloadServlet
- userlist.xls 泄露
- 用户批量导出接口未鉴权
- web.xml servlet 枚举
- 未登录下载用户表
---

## 一句话结论

Java 系统的 `web.xml` 是一张现成的入口地图：枚举 `servlet`/`servlet-mapping` 可发现 `/userDownload` 映射到 `UserBatchDownloadServlet`，该 Servlet 的 `download(String 文件路径, response, inline)` 直接以 `new File(路径)` 打开服务端文件并写入响应流，不做登录态与权限校验；未登录直接请求 `/userDownload` 即下载 `userlist.xls`，内容含登录名、密码、部门、认证方式、IP、绑定 MAC、手机号等全量账号数据。

## 原理

- **入口地图**：Java Web 应用在 `web.xml` 中声明 Servlet 与其 URL 映射（如 `UserBatchDownloadServlet → /userDownload`），审计 `web.xml` 与 `struts.xml` 能快速把一个应用的外部入口全部列出；名称里带 `download`、`upload`、`export`、`batch` 的 Servlet 天然值得优先看。
- **Servlet 实现**：反编译 `UserBatchDownloadServlet` 可见 `download(String var1, HttpServletResponse var2, boolean var3)`：`new File(var1)` 存在性检查后，用 `FileInputStream` 循环读写 `ServletOutputStream`，按 `var3` 设置 `Content-Disposition: attachment; filename=<文件名>` 或 `inline`；代码中没有 session/角色校验，也没有任何 Filter 拦截 `/userDownload`。
- **为什么危害成立**：该接口面向「批量导出用户列表」的内部运维功能，导出文件 `userlist.xls` 就放在服务端固定路径（可被默认参数或固定逻辑定位）；外部任何人访问 `/userDownload` 都能拿到该文件。用户表同时包含身份字段（登录名、姓名、部门）、秘密字段（密码）与 PII（手机号、IP、MAC），一次请求即可获得全量账号面，密码可离线破解并用于口令复用攻击。
- **审计价值**：从源码/反编译包读 `web.xml` 枚举全部 Servlet 与映射，比黑盒 fuzz 更精准——能直接看到哪些下载/导出类入口没有挂在鉴权 Filter 之下。

## 触发条件

- 目标为 Java Servlet/Struts 老式应用，能获得源码、部署包或可反编译的 class（源码审计、备份泄露、class/jar 下载等）。
- `web.xml` 中存在下载/导出类 Servlet（如 `UserBatchDownloadServlet`），且未被鉴权 Filter/拦截器覆盖。
- 服务端存在可导出的用户数据文件（如 `userlist.xls`），且 Servlet 以固定路径或可预测默认参数提供下载。
- 外部可直接访问该 Servlet 映射路径。

## 利用步骤

1. 通读 `web.xml`，列出所有 `<servlet>`/`<servlet-mapping>`，标记 `download`、`export`、`upload`、`batch`、`list` 等命名的类与路径。
2. 反编译可疑 Servlet：确认入口方法如何获取文件路径（固定值、请求参数或默认值）、是否校验登录/角色、是否有 Filter 映射保护。
3. 对 `/userDownload` 一类路径不带 Cookie 直接请求，观察是否返回文件流（`Content-Disposition: attachment`）。
4. 下载得到 `userlist.xls`，抽样确认字段：登录名、姓名、密码、部门、认证方式、IP、绑定 MAC、手机号等。
5. 按授权范围留存证据（截取少量样本），评估账号/口令的复用面；不在报告外扩散数据。
6. 同类思路继续审计 `web.xml` 中其余未鉴权 Servlet/JSP（如上传、配置导出、日志下载）。

## PoC

```http
GET /userDownload HTTP/1.1
Host: target
Connection: close
```

```bash
# 未登录直接下载用户表
curl -s -o userlist.xls 'http://target/userDownload'
```

说明：本案例为固定导出文件（userlist.xls）直接下载；若代码中文件路径取自请求参数且无过滤，则同一入口可能升级为任意文件下载，需以实际反编译结果单独确认。

## 变体与关联

- **变体（任意文件下载边界）**：若 `download(String path,...)` 的 `path` 来自 `request.getParameter` 且未做目录限制，本入口可进一步读写任意路径；原文未演示该升级，只按已证实的用户表泄露收录。
- **变体（鉴权 Filter 覆盖不全）**：部分系统只对 `*.do/*.action` 配鉴权 Filter，Servlet 映射路径不在 filter-mapping 内，形成未授权入口；审计时应把 `web.xml` 的 filter-mapping 与 servlet-mapping 逐一比对。
- **关联**：[[code-analysis-source-audit-struts2-dispatchaction-init-auth-chain]]（老 Java 应用按入口审计鉴权链的方法）；[[web-generic-auth-swagger-unauth-export-xlsx-pii-dump]]、[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]（黑盒发现未授权批量导出的两条路径，本卡是白盒 web.xml 枚举发现）；[[web-generic-auth-research-mgmt-oa-download-id-unauth-file-download]]（未授权下载接口）。
- **边界**：需要能拿到 web.xml/class 做白盒审计；纯黑盒下需字典覆盖到 Servlet 路径才能发现。

## 检测与防御

- **检测**：访问日志中未携带会话（无 Cookie/无登录）的 `/userDownload` 等导出/下载 Servlet 请求；同一 IP 短时间请求多个导出类路径；响应为 xls 等二进制附件且体积异常。
- **防御**：鉴权 Filter 覆盖全部 Servlet 映射（含 `.do/.action` 与裸路径），默认拒绝未显式放行的入口；导出类接口做角色校验与审计日志；用户导出文件移到 `WEB-INF` 或不可静态访问目录，禁止固定路径直出；导出内容最小化（密码字段不下发或只下发改动凭据用的重置链接），手机号等 PII 脱敏；对批量导出做频率与审批控制。
- **凭据处置**：确认泄露后强制重置导出文件中全部账号口令，排查口令复用面。
