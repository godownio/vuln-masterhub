---
title: Confluence
weight: 1
---

# Confluence

## 这层是什么

Confluence OGNL/模板注入与历史漏洞。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Confluence CVE-2019-3396 Widget Connector _template 任意文件读取：file:// 经 ClasspathResourceLoader 回退 URLClassLoader 加载](web-java-component-confluence-cve-2019-3396-widget-template-file-read/) | verified | high | 2026-11-16 |
| [Confluence CVE-2019-3396 Widget Connector _template 远程模板 RCE：ftp 托管 rce.vm 经 Velocity 渲染执行命令](web-java-component-confluence-cve-2019-3396-widget-template-rce/) | verified | high | 2026-11-16 |
| [Confluence CVE-2019-3398 下载全部附件路径穿越任意文件写：drag-and-drop 上传接口保留 ../ 附件名，DownloadAllAttachmentsOnPageAction 以 File(tempDir, fileName) 拼接写出任意路径](web-java-component-confluence-cve-2019-3398-downloadallattachments-filename-path-traversal-write/) | verified | high | 2026-12-16 |
| [Confluence CVE-2021-26084 OGNL 注入：queryString 经 OgnlValueFinder 黑名单反射与 Unicode 转义绕过执行命令](web-java-component-confluence-cve-2021-26084-ognl-querystring-rce/) | verified | medium | 2026-11-16 |
| [Confluence CVE-2021-26085：/s/<任意>/_/;/WEB-INF/<文件> 借 UrlRewriteFilter 路径规范化差异转发绕过限制，未授权读取 WEB-INF 文件](web-java-component-confluence-cve-2021-26085-semicolon-forward-webinf-read/) | verified | high | 2026-11-16 |
| [Confluence CVE-2022-26134 OGNL 注入 RCE：URI ${...} 无认证执行命令并回显](web-java-component-confluence-cve-2022-26134-ognl-rce/) | verified | high | 2026-11-15 |
| [Confluence CVE-2023-22515 未授权提权：OGNL 参数覆盖 setupComplete 重开安装流程创建管理员](web-java-component-confluence-cve-2023-22515-setupcomplete-admin-creation/) | verified | high | 2026-11-13 |
| [Confluence CVE-2023-22518 认证绕过：skipAccessCheck 参数后门 + /json 继承 /admin//setup 路由 + SetupRestoreAction 重置站点接管后台](web-java-component-confluence-cve-2023-22518-auth-bypass-setup-restore/) | verified | medium | 2026-11-13 |
| [Confluence CVE-2023-22527 未授权 Velocity 模板注入：text-inline.vm 的 label 参数经 OGNL 执行命令并回显](web-java-component-confluence-cve-2023-22527-text-inline-ognl-rce/) | verified | high | 2026-11-12 |
| [Confluence ServletRequestListener 内存马：OGNL defineClass 定义类 + ServletActionContextCompatManager 取 StandardContext 注册动态代理](web-java-component-confluence-servlet-request-listener-memshell/) | verified | high | 2026-11-11 |
| [Confluence 后渗透：confluence.cfg.xml 取数据库凭据 + cwd_user PKCS5S2 哈希破解/替换](web-java-component-confluence-config-db-pkcs5s2-credential/) | verified | high | 2026-11-07 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
