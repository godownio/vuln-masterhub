---
id: web-generic-file-inclusion-webinf-webxml-class-base64-flag
title: Java Web 任意文件下载题：读 WEB-INF/web.xml 定位 Controller，下载 .class 字节码提取 Base64 常量得 flag
type: scenario
domain: web
path: web/generic/file-inclusion
technique: webinf-webxml-class-bytecode-base64-flag
tags:
- java
- file-download
- file-read
- web-inf
- class-bytecode
- base64
- ctf
- information-disclosure
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:29:03+08:00'
  notes: 已对照原文核对；GET 改 POST、web.xml 泄露 com.wm.ctf.FlagController（/Flag 映射）、下载 .class 后 Base64 解码均与截图一致；PoC 中 URL 换路径而 body 保留 help.docx 与原文抓包一致；flag 明文未入库
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-webinf-webxml-class-base64-flag/
draft: false
kb_aliases:
- WEB-INF/web.xml 读取
- 下载 class 文件取 flag
- web.xml 定位 Controller
- class 字节码 Base64 常量
- Java 文件下载题
- help.docx 下载点
---

## 一句话结论

Java Web 题目只给一个看似无害的文件下载点（如 help.docx）时，把参数改成路径穿越读 `WEB-INF/web.xml`，从 servlet/controller 映射里找到处理 flag 的类名，再下载对应的 `WEB-INF/classes/<包路径>/<类名>.class` 字节码，从常量池中提取硬编码的 Base64 字符串解码即得 flag；GET 请求下载不了时换 POST 往往能通。

## 原理

- **WEB-INF 的访问边界**：Servlet 容器默认禁止通过 URL 直接访问 `WEB-INF/` 下的文件（直接请求返回 404），但文件下载/读取接口是应用代码用 `FileInputStream`/`readfile` 之类自己打开文件再输出，不经过容器的静态资源保护，因此只要参数可控就能读到 `WEB-INF/web.xml`、`WEB-INF/classes/*.class`。
- **web.xml 是路由地图**：`<servlet>`/`<servlet-mapping>` 给出类名与 URL 模式；Spring MVC 等框架的 DispatcherServlet 配置、初始化参数与 `contextConfigLocation` 也能提示 Controller 包名。拿到类名后即可推算 `.class` 路径。
- **.class 是二进制常量池**：Java 编译后的字节码保留字符串常量（包括硬编码的 flag、Base64 文本、密钥）。`strings`、`javap -c`、CFR/JD-GUI 反编译均可提取；CTF 中 flag 常被 Base64 编码后放在常量或返回值里。
- **GET/POST 差异**：下载接口可能只从 POST 表单/请求体取参数（或只处理 POST 路由），GET 请求“什么都下载不了”不代表没有漏洞，换 POST 再试。
- **为什么成立**：下载接口的“文件名参数”没有做路径规范化与目录白名单；容器保护只针对 HTTP 直接访问，不针对应用自身的文件读取。

## 触发条件

- Java Web 应用（WAR 部署）存在文件下载/读取接口，文件名/路径参数用户可控且未校验。
- 应用把敏感内容（flag、密钥、配置）放在 `WEB-INF/web.xml`、`WEB-INF/classes` 或可读目录。
- 下载接口接受 POST（或 GET/POST 均可），路径穿越（`../`、编码变体）未被过滤。

## 利用步骤

1. 找到下载点（如页面上的 help.docx 链接），抓包确认请求方式与参数名。
2. GET 无响应时改 POST 重放，确认接口能返回文件内容。
3. 路径穿越读取 `WEB-INF/web.xml`（如 `f=../../WEB-INF/web.xml` 或 URL 编码变体），查看 servlet-mapping 与类名。
4. 按包名推算并下载关键类：`/WEB-INF/classes/com/xxx/FlagController.class`。
5. 对 .class 执行 `strings` 或反编译，提取 Base64 字符串并解码；若为明文则直接读取。
6. 如类文件被后缀/目录过滤，尝试编码、双写、`file://`、绝对路径等变体；也可直接下载整个 `WEB-INF/classes` 或 jar 做批量审计。

## PoC

```http
# 1) 正常下载点（GET 无响应时改 POST）
POST /Download?filename=help.docx HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 18

filename=help.docx

# 2) 读 web.xml 定位 Controller
POST /Download?filename=WEB-INF/web.xml HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

filename=help.docx

# 3) 下载 flag 类（类名来自 web.xml 的 servlet-class）
POST /Download?filename=WEB-INF/classes/com/wm/ctf/FlagController.class HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

filename=help.docx
```

```bash
# 从 .class 提取 Base64 常量
strings FlagController.class | grep -E '^[A-Za-z0-9+/=]{16,}$'
echo '<base64>' | base64 -d
```

说明：原文实战中 web.xml 泄露了 flag 关键类的位置，下载 `.class` 后 Base64 解码得到 flag；具体包名/类名以目标为准。

## 变体与关联

- 拿到 jar/war 后批量反编译、按危险 sink 审计的通用流程见 [[pentest-recon-arbitrary-file-read-jar-download-decompile-audit]]；本卡是“从 web.xml 定位单个 Controller/flag 类”的 CTF 向变体。
- 下载接口直接读源码/说明文档的场景见 [[web-generic-file-inclusion-download-param-source-disclosure]]；WEB-INF 读取的其他入口见 [[web-java-component-confluence-cve-2021-26085-semicolon-forward-webinf-read]]、[[web-java-component-jira-cve-2021-26086-semicolon-urlrewrite-webinf-file-read]]。
- 变体：flag 不在 .class 常量而在 `application.properties`、`WEB-INF/classes/application.yml`、jar 内资源；也可下载整个 jar 用 CFR 反编译。
- 边界：下载接口做了 ID 映射/目录白名单、WEB-INF 不可读、类文件被加密或 flag 在内存/数据库时，本链失效。

## 检测与防御

- 检测：下载/预览接口参数出现 `WEB-INF`、`classes`、`.class`、`../`、`%2e%2e`；同一来源连续请求 web.xml 与类文件；响应为二进制 class 字节码或 `application/octet-stream`。
- 防御：下载接口使用文件 ID 映射固定路径，不接受任意路径；对路径做规范化与前缀白名单校验；敏感常量不要硬编码在类中；生产环境关闭详细错误与目录列表。
