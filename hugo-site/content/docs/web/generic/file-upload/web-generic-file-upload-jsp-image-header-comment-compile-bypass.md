---
id: web-generic-file-upload-jsp-image-header-comment-compile-bypass
title: JSP 图片头内容校验绕过：真实图片二进制头附加到 JSP 马并用注释包裹，避免 Jasper UTF-8 编译失败
type: scenario
domain: web
path: web/generic/file-upload
technique: jsp-image-header-comment-compile-bypass
tags:
- file-upload
- jsp
- tomcat
- jasper
- magic-bytes
- webshell
- waf-bypass
- image-header
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V897
  verified_at: '2026-11-17T08:38:31+08:00'
  notes: 已对照 content.md 全文与 12 张图核对：图03 安全狗拦截 1.jsp、图04 filename= ;filename="1.jsp" 双写后上传成功、图05 Jasper 500 Unable to compile class for JSP 根因 UTFDataFormatException Invalid byte 1 of 1-byte UTF-8 sequence、图06（裁切放大确认）body 为 /*+JPEG 二进制+*/+webshell、图07 getshell 提示符 D:\apache-tomcat-7.0.73\bin。已修正两处：0x00 非非法 UTF-8 字节改为 0xFF/0xD8；补充图07 可见的 Tomcat 7.0.73（仅为环境版本，未设 affected_versions）。原文未给受影响区间。dedup 最高候选为 multipart 文件名/PageEncoding 类卡（机制不同，related），dup-scan 无涉及本篇 pair。未验证点：未实机复现注释包裹编译。
url: /docs/web/generic/file-upload/web-generic-file-upload-jsp-image-header-comment-compile-bypass/
draft: false
kb_aliases:
- JSP 图片头绕过
- 图片头注释包裹
- Jasper UTFDataFormatException
- Unable to compile class for JSP 绕过
- 冰蝎 2 图片马
- 文件头检测绕过 JSP
---

## 一句话结论

上传接口/WAF 要求文件头必须是图片魔数时，JSP webshell 前附加真实图片（如 JPEG/JFIF）的二进制头可以通过校验；但直接拼接的二进制头会让 Jasper 按 UTF-8 读取 JSP 源码时报 `UTFDataFormatException: Invalid byte 1 of 1-byte UTF-8 sequence`（最终表现为 `Unable to compile class for JSP`），把图片头整体放进 JSP 注释（原文截图为 `/* ... */`）后再接 webshell 代码，即可正常编译并连接（原文改用冰蝎 2 马后 getshell 成功）。

## 原理

- **内容层校验**：部分上传点或 WAF 不只检查后缀，还读取文件头魔数判断是否为图片（如 JPEG 的 `FF D8 FF E0`/JFIF 标记）。在 webshell 前附加一段真实图片文件头可以通过这类校验，但文件仍需保留 JSP 后缀并在 Web 目录可执行。
- **JSP 源码编码问题**：Jasper 把 `.jsp` 当作文本源码读取并按 UTF-8 解码。真实 JPEG/JFIF 文件头包含 `0xFF`、`0xD8` 等非法 UTF-8 字节，这些字节出现在 JSP 模板文本中会让解析器抛 `java.io.UTFDataFormatException: Invalid byte 1 of 1-byte UTF-8 sequence`，容器返回 500 `Unable to compile class for JSP`——原文冰蝎 3 连接失败时正是这组报错（栈顶 org.apache.jasper.JspCompilationContext.compile → ParserController → XMLEncodingDetector）。
- **注释包裹为什么可行**：把二进制头放进注释后，这些字节不再作为可解析的 JSP 源码/模板文本参与编译，Jasper 只编译其后的 webshell 代码；图片魔数仍位于文件最前面，文件头校验照常通过。原文截图中的形式是 `/* <JFIF 二进制> */ webshell...`；实际落地时按注释所在位置也可用 JSP 注释 `<%-- --%>` 或 scriptlet 内 `<% /* */ %>`，核心是把二进制字节隔离在注释里。
- **马的选择**：原文冰蝎 3 的马在目标上连接失败，换冰蝎 2 的马（配合注释后的图片头）后成功执行命令，说明马格式/兼容性也会影响落地后的可用性。
- **为什么成立**：防病毒/WAF 的“文件头检测”与中间件的“源码编译”是两层独立逻辑，前者看前几个字节、后者解析全文；用注释把同一文件同时满足两者的要求，就形成绕过。

## 触发条件

- 上传接口/WAF 存在文件头/图片魔数校验（上传纯 JSP 被拦截或提示不是图片）。
- 后缀可保留/伪造成 JSP，且落盘目录 Web 可访问、脚本可执行（Tomcat/Jasper）。
- 目标 Tomcat 按 UTF-8 解析 JSP 源码（原文环境为 Windows Server 2008 R2 + Tomcat 7.0.73，图07 shell 提示符 `D:\apache-tomcat-7.0.73\bin` 可见；该版本仅为原文环境版本，非受影响区间）。
- 上传内容长度/其他内容检测不阻断注释与 webshell 代码。

## 利用步骤

1. 先用正常图片与纯 JSP 分别上传对比：正常图片成功、纯 JSP 被拦，确认存在文件头（魔数）校验。
2. 在 JSP 马前附加一段真实图片文件头（如从 JPEG 文件截取 JFIF 头），文件名仍用 `.jsp`（若后缀层被 WAF 拦，可配合重复 filename 等解析差异先过后缀层，见关联卡）。
3. 上传后尝试连接；若返回 500 `Unable to compile class for JSP`、根因为 `UTFDataFormatException: Invalid byte 1 of 1-byte UTF-8 sequence`，说明二进制头破坏了 JSP 编码。
4. 把图片头用注释包起来（原文为 `/* ... */`，视位置可用 `<%-- --%>`/`<% /* */ %>`），再跟 webshell 代码，重新上传。
5. 若原马仍连接失败，换冰蝎 2 等其他格式的马（原文冰蝎 3 失败、冰蝎 2 成功）。
6. 连接后执行 `whoami`、`ipconfig` 验证权限与网络环境，再进入后渗透。

## PoC

```http
Content-Disposition: form-data; name="file"; filename=;filename="1.jsp"
Content-Type: image/jpeg

/* <这里放 JPEG/JFIF 二进制头，原样保留 0xFF/0xD8 等字节> */
<%-- 冰蝎/其他 JSP webshell 代码 --%>
```

说明：第一行同时展示后缀层绕过（`filename=;filename="1.jsp"`，属重复 filename 解析差异，见关联卡）；关键是图片头必须位于文件开头以通过魔数校验，且必须被注释包裹以免 Jasper 编译失败。原文字节内容与完整马未公开，以上为按原文描述还原的最小结构。

## 变体与关联

- 关联：ASCII 的 `GIF89a` 前缀不会引入非法 UTF-8 字节，是最简单的文件头绕过，见 [[web-generic-file-upload-magic-byte-gif-prefix-bypass]]；本卡处理的是真实二进制图片头导致的 JSP 编译问题。
- 前置：后缀/文件名层被 WAF 拦截时，用同一 part 重复 `filename` 让 WAF 取无害值、后端取 `.jsp`，见 [[web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass]]。
- 关联：杀软按内容查杀时的前后脏数据填充见 [[web-generic-file-upload-image-junk-padding-both-side-av-bypass]]；纯 JSP 标签形式的 WAF 绕过见 [[web-generic-file-upload-jsp-usebean-tag-reflection-injection]]。
- 边界：后端若用图像解码/二次渲染验证完整图片结构，仅加文件头不够；JSP 目录禁止执行或后缀白名单严格时该链不成立。

## 检测与防御

- 防御：上传校验使用真实图片解码/二次渲染并强制重命名与固定安全后缀；上传目录禁止脚本执行（Tomcat 侧移除 JSP servlet 映射或独立目录）。
- 防御：不依赖 WAF 魔数检测作为唯一防线；对上传内容做全文恶意特征与编码合法性扫描。
- 检测：multipart 请求文件以图片魔数开头但后续出现 JSP 代码/注释符；上传后立刻出现 `Unable to compile class for JSP`/`UTFDataFormatException` 的 500 探测；冰蝎等工具特征流量与新落盘 JSP 的访问。
- 检测：同一 part 出现多个 `filename=`（如空值与 `.jsp` 并存）等解析差异特征。
