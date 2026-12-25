---
id: web-generic-file-upload-java-suffix-check-firstdot-equals-case-bypass
title: Java 上传后缀校验的代码级绕过：fileName.indexOf('.') 取首个点使 1.jpg.jsp 过黑名单；equals 区分大小写使 1.jSP 过黑名单；path 参数可控改落盘目录；客户端原名直落致解析漏洞
type: scenario
domain: web
path: web/generic/file-upload
technique: java-upload-suffix-check-firstdot-case-path-bypass
tags:
- web
- file-upload
- java
- bypass
- code-audit
- extension-check
- case-sensitivity
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:53:57+08:00'
  notes: 已对照原文文字核对：白名单/黑名单校验的四处绕过（path 参数可控、indexOf 取首个点致 1.jpg.jsp 过黑名单、s.equals 对 1.jSP 绕过、客户端原名直落叠加解析漏洞）及三条修复建议与原文一致；原文把 equals 说成不区分大小写与结论矛盾，卡内已按原文修复建议 equalsIgnoreCase 判定为笔误并注明；原文代码为截图（外链图均未下载），卡内已注明代码形态按文字还原；affected_versions 原文未标注，不设置。
url: /docs/web/generic/file-upload/web-generic-file-upload-java-suffix-check-firstdot-equals-case-bypass/
draft: false
kb_aliases:
- 上传白名单黑名单绕过
- indexOf 首个点 上传绕过
- 1.jpg.jsp 上传绕过
- 1.jSP 大小写绕过
- equalsIgnoreCase 修复
- lastIndexOf 后缀 修复
- 上传校验代码审计
- 上传 path 参数可控
---

## 一句话结论

对 Java 上传接口做源码审计时，常见的后缀校验代码有四个可直接绕过的缺陷：黑名单用 `fileName.indexOf(".")` 取到的是第一个点（`1.jpg.jsp` 过黑名单校验）；黑名单比较 `s.equals(fileSuffix)` 区分大小写（`1.jSP` 过黑名单校验）；上传路径若由客户端参数传入则可改到任意目录；直接把客户端原始文件名作为最终文件名会叠加解析漏洞与双后缀问题。

## 原理

原文对一段 Java 上传校验代码（白名单/黑名单两段校验，约 35-57 行）逐行审计，指出四处缺陷：

1. **上传路径由客户端参数控制**：保存目录（path 参数）直接从请求里取，攻击者可把文件落到任意可写目录（例如 Web 根或可解析目录），绕过“限定上传目录”的意图。
2. **黑名单用 `fileName.indexOf(".")` 取后缀**：`String.indexOf` 返回的是**第一个** `.` 的位置，用 `fileName.substring(fileName.indexOf("."))` 取出的后缀对 `1.jpg.jsp` 是 `.jpg.jsp`，黑名单里没有它 → 校验通过；而服务器（Tomcat 等）按**最后一个**点识别扩展名，最终仍作为 `.jsp` 解析执行。
3. **黑名单比较用 `s.equals(fileSuffix)`（区分大小写）**：`"jsp".equals("jSP")` 为 false，上传 `1.jSP` 即绕过黑名单校验（原文文字写成“比较是不区分大小写”，按其结论与修复建议“改成 `s.equalsIgnoreCase(fileSuffix)`”应为“区分大小写”的笔误）。
4. **直接用客户端上传的文件名作为最终文件名**：不重命名，既放大第 2 条的 `1.jpg.jsp` 双后缀问题，也会叠加服务器解析漏洞（如 IIS6/Apache 的解析特性）与覆盖风险。

修复建议（原文给出）：上传目录写死（不取客户端参数）；`indexOf` 改 `lastIndexOf`；`equals` 改 `equalsIgnoreCase`（或统一转小写后再比较）。

## 触发条件

- 目标为 Java Web 应用，存在文件上传接口，其校验逻辑为“取文件名后缀 + 黑名单/白名单比较”。
- 上传目录参数（path）可被请求参数覆盖，或最终保存文件名为客户端原始文件名。
- 上传后的文件可被 Web 容器按脚本解析（或存在解析漏洞、可落到可执行目录）。

## 利用步骤

1. 拿到上传接口源码或通过报错/回显推断校验方式（黑名单还是白名单、取后缀用 indexOf 还是 lastIndexOf、比较是否区分大小写）。
2. 黑名单 + indexOf 首个点：上传 `1.jpg.jsp`（内容为脚本），后缀被取成 `.jpg.jsp` 绕过黑名单，落盘后按 `.jsp` 解析。
3. 黑名单 + equals 区分大小写：上传 `1.jSP`，`"jsp".equals("jSP")` 为 false 绕过。
4. 若 path 参数可控：把上传目录改到 Web 可访问/可解析目录。
5. 若保存文件名为客户端原名：结合双后缀或服务器解析漏洞进一步利用。
6. 访问上传后的文件验证执行结果。

## PoC

以黑名单校验为例（伪代码示意，对应原文审计的代码形态）：

```java
// 缺陷 1：后缀取第一个点
String fileSuffix = fileName.substring(fileName.indexOf("."));
// 缺陷 2：黑名单比较区分大小写
for (String s : blackList) { if (s.equals(fileSuffix)) { /* reject */ } }
// 缺陷 3：保存路径取自客户端参数
File f = new File(request.getParameter("path") + fileName);
// 缺陷 4：直接用客户端原始文件名
```

绕过文件名示例：

```
1.jpg.jsp   // indexOf(".") 取出 ".jpg.jsp"，不在黑名单 → 落盘后按 jsp 解析
1.jSP       // "jsp".equals("jSP") == false → 不在黑名单 → 落盘后按 jsp 解析
```

修复对照：

```java
String fileSuffix = fileName.substring(fileName.lastIndexOf("."));
if (s.equalsIgnoreCase(fileSuffix)) { /* reject */ }
// 上传目录写死；文件名服务端重命名（如 UUID）
```

说明：原文代码以截图形式给出（截图未本地化），上述为按原文文字还原的代码形态；原文未给出完整利用实证的请求/响应包。

## 变体与关联

- 同族：[[web-generic-file-upload-libwan-pictureupload-name-concat-firstdot-jspx]]（文件名拼接 + 首个点问题）、[[web-generic-file-upload-extension-blacklist-trailing-space]]（黑名单后缀名后加空格/特殊字符绕过）、[[web-generic-file-upload-perfreeblog-uploadimg-firstdot-traversal-html-xss]]（首个点 + 路径穿越）。
- 关联解析漏洞：双后缀 `1.jpg.jsp` 依赖容器按最后扩展名解析；结合 IIS6/Apache 解析特性时绕过更直接。
- 关联参数绑定：上传 path 参数可控与 [[web-java-framework-spring-mvc-form-autobinding-entity-isadmin-mass-assignment]] 同属“请求参数直接进入业务逻辑”的模式。
- 变体：白名单 + 区分大小写比较时，攻击者要的是“被放行”而非“被拒绝”，此时大小写不是绕过点（而是拒绝合法大写扩展名）；绕过白名单应转向点号解析差异、双扩展名或解析漏洞。
- 边界：服务端用 `lastIndexOf` + 转小写白名单 + 服务端重命名 + 固定目录时，上述四条均失效。

## 检测与防御

- 上传目录写死、不可由请求参数覆盖；文件名由服务端重命名（UUID），不采用客户端原名。
- 取后缀用 `lastIndexOf(".")`；比较用 `equalsIgnoreCase` 或先 `toLowerCase()`；优先白名单而非黑名单。
- 上传目录禁止脚本执行（Web 容器层关闭该目录的 JSP 解析），文件类型结合内容检测（magic number）而非仅看后缀。
- 检测：上传请求文件名含多个点（`x.jpg.jsp`）、大小写混合扩展名（`.jSP`）、`path`/目录参数被篡改；上传后目录出现新脚本文件。
