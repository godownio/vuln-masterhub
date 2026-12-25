---
id: code-analysis-source-audit-spring-mvc-upload-suffix-variable-trace
title: Spring MVC 上传源码审计：全局搜 upload 定位上传方法，追踪原文件名后缀变量 type 的使用点判断白名单是否生效；getRealPath('/upload') 落 Web 根，JSP 上传即执行
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: spring-mvc-upload-suffix-variable-trace
tags:
- code-audit
- source-audit
- java
- spring-mvc
- file-upload
- webshell
- original-filename
- getrealpath
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V993
  verified_at: '2026-11-21T18:05:59+08:00'
  notes: 已对照原文与图6-9核对：全局搜 upload 得45处、内联白名单 doc/docx/pdf/xls/xlsx、type 后缀变量仅用于 saveName/saveName2 拼接无白名单比较、getRealPath(/upload) 落 Web 根、毫秒时间戳命名、带登录 Cookie 访问 JSP 输出 hello yuanhai 均一致。未验证点：未实际复现上传；原文未给出完整 multipart 报文。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-spring-mvc-upload-suffix-variable-trace/
draft: false
kb_aliases:
- upload 关键字审计
- 后缀变量 type 追踪
- getRealPath('/upload') getshell
- Spring MVC 未校验上传
- IntelliJ 全局搜索 upload
- 上传后后缀变量使用点
---

## 一句话结论

拿到 Java Web 源码后，全局搜索 `upload` 可列出所有上传 Controller；对每个方法先看内联后缀白名单，再把从 `getOriginalFilename()` 截取的后缀变量（如 `String type = name.substring(name.lastIndexOf("."))`）当作污点做“使用点审计”——若它只出现在 `saveName = System.currentTimeMillis() + type` 这类字符串拼接中、从未与白名单做 equals/contains 比较，该方法就是任意后缀上传；当落盘路径来自 `getRealPath("/upload")`（Web 应用根目录）时，登录后上传 JSP 并访问即可执行代码。

## 原理

- **搜索面**：Spring MVC 项目的上传入口通常是接收 `MultipartFile` 的 Controller 方法，方法体/类名/字段中常含 `upload` 字样。原文在源码工程中全局搜索 `upload` 得到 45 个匹配类（如 `CheckEvalItemMaterialController`、`ConvertCourseSupportMaterialController`、`ConvertMajorSupportMaterialController`、`ConvertSrController`、`CoreTableDataController`、`CoreTableExpController` 等），它们就是待审计的上传候选集合。
- **路由识别**：Spring MVC 的路由定义在方法/类上的 `@RequestMapping`，例如 `@RequestMapping(method = {RequestMethod.POST}, value = {".../upload..."})`——这给出请求方法（本例只接受 POST）与 URL，便于后续构造请求。
- **两种校验形态**：白名单可能直接写在方法体内（原文另一处 upload 方法在第 60 行左右做 `if (".doc".equals(endFileName.toLowerCase()) || ".docx".equals(...) || ".pdf".equals(...) || ".xls".equals(...))` 之类比较，只允许 doc/docx/pdf/xls/xlsx），也可能抽成独立校验方法；后者需要在 IDE 里用 Go to Declaration/Find Usages（或 JD）跳到校验实现，不能看到“有 if”就认为安全。
- **本卡核心审计手法——后缀变量使用点追踪**：易漏的上传方法中常见如下写法：
  ```java
  String type = matUrl.getOriginalFilename().substring(matUrl.getOriginalFilename().lastIndexOf("."));
  String OriginalFilename = matUrl.getOriginalFilename().substring(0, matUrl.getOriginalFilename().lastIndexOf("."));
  String saveName = System.currentTimeMillis() + type;
  String saveName2 = OriginalFilename + type;
  String contextPath = request.getSession().getServletContext().getRealPath("/upload");
  File savefile = new File(contextPath + "/" + saveName);
  ...
  matUrl.transferTo(savefile);
  ```
  开发者专门截出了 `type` 后缀变量，但追踪它的全部使用点只有 `saveName`、`saveName2` 两处字符串拼接，从未与任何白名单/后缀集合比较。**截取后缀 ≠ 校验后缀**；判断依据是变量的“使用点”，不是变量名或方法开头是否有校验代码。
- **落盘位置决定能否执行**：`request.getSession().getServletContext().getRealPath("/upload")` 返回 Web 应用根目录下的 `upload` 目录，`new File(contextPath + "/" + saveName)` + `transferTo` 把文件原样写到 Web 根。Tomcat 会把该目录下的 `.jsp` 当 JSP 编译执行，因此后缀不受限就是任意 JSP 上传 getshell。
- **文件名可预测**：最终文件名为 `System.currentTimeMillis() + type`（13 位毫秒时间戳 + 后缀），访问路径可由上传时间毫秒级推断；`saveName2`（原文件名 + 后缀）只是被写入 lucene 索引，发生在落盘之后，不构成校验。
- **鉴权边界要一起看**：`web.xml` 的登录过滤器把 `/upload` 排除在静态白名单之外，因此访问上传后的文件同样要求登录；文章提示“如果是上传一句话，别忘记设置 Cookie”。审计时“能上传”与“能访问”可能受不同鉴权约束，必须同时检查 Filter 的 `allowDir`/拦截器放行列表。
- **完整链路**：源码备份泄露 → 审计出该未校验上传 → 用系统默认口令登录获得会话 → 上传 JSP → 带 Cookie 访问，页面执行（原文返回 `hello yuanhai`）。

## 触发条件

- 能获取目标源码（备份包泄露、供应链源码、白盒审计等），且工程可按关键字检索。
- 存在 Spring MVC 上传接口：方法接收 `MultipartFile`，后缀直接取自客户端 `getOriginalFilename()`，没有扩展名白名单、Content-Type 与文件头校验。
- 落盘目录来自 `getRealPath(...)`、`catalina.home/webapps` 等 Web 根位置，且容器解析该目录下的 JSP。
- 上传路由可达（登录后或位于鉴权白名单）；若上传目录也受登录保护，攻击者需先获得任意有效会话。

## 利用步骤

1. 全局搜索 `upload`（亦可搜 `MultipartFile`、`transferTo`、`getOriginalFilename`、`getRealPath`），列出 Controller 类与方法，记录候选数量。
2. 逐个读取 `@RequestMapping` 的 `value` 与 `method`，得到路由和 HTTP 方法（如只接受 POST）。
3. 判断校验：方法体内联白名单（比较后缀/Content-Type/文件名）或跳转到独立校验方法继续追。
4. 对后缀变量做使用点审计： `type`/`endFileName`/`ext` 只参与文件名拼接 → 无校验；参与 `equals`/`endsWith`/白名单集合 `contains` → 有校验；仅做了“非空/长度”判断也不等于后缀校验。
5. 确认落盘路径：`getRealPath("/upload")` 等指向 Web 根；结合容器（Tomcat）判断 JSP/脚本后缀是否会解析。
6. 获得会话（默认口令、SSO 免密登录、任意有效账号）后，按前端表单构造 multipart 请求：文件名设为 `x.jsp`，内容为最小 JSP 标记代码。
7. 由响应/时间戳推断访问 URL（本例为毫秒时间戳 + `.jsp`），携带登录 Cookie 访问，确认 JSP 执行；随后替换为功能完整的 webshell 或内存马。
8. 记录源码位置、变量使用点、路由、落盘路径、文件名规则与执行截图作为证据。

## PoC

原文使用的上传表单（字段名以实际前端/控制器绑定为准，本例为 `Filedata`）：

```html
<form action="<上传路由地址>" method="post" enctype="multipart/form-data">
    <input type="file" name="Filedata"/>
    <input type="submit" value="提交"/>
</form>
```

最小 JSP 验证文件：

```jsp
<%String name = "yuanhai";%>
<h1>hello<%=name%></h1>
```

```text
# 上传成功后落盘为 <毫秒时间戳>.jsp，访问 http://target/<context>/upload/<时间戳>.jsp
# web.xml 未放行 upload 时需携带已登录会话 Cookie；响应输出 helloyuanhai 即执行成功
```

说明：原文通过页面确认上传文件被执行，未给出完整 multipart 原始报文；域名、路由与时间戳均已脱敏。

## 变体与关联

- **变体（后缀取法）**：`substring(lastIndexOf("."))`（保留点）、`substring(lastIndexOf(".")+1)`（不含点）、`split("\\.")` 取数组末元素等；无点文件名时 `lastIndexOf` 返回 -1，可能抛异常或得到整串名字，按实际行为判断。
- **变体（落盘/命名）**：时间戳、UUID、原文件名、随机数等命名方式都不改变“后缀来自客户端且未校验”的本质；见 [[web-generic-file-upload-spring-uuid-preserve-original-extension]]（UUID 保留原后缀）、[[web-generic-file-upload-catalina-webapps-root-original-filename-jsp]]（原始文件名直接拼 catalina.home/webapps/ROOT）、[[web-generic-file-upload-cmsv6-inspect-file-upload-folder-traversal]]（realPath + folderName 穿越）。
- **变体（审计面）**：同一产品多处 upload 方法常复用同一套保存代码，存在同类 sink；参见 [[code-analysis-source-audit-feature-code-reuse-sibling-sink-mining]]。
- **与 [[code-analysis-vuln-discovery-duplicate-extension-policy-divergence]] 的差异**：该卡是“两份后缀策略并存、弱的那份被调用”；本卡是“根本没有后缀校验，只截取了后缀变量”。
- **边界**：上传目录不解析 JSP/脚本（Tomcat 配置、Nginx 静态目录、上传目录在 Web 根之外）、应用对目录无写权限、或落盘前有 WAF/文件头校验时，getshell 不成立；只能写文件时仍可能造成覆盖、存储型 XSS 或配合解析漏洞。

## 检测与防御

- **检测（文件）**：Web 应用目录 `upload/` 下出现时间戳/UUID 命名的 `.jsp/.jspx/.php` 等脚本文件；内容含 `Runtime`、`ProcessBuilder`、`getRealPath`；Tomcat `work/Catalina` 出现对应编译产物。
- **检测（请求）**：上传请求 `filename` 含脚本后缀、双后缀、大小写变体；同一会话上传后短时间内访问该文件；上传接口返回成功但业务上不应产生脚本文件。
- **修复**：扩展名白名单 + 服务端生成文件名/扩展名（不要使用 `getOriginalFilename()` 的任何部分）；校验 MIME 与文件头/魔数，图片做二次渲染；上传目录移出 Web 根并禁止脚本解析。
- **加固**：上传接口做认证与权限校验；对落盘路径做规范化与目录限制；上线前按本卡的“搜索 upload → 追踪后缀变量使用点”流程做源码审计与 SAST 规则（检测 `getOriginalFilename` 截取后缀后只参与字符串拼接的路径）。
