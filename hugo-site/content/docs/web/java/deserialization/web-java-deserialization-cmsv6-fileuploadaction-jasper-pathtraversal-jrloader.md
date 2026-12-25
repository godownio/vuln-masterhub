---
id: web-java-deserialization-cmsv6-fileuploadaction-jasper-pathtraversal-jrloader
title: 通天星 CMSv6 FileUploadAction 任意上传 .jasper + report 的 name 路径遍历 → JRLoader.loadObject 反序列化 RCE（OPTIONS/ttxdownload 绕过参数加密）
type: scenario
domain: web
path: web/java/deserialization
technique: cmsv6-fileuploadaction-jasper-name-pathtraversal-jrloader-deser
affected_versions: 上传接口：7.33.0.7_20240508 及以下；反序列化链：7.34.0.7_20240719 仍存在
tags:
- cmsv6
- java
- jasperreports
- deserialization
- file-upload
- path-traversal
- filter-bypass
- rce
- struts2
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:35:54+08:00'
  notes: 已对照原文与两张图片核对：上传接口落盘 C 盘根、name 路径遍历拼接 .jasper 后缀进入 JRLoader.loadObject 反序列化，原文实测 OPTION 请求返回 200 且 calc 以 SYSTEM 启动；affected_versions 按原文版本说明填写；未复测。
url: /docs/web/java/deserialization/web-java-deserialization-cmsv6-fileuploadaction-jasper-pathtraversal-jrloader/
draft: false
kb_aliases:
- 通天星 CMSv6 Jasper 反序列化新链
- FileUploadAction 上传 jasper
- StandardLineAction_report name 路径遍历
- JRLoader.loadObject 反序列化
- DecryptFilter 绕过
- ttxdownload 头
- 分号路径绕过参数加密
---

## 一句话结论

通天星 CMSv6 的 `FileUploadAction.upload()` 不校验后缀也不清洗文件名，把上传内容原样写到 `C:\` + 文件名；而 `StandardLineAction.report` 的 `name` 参数被拼成 `jasperReportPath/<name>.jasper` 后交给 `JRLoader.loadObject()` 反序列化。攻击者先上传恶意 `.jasper` 到 `C:\`，再用 `name=../../../../../../../<文件名>` 从报表目录穿越到该文件，即可借类路径上的 CommonsBeanutils 1.8.0 gadget 执行任意命令；请求可用 `OPTIONS` 方法、`ttxdownLoad` 请求头、静态资源前缀或 Tomcat 分号路径绕过参数加密过滤器。

## 原理

- **参数加密与 DecryptFilter**：CMSv6 对 `**/*_*.action`、`*_*.action` 路由要求参数 AES-ECB 加密（前端 `public.js` 的 `encrypt()`，密钥由 `getKey()` 硬编码拼接，可在 JS 中还原），否则返回 `param_must_encry`。`com.gpsCommon.filter.DecryptFilter.doFilter()` 在以下情况直接放行：请求方法为 `OPTIONS`（代码判断 `!"OPTIONS".equalsIgnoreCase(method)`）、存在非空 `ttxdownLoad` 请求头、`isStaticResource(url)` 为真（URL 以 `/ws`、`/wss`、`/h5/`、`/js/`、`/css/`、`/upload/` 等前缀开头，或以静态资源后缀结尾）。结合 Tomcat 对分号/问号的解析，可用 `/ws/..;/StandardPositionAction_refreshGpsStatus.action` 让过滤器看到 `/ws` 前缀而路由归一化到真实 action。
- **任意上传**：`com.framework.web.action.FileUploadAction.upload()` 遍历 `uploadFileFileName`，把 `new FileOutputStream("C:\\" + fileName)` 直接落盘，`fileName` 来自请求且不校验后缀、不清洗路径；上传目录就是 C 盘根目录，文件名不变。该类不在 `struts.xml` 的动作映射中，可用全类名路径 `/com.framework.web.action.FileUploadAction_upload.action` 访问，因此不需要经过参数加密。
- **反序列化 sink**：`StandardLineAction.report` 取 GET `name`，传入 `getReportCreate().createReport(name)` → `ReportCreater.getJasperReportFromFile()`：
  `String filePath = jasperReportPath + File.separator + reportKey + ".jasper";`
  `JasperReport jasperReport = (JasperReport) JRLoader.loadObject(reportFile);`
  `name` 未过滤，既可控制文件名也可用 `../` 穿越目录；`JRLoader.loadObject` 内部用 `ContextClassLoaderObjectInputStream.readObject()` 读取 `.jasper` 内容，`.jasper` 本质是序列化对象图，加载即触发 `readObject`/`readResolve`。
- **Gadget**：`WEB-INF/lib` 下有 `commons-beanutils-1.8.0.jar`，可用 CommonsBeanutils 链构造恶意 `.jasper`；反序列化在报表导出线程中执行，命令以服务进程权限运行。
- **为什么两条结合成立**：上传点负责把攻击者字节放到磁盘任意位置（含 C 盘根），报表接口负责从磁盘按攻击者控制的相对路径加载并反序列化；`jasperReportPath` 固定后缀 `.jasper` 恰好与上传文件名可控相配合。

## 触发条件

- 目标版本满足上传接口可用（≤ 7.33.0.7_20240508；更高版本反序列化链仍在，需另找 .jasper 投放点；7.33.0.7_20240508 以前的版本还可利用匿名 FTP 2121 空口令或其它文件写入投放）。
- `StandardLineAction_report.action` 可访问（通常需登录会话，原文 PoC 带 `JSESSIONID`；登录态获取可参考日志读取/弱口令等途径）。
- 应用类路径存在可用 gadget（本例 CommonsBeanutils 1.8.0）。
- 报表目录到上传落点之间存在可用于穿越的相对路径层级。

## 利用步骤

1. 上传恶意 `.jasper`：构造 multipart 请求 POST 到 `/com.framework.web.action.FileUploadAction_upload.action`，`uploadFile` 部分放 `.jasper` 内容，`uploadFileFileName` 部分填目标文件名（如 `calcwin.jasper`）；响应 200 表示落盘到 `C:\<文件名>`。
2. 计算穿越层级：`jasperReportPath` 通常是 `...\webapps\gpsweb\WEB-INF\jasper`，用足够的 `../` 回到 C 盘根再指向上传文件（原文用 `name=../../../../../../../calcwin`，后缀 `.jasper` 由代码自动追加）。
3. 绕过参数加密触发报表：用 `OPTION`/`OPTIONS` 方法或加 `ttxdownLoad` 头（或走静态前缀/分号路径）请求 `/StandardLineAction_report.action?name=<穿越路径>&id=<存在的线路ID>&direct=0`，带有效 `JSESSIONID`。
4. 服务端加载并反序列化 `.jasper`，gadget 执行命令；实战用 DNS/HTTP 外带或命令回显确认，注意 `id` 需能 `Integer.parseInt` 且查库成功。

## PoC

```http
# 1) 上传恶意 .jasper 到 C:\
POST /com.framework.web.action.FileUploadAction_upload.action HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="uploadFile"; filename="calc.jasper"
Content-Type: application/octet-stream

<jasper 序列化 gadget 内容>
------x
Content-Disposition: form-data; name="uploadFileFileName"

calcwin.jasper
------x--
```

```http
# 2) 用 OPTIONS/OPTION 跳过参数加密，name 穿越到 C:\calcwin.jasper
OPTION /StandardLineAction_report.action?name=../../../../../../../calcwin&id=10&direct=0 HTTP/1.1
Host: target
Cookie: JSESSIONID=<有效会话>
Content-Length: 0
```

响应 200 且服务进程弹出计算器即证明链打通（原文为本地测试环境实测）。

## 变体与关联

- 投放点变体：≤7.33.0.7 默认开启 FTP 2121 且允许空用户名/空口令匿名上传，可替代 FileUploadAction 把 `.jasper` 放入报表目录。
- 加密绕过变体：除 `OPTIONS` 与 `ttxdownLoad` 头外，还可用静态资源前缀/后缀白名单与 Tomcat 分号路径（`/ws/..;/...`）；与 [[web-java-component-aj-report-semicolon-swagger-path-param-auth-bypass]] 同属“过滤器看到的路径/方法与容器路由不一致”的思路，但本卡是加密过滤器而非鉴权过滤器。
- 同 sink 另一条链：[[web-java-deserialization-cmsv6-standardline-report-jasper-jrloader]]（读日志取 session + 默认 FTP 上传 + 报表加载；本卡改用 FileUploadAction 上传与 name 路径遍历，并给出实测 RCE 回显）。
- 上传原语对照：[[web-generic-file-upload-cmsv6-inspect-file-upload-folder-traversal]]（另一上传接口的 folderName 穿越）。
- 若目标无 CommonsBeanutils，可换类路径上其他 gadget 重新构造 `.jasper`。

## 检测与防御

- 修复：移除/限制 `FileUploadAction`，上传文件名由服务端生成并校验后缀与路径；报表 `name` 改为白名单 ID 映射，不拼接路径；`JRLoader` 只加载应用内置、完整性校验过的模板；升级到修复版本（上传接口 7.33.0.7_20240508 之后）。
- 加固：关闭匿名 FTP 与出厂口令；移除 CommonsBeanutils 等不必要老依赖；DecryptFilter 放行逻辑改为精确匹配并统一使用容器规范化后的路径。
- 检测：监控 `FileUploadAction_upload.action` 的 multipart 请求与 C 盘根目录新增 `.jasper`；监控 `StandardLineAction_report.action` 的 `name` 含 `../`、请求方法为 OPTIONS/OPTION、出现 `ttxdownLoad` 头或路径含 `;`；报表目录/系统盘出现未知 `.jasper` 与 `JRLoader` 反序列化异常、应用进程派生 cmd/powershell。
