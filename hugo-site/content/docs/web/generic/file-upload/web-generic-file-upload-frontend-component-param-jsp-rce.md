---
id: web-generic-file-upload-frontend-component-param-jsp-rce
title: 从前端上传组件 JS 恢复接口契约：补全 pathType 参数、用本地等价上传页生成合法 multipart 基线，Content-Type 伪装 image/png 上传保留 .jsp 后缀落地执行
type: scenario
domain: web
path: web/generic/file-upload
technique: frontend-upload-component-param-recovery-jsp-rce
tags:
- web
- file-upload
- jsp
- webshell
- content-type
- multipart
- vue
- javascript
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1179
  verified_at: '2026-12-13T18:26:10+08:00'
  notes: 已对照原文与12张图片核对：JS接口泄露与JSFinder、Intruder大响应敏感信息、/file/upload先500后400缺pathType、组件data中printTemplate、本地PHP页取multipart基线、上传P.jsp成功后返回uuid.jsp与filePath、访问回显root，均与卡片一致；未在本机复现，confidence medium
url: /docs/web/generic/file-upload/web-generic-file-upload-frontend-component-param-jsp-rce/
draft: false
kb_aliases:
- 前端上传组件参数还原
- pathType 参数补全上传
- Vue 上传组件 data 参数
- image/png 伪装的 JSP 上传
- 本地 PHP 上传页抓 multipart 头
---

## 一句话结论

面对 SPA 站点的匿名/弱鉴权上传接口，当前端页面不再提供上传入口、直接构造请求又 500/400 时，可以从前端打包 JS 的 upload 组件配置里恢复接口契约（action、文件字段名、必填业务参数及其取值），并本地搭一个等价上传页抓取一份合法 multipart 基线；随后以 `Content-Type: image/png` 把 JSP 内容作为图片 part 上传，后端未阻止 `.jsp` 落盘（按 part 声明的类型放行或仅校验 part 结构），保存时保留原始 `.jsp` 后缀并随机重命名到 `pathType` 指定的 Web 可读目录，访问返回的 UUID 文件名即可命令执行。

## 原理

- **前端 JS 是接口契约的事实文档**：Vue/React 打包产物会把上传组件的 `action`、`headers`、`data`（请求参数）、`name`（文件字段名）、`accept` 等配置原样保留。页面不展示上传入口或入口需要登录时，`JSFinder`/Sources 检索仍能拿到接口 URL 和"前端会随请求一起提交哪些参数"。本例从组件 `data` 中直接读到 `pathType: "printTemplate"`，这正是后端 400 提示缺少的参数及其合法业务值。
- **multipart 请求有严格的组成部分**：`Content-Type: multipart/form-data; boundary=...`、每个 part 的 `Content-Disposition: form-data; name="..."`、文件 part 的 `filename` 与 `Content-Type` 都必须符合解析器预期；缺少或拼错时框架在进入业务逻辑前就返回 500（"内部服务器错误"），而不是参数校验错误。构造者若不清楚字段名/边界格式，可以把前端上传组件在本地等价复刻（HTML form + 任意接收脚本）并抓一份真实请求作为基线，再替换目标 URL 与内容。
- **落盘校验缺位（观测事实与推断的边界）**：成功请求中文件 part 声明 `Content-Type: image/png`、`filename="P.jsp"`，响应显示落盘名被随机化为 `<uuid>.jsp`、`filePath` 为 `printTemplate`。也就是说，接口无论是否检查了声明类型，都没有阻止可执行后缀 `.jsp` 落盘；原文未给出"去掉 image/png 会失败"的对照请求，类型校验是否为必要条件无法确定，但"声明类型与最终执行后缀不一致"是可复现结果。
- **为什么参数必须在 URL 上补全**：基线请求打到目标后，后端先解析 multipart（此时 500 消失），再进入参数校验并明确报出"缺少请求参数：pathType"；把 JS 里读到的业务值作为查询参数（或表单字段）补上后才进入真正的保存逻辑。这一步把"接口存在但调不通"变成"接口可被匿名调用"。
- **为什么危害成立**：上传接口暴露给未授权请求、未有效限制可执行后缀、保存目录可执行脚本，三者叠加使一个普通"图片上传"直接变成 WebShell 写入；随机文件名只增加定位成本，响应里返回的 `fileName`/`filePath` 已给出完整访问路径。

## 触发条件

- 目标为 SPA/前后端分离站点，前端 JS 中保留上传组件配置（或可被 JSFinder 提取出上传接口路径）。
- 上传接口可未授权或低权限访问；接口要求 multipart 且依赖业务参数（如 `pathType`）才能进入保存逻辑。
- 后端未对文件真实内容与可执行后缀做有效校验（本例 part 声明 `image/png`、`filename="P.jsp"`，最终仍以 `.jsp` 落盘）。
- 保存目录位于 Web 可访问路径下，且中间件会把该目录的 `.jsp` 编译执行（Tomcat/WebLogic/Jetty 等）。
- 攻击者能访问上传返回的文件 URL（响应中通常带 `fileName`/`filePath`）。

## 利用步骤

1. 查看前端 Sources / 用 JSFinder 提取 JS 中的接口路径，整理接口清单后用 Burp Intruder 批量遍历（关注状态码与响应长度异常）。
2. 命中上传接口（本例 `/file/upload`）；直接替换参数发包返回 500，说明请求体不是合法的 multipart。
3. 在本地写一个最小上传页（HTML form `enctype="multipart/form-data"` + PHP 接收脚本即可），用浏览器上传并在 Burp 抓包，得到一份结构完整的 multipart 基线（boundary、`Content-Disposition`、`name`、part `Content-Type`）。
4. 将基线请求的方法/路径替换为目标上传接口重放，收到 400 `缺少请求参数：pathType`——参数名由后端错误反馈给出。
5. 回到前端 JS 搜索参数名，找到上传组件配置 `data: { pathType: "printTemplate" }`，取得合法取值。
6. 构造最终请求：URL 带 `?pathType=printTemplate`，文件 part 的 `filename` 用 `.jsp`，part `Content-Type` 改为 `image/png`，内容为 JSP 命令执行代码；发包后响应返回 `originFileName`、随机化后的 `fileName`、`fileType: jsp`、`filePath`。
7. 拼接 `https://<站点>/<filePath>/<fileName>` 访问，传参执行命令（本例 `whoami` 回显成功）。

## PoC

按原文请求还原的最小骨架（占位符上线前替换，未在本机复现）：

```http
POST /file/upload?pathType=printTemplate HTTP/1.1
Host: <target>
Content-Type: multipart/form-data; boundary=----baseline-boundary

------baseline-boundary
Content-Disposition: form-data; name="files"; filename="P.jsp"
Content-Type: image/png

<% if("<口令>".equals(request.getParameter("pwd"))) { /* Runtime.getRuntime().exec(request.getParameter("i")) 并回显 */ } %>
------baseline-boundary--
```

```json
// 200 响应示例（字段按原文截图）
{"msg":"success","code":0,"data":[{"originFileName":"P.jsp","fileName":"<uuid>.jsp","fileType":"jsp","filePath":"printTemplate"}]}
```

访问 `/<filePath>/<fileName>?pwd=<口令>&i=whoami` 即执行命令；原文上传成功后直接 whoami 回显，蚁剑类客户端连接失败，只能走浏览器/手工请求。

## 变体与关联

- 变体：上传组件不暴露在页面时，也可以用登录后的正常上传请求做基线；`pathType` 若为表单字段而非查询参数，按组件配置放对应位置。
- 变体：类型校验若确实存在（如真实文件头检测），需要进一步做图片头拼接/多语言文件（polyglot）或换其它上传点；本卡的观测点是"声明 image/png + 原始 .jsp 后缀即可落盘"。
- 关联：[[pentest-recon-abandoned-interface-js-url-batch-scan]]（JS 提取接口 + 批量遍历的侦察流程）、[[pentest-recon-error-driven-api-param-discovery]]（用后端缺参报错发现参数名；本卡进一步从 JS 取业务值）、[[web-generic-file-upload-content-type-trust-bypass]]（仅信 multipart 类型的通用绕过）、[[web-generic-file-upload-jsp-uploadpath-param-any-extension-timestamp-rename]]（上传目录参数可控 + 后缀不校验 + 重命名，与本卡的固定 pathType 契约不同）、[[web-generic-file-upload-user-controlled-filename-webshell]]。
- 边界：接口若在网关层校验真实文件头、保存目录被配置为不可执行、或文件名后缀被强制改写，则本链失效；上传后脚本能否执行还取决于目标的 JSP 引擎与目录权限。

## 检测与防御

- 服务端：上传类型必须按文件真实内容（magic/解码）判断，禁止信任 multipart `Content-Type` 与客户端文件名；白名单只允许业务需要的安全后缀，保存时强制改写扩展名。
- 服务端：上传目录放在 Web 根之外，或配置为禁止脚本执行（Tomcat 层去掉 JSP 映射、Nginx 拒绝该目录的脚本请求）。
- 检测：上传响应中出现 `.jsp`/`.php` 等可执行后缀的文件名；请求 part 声明 `image/*` 但内容含脚本语法（`<%`、`Runtime.getRuntime`）；访问日志中短时间内出现随机文件名 + 查询参数（如 `pwd=`、`i=`）的请求。
- 权限：上传接口做鉴权与 CSRF 防护，`pathType` 等业务参数做枚举校验，避免未授权调用。
