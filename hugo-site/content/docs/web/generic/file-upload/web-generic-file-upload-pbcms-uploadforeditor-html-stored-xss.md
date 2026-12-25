---
id: web-generic-file-upload-pbcms-uploadforeditor-html-stored-xss
title: PB-CMS v2.0 后台 uploadForEditor 保留原后缀无白名单上传，落 /u/** 静态目录传 HTML 形成同源存储型 XSS
type: scenario
domain: web
path: web/generic/file-upload
technique: pbcms-uploadforeditor-no-extension-html-xss
tags:
- java
- spring-boot
- file-upload
- stored-xss
- html
- shiro
- cms
- authenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: PB-CMS v2.0
verification:
  verified_by: V1037
  verified_at: '2026-12-10T10:38:27+08:00'
  notes: 已对照原文全文与全部 25 张图核对：UploadController /upload 与 /uploadForEditor（图05-07）、OssServiceImpl 本地分支（图08-09）、uploadLocal 前缀+毫秒时间戳+原后缀 FileCopyUtils.copy（图10，已按图修正后缀截取为 indexOf 首点）、/u/** 映射与 access-prefix-url（图03）、html 上传 1_...html 响应（图19）、访问弹 alert(1)（图20）、jsp 上传成功但被下载（图14-15）、filename=../../target/.../404.html 穿越失败（图18）均一致；PB-CMS v2.0 为原文标题明确版本，affected_versions 已正确设置；无来源泄漏
url: /docs/web/generic/file-upload/web-generic-file-upload-pbcms-uploadforeditor-html-stored-xss/
draft: false
kb_aliases:
- PB-CMS 任意文件上传
- /attachment/uploadForEditor
- upload2QiniuForMd
- FileUploadUtil.uploadLocal
- 瀑布CMS 上传 HTML 存储型 XSS
---

## 一句话结论

PB-CMS v2.0 后台上传接口 `/attachment/upload` 与 `/attachment/uploadForEditor` 走 `OssServiceImpl.upload` → `FileUploadUtil.uploadLocal`，只把原文件名前缀 + `_` + 时间戳 + 原后缀拼接后直接用 `FileCopyUtils.copy` 落盘，不做后缀白名单；上传目录经 `/u/**` 静态映射同源可访问，因此上传含脚本的 `.html` 即可获得同源存储型 XSS。上传 `.jsp` 虽同样成功，但 Spring Boot 内置容器默认不解析 JSP，只被浏览器下载，不能直接 getshell。

## 原理

- **入口**：`UploadController`（类级映射 `/attachment`）中 `@PostMapping("/upload")` 直接 `return ossService.upload(file);`，`@PostMapping("/uploadForEditor")` 的 `upload2QiniuForMd` 调 `upload(file)` 后按返回状态码包装 JSON（成功返回 `errno=0` 与文件 `url`）。参数均为 `@RequestParam("file") MultipartFile`，无来源/类型校验。
- **OSS 分发**：`OssServiceImpl.upload` 取 `originalFilename`，用 `substring(lastIndexOf('.'))` 取后缀并 `toLowerCase()`，再按云存储配置 `type` 分支；本地存储走 `FileUploadUtil.uploadLocal(file, fileUploadProperties.getUploadFolder())`。后缀变量只参与七牛/阿里云对象键拼接，本地分支不按它做任何校验或改写。
- **落盘拼接**：`FileUploadUtil.uploadLocal` 中 `uploadFullPath = uploadPath + File.separator + yyyyMMdd + File.separator`，`fileName = orgName.substring(0, orgName.lastIndexOf('.')) + '_' + System.currentTimeMillis() + orgName.substring(orgName.indexOf('.'))`（图10：前缀取最后一个点之前，后缀部分从第一个点开始截取），随后 `FileCopyUtils.copy(mf.getBytes(), saveFile)` 写入；返回值 `res = yyyyMMdd + "/" + fileName`。即：随机化仅体现为毫秒时间戳，扩展名完全保留客户端原值。
- **静态访问**：`upload-folder` 是磁盘目录，`access-prefix-url`（如 `http://localhost:8080/u`）与 `access-path-pattern: /u/**` 把它映射成同源静态路径，响应 URL 形如 `http://localhost:8080/u/20250321/1_1742561360306.html`。Spring Boot 静态资源以扩展名推断 MIME，`.html` 按 `text/html` 返回，浏览器执行其中脚本，脚本运行在应用同源下（可读非 HttpOnly Cookie、带会话发请求）。
- **为什么不能直接 getshell**：Spring Boot 内嵌 Tomcat 默认不带 JSP 引擎（无 jasper 依赖），上传的 `.jsp` 访问时被当作普通文件下载（原文实测下载 `1_1742528508543.jsp`），所以任意后缀上传在本部署下的直接危害不是 RCE，而是同源 HTML 托管导致的存储型 XSS。

## 触发条件

- 目标为 PB-CMS v2.0，攻击者已登录后台（上传接口位于 admin 模块，需有效会话）；
- 云存储配置为「本地存储」，`upload-folder` 指向磁盘目录且 `access-path-pattern`（默认 `/u/**`）可匿名或同源访问；
- 静态响应未强制 `Content-Disposition: attachment`、未加 `X-Content-Type-Options: nosniff`，浏览器按 `text/html` 解析 `.html`；
- 受害者访问上传后的同源 URL（可站内投递链接/诱导点击）。

## 利用步骤

1. 登录后台，在「文章管理 → 发布文章」等处上传图片抓包，确认上传接口（如 `POST /attachment/upload`，字段名 `file`）与返回的 `url` 前缀。
2. 将请求路由改为 `/attachment/uploadForEditor`（或直接重放 `/attachment/upload`），文件名改为 `1.html`，正文为 HTML/JS 载荷。
3. 发送后响应 `{"errno":0,"data":{"url":"http://target:8080/u/20250321/1_1742561360306.html"}}`，记录该 URL。
4. 浏览该 URL，页面执行脚本（原文 `<img src=x onerror=alert(1)>` 弹出 `1`），确认同源存储型 XSS。
5. 将 URL 发给已登录的受害者/管理员，脚本以其同源身份读取数据、发起带 Cookie 的请求或钓鱼跳转。

## PoC

```http
POST /attachment/uploadForEditor HTTP/1.1
Host: target:8080
Cookie: JSESSIONID=<后台会话>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryA

------WebKitFormBoundaryA
Content-Disposition: form-data; name="file"; filename="1.html"
Content-Type: image/png

<html><body><img src=x onerror=alert(1)></body></html>
------WebKitFormBoundaryA--
```

响应：`{"data":{"url":"http://target:8080/u/20250321/1_1742561360306.html"},"errno":0}`；访问该 URL 弹窗，原文截图证实。

## 变体与关联

- 后缀保留且不校验：`.svg`、`.htm`、`.xhtml` 等浏览器可执行类型同样可用；`.jsp` 可上传但当前部署不解析（被下载），若上传目录被其他容器（如启用 JSP 的外部 Tomcat）解析则升级为 RCE。
- 原文尝试用该上传点覆盖 Thymeleaf 模板目录（`target/classes/templates/error/404.html`）实现 RCE：手工替换 `404.html` 插入 `[[${T(ch.qos.logback.core.util.OptionHelper).instantiateByClassName("org.springframework.expression.spel.standard.SpelExpressionParser",...)}]]` 后访问不存在的地址可弹计算器，但经上传接口传 `filename="../../target/classes/templates/error/404.html"` 实测无法把文件写到模板目录（穿越失败），该链未远程打通，本卡不将其作为利用路径。
- 关联通用卡 `web-generic-file-upload-html-static-stored-xss`（任意后缀上传 HTML 到静态目录）与 MAKU 同类卡 `web-generic-file-upload-maku-lowcode-no-extension-html-xss`：手法同类，但本卡为 PB-CMS 的 Spring Boot + Shiro 代码路径（`uploadLocal` 前缀+毫秒时间戳拼接、`/u/**` 映射），产品、接口与文件名构造不同。

## 检测与防御

- 检测：上传目录出现 `.html/.htm/.svg` 等非预期类型；静态响应以 `text/html` 返回用户上传内容；同一上传 URL 被大量访问。
- 防御：服务端按扩展名白名单 + 魔数校验，图片重编码；上传目录部署在独立域名/对象存储，禁止解析脚本与 HTML；响应加 `Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`、CSP `sandbox`；会话 Cookie 加 `HttpOnly`、`SameSite`。
