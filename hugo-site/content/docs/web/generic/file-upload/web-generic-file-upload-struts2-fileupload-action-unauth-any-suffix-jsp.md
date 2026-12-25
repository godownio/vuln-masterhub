---
id: web-generic-file-upload-struts2-fileupload-action-unauth-any-suffix-jsp
title: Struts2 上传 Action FileUpload!save.do 无鉴权且不校验后缀：绕过 uploadify 前端白名单直传 JSP WebShell，appType 仅决定目录，响应回显 id 与相对路径
type: scenario
domain: web
path: web/generic/file-upload
technique: struts2-upload-action-unauth-unfiltered-extension-jsp-webshell
tags:
- java
- jsp
- struts2
- file-upload
- webshell
- unauth
- code-audit
- uploadify
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:45:20+08:00'
  notes: 已对照原文及截图（WEB-INF/lib 列表、uploadify 前端脚本、FileUploadAction.save 源码、Burp 抓包响应 0386C544... 与 /pic/GoodExtend/20171123/ 目录落地 <id>.jsp）核对机制与步骤；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/web/generic/file-upload/web-generic-file-upload-struts2-fileupload-action-unauth-any-suffix-jsp/
draft: false
kb_aliases:
- FileUpload!save.do 任意文件上传
- uploadify 前端白名单绕过
- appType 上传目录拼接
- Struts2 上传 Action 未授权
- FileUploadAction.save 任意文件上传
- 商城系统 JSP 上传 getshell
---

## 一句话结论

某商城系统的 Struts2 上传 Action `FileUpload` 通过 `FileUpload!save.do?appType=<类型>` 可直接调用 `save()`：服务端只截取原始文件名最后一个点后的后缀拼到随机 id 后面落盘，既不校验后缀/内容，也没有登录与权限校验；前端的 `uploadify` 扩展名白名单只是浏览器侧限制。把 multipart 里的文件名改成 `.jsp` 上传，即可将 JSP WebShell 写入 Web 目录（如 `/pic/GoodExtend/<日期>/<id>.jsp`），响应还会回显 `id,相对路径` 供直接访问。

## 原理

- **入口与暴露面**：上传页 `upload.jsp` 的 uploadify 脚本请求 `ctx + '/FileUpload!save.do?appType=' + appType`（Struts2 `!` 动态方法调用，调用 `FileUploadAction.save()`）；抓包中的另一写法为 `POST /fileUploadSave.do?appType=GoodExtend`。`appType` 只用来拼接落盘子目录。
- **前端白名单只在浏览器侧**：`fileDesc`/`fileExt` 按 appType 给出（`magazine` 为 doc/docx/pdf/rar/zip/txt，其余为 jpg/gif/jpeg/png/bmp），uploadify 仅在浏览器里过滤；服务端不读取也不校验。
- **服务端 `FileUploadAction.save()`**：
  - `folderPath = Static.APACHE_CONTEXT_PATH + Static.FILE_PATH + "/" + this.appType + "/" + nowStr`（`nowStr` 为 `yyyyMMdd`，目录不存在则 `mkdirs`）；
  - `String postfix = fileName.substring(fileName.lastIndexOf(".") + 1);` 仅取最后一个点后的字符串；
  - `String fileNewName = id + "." + postfix;`（`id` 由 `fileUploadService.makeId()` 生成），`FileUtils.copyFile(this.fileupload[i], savefile)` 落盘；
  - 全程没有后缀白名单、Content-Type 或魔数检查，也没有登录/权限判断；
  - 返回 `responseFlag(idStr + "," + imgPath)`，`imgPath = <Static.FILE_PATH>/<appType>/<yyyyMMdd>/<id>.<postfix>`，直接泄露上传后的访问路径。
- **为什么能 getshell**：上传目录在 Web 应用的静态资源目录下（截图为 `.../webapps/<应用>/pic/GoodExtend/20171123/`），Tomcat 会把其中的 `.jsp` 按 JSP 编译执行。文件名由服务端随机 id 决定（因此文件名本身不能穿越），但扩展名完全由客户端文件名决定，`.jsp` 可直接落地访问。
- **请求细节**：multipart 中文件字段名为 `fileupload`，其 `filename` 即后缀来源；`Filename`、`fileext`、`folder` 等伴随字段只是 uploadify 附带，服务端并不使用。

## 触发条件

- 目标为 Struts2 架构，存在 `FileUpload!save.do`（或同类 `fileUploadSave.do`）上传入口，且上传页/接口未做登录鉴权；
- 服务端直接截取原始文件名的后缀拼接，没有扩展名白名单/内容检测；
- 上传目录位于容器可解析 JSP 的 Web 目录（如 `webapps/.../pic/...`）且 JSP Servlet 生效；
- 前端扩展名过滤只是 uploadify 的浏览器侧限制，改包或直接构造请求即可绕过。

## 利用步骤

1. 找到上传页或直接定位接口 `FileUpload!save.do?appType=<appType>`；`appType` 任选（原文用 `GoodExtend`），只影响落盘目录。
2. 构造 `multipart/form-data` POST：文件字段名 `fileupload`，文件名写 `xxx.jsp`，内容为 JSP WebShell。
3. 不需要 Cookie/登录态提交（原文指出该 Action 未发现任何登录权限验证）。
4. 读取响应 `id,相对路径`，例如 `0386C544A84842761920292BC51BFCC1,/pic/GoodExtend/20171123/0386C544A84842761920292BC51BFCC1.jsp`。
5. 访问 `http://target/pic/GoodExtend/20171123/0386C544A84842761920292BC51BFCC1.jsp` 执行 WebShell（原文截图显示 JSP 已落入 webapps 对应目录）。

## PoC

```http
POST /FileUpload!save.do?appType=GoodExtend HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="fileupload"; filename="shell.jsp"
Content-Type: application/octet-stream

<%-- JSP WebShell 内容 --%>
------x--
```

```text
HTTP/1.1 200 OK
Content-Type: text/html;charset=UTF-8

0386C544A84842761920292BC51BFCC1,/pic/GoodExtend/20171123/0386C544A84842761920292BC51BFCC1.jsp
```

（响应格式为原文截图中的 `id,/pic/<appType>/<yyyyMMdd>/<id>.<后缀>`；更换 appType 即换子目录。）

## 变体与关联

- 变体：`appType` 被直接拼进目录路径，可尝试 `../` 等穿越值改变落盘位置（原文未验证）；也可选 `magazine` 等 appType 改变前端提示，服务端仍不校验。
- 变体：`FileUpload!save.do`（DMI 写法）与抓包中的 `fileUploadSave.do` 指向同一上传逻辑，任一可达即可。
- 关联：[[web-generic-file-upload-mes-uploadfilename-arbitrary-jsp]]（Struts2 上传 Action 信任 `uploadFileName`，任意后缀 + 目录穿越写 JSP）；[[web-generic-file-upload-crm-sendfile-jsp-preserve-suffix]]（保留原始后缀落 JSP）；[[web-generic-file-upload-crm-softlogo-jsp-no-filter]]（上传无后缀过滤）。
- 边界：若上传目录禁止脚本执行、服务端加后缀白名单/内容检测，或接口要求登录，则直接传 `.jsp` 不成立，需要结合解析漏洞或文件包含利用。

## 检测与防御

- 检测：`FileUpload!save.do`/`fileUploadSave.do` 的 multipart 中出现 `.jsp` 等可执行后缀；`/pic/` 等上传目录出现新 `.jsp` 且随后被访问；短时间枚举 `appType` 或连续上传多份脚本。
- 防御：上传 Action 统一鉴权；服务端强制白名单扩展名并校验文件类型/魔数；重命名时扩展名由服务端按业务类型决定；上传目录放到 Web 根外或禁止脚本解析；响应不回显内部路径；关闭 Struts2 动态方法调用（`struts.enable.DynamicMethodInvocation=false`）或限制可调用的方法。
