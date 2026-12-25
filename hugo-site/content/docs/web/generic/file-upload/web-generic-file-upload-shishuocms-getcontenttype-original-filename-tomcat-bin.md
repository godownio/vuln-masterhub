---
id: web-generic-file-upload-shishuocms-getcontenttype-original-filename-tomcat-bin
title: shishuocms 后台照片上传只校验 getContentType：原始文件名任意后缀写入 Tomcat bin，可覆盖启动脚本（原文未实演 RCE）
type: scenario
domain: web
path: web/generic/file-upload
technique: shishuocms-getcontenttype-original-filename-upload-bin
tags:
- file-upload
- java
- spring
- tomcat
- mime-bypass
- content-type
- original-filename
- shishuocms
- source-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T12:51:12+08:00'
  notes: 已对照原文与20张图核对：checkPhotoFile仅getContentType白名单、getOriginalFilename直接拼接、caigosec.jsp落tomcat/bin均与图5-8一致；覆盖启动脚本RCE为原文询问AI的推断未实演，卡内已标注medium并说明，无来源URL泄漏；未设版本（原文未标）
url: /docs/web/generic/file-upload/web-generic-file-upload-shishuocms-getcontenttype-original-filename-tomcat-bin/
draft: false
kb_aliases:
- 师说CMS 任意文件上传
- ManageUpLoadAction photo.htm
- checkPhotoFile getContentType
- Spring MultipartFile 原始文件名落盘
- 相对路径上传落 Tomcat bin
- 覆盖 catalina.bat 启动脚本
---

## 一句话结论

shishuocms 后台照片上传接口 `POST /manage/photo.htm` 的 `checkPhotoFile` 只用 `file.getContentType()` 与 `image/jpg|jpeg|png|gif` 比较，文件名又直接取 `getOriginalFilename()` 拼接写入相对路径；把 multipart part 的 `Content-Type` 改成 `image/png`、文件名改成 `caigosec.jsp` 即可上传成功，文件实际落到 Tomcat 工作目录 `bin/` 下。作者据此推断可覆盖 `catalina.bat` 等启动脚本在重启时执行命令，但原文未实际验证到命令执行。

## 原理

- **类型校验只信客户端 MIME**：`checkPhotoFile(MultipartFile file)` 的逻辑是 `file.getContentType().equals("image/jpg") || equals("image/png") || equals("image/jpeg") || equals("image/gif")`。`MultipartFile.getContentType()` 返回的是 multipart 请求里该 part 的 `Content-Type` 头，完全由客户端构造；服务端没有读取文件头、没有做 `getimagesize` 类真实内容检测，也没有校验扩展名。
- **文件名与落点完全可控**：`fileName = file.getOriginalFilename()`、`filePath = filePathName + fileName`、`file.transferTo(new File(filePath))`。`filePathName` 为空/相对路径时，`new File(...)` 以进程工作目录为基准解析；该 Spring 应用跑在 Tomcat 中，工作目录即 `catalina.home/bin`（原文截图显示 `apache-tomcat-8.5.0/bin/caigosec.jsp`）。
- **为什么不能直接 JSP getshell**：落点是 `bin` 而非 `webapps`，JSP 在该目录不会被 Web 容器解析，所以原文上传的 `caigosec.jsp` 只是普通文件。作者的后续思路是把文件名改为启动脚本名（如 `catalina.bat`/`startup.bat`）并上传恶意脚本内容，Tomcat 下次启动/重启时执行；该推理由作者询问 AI 得出（AI 回复列举了启动脚本覆盖、配置文件篡改、拒绝服务等），原文并未实演覆盖与重启，属未验证尾链。
- **无法目录穿越**：文件名直接拼接，不含路径解析清洗但也没有可控前缀；原文实测直接用 `caigosec.jsp` 作为文件名成功，说明单层写入可行，穿越到 `webapps` 未验证（原文明确说“没办法目录穿越”）。
- **鉴权面**：接口位于 `/manage` 命名空间，按原文流程为后台登录后功能；文章没有讨论未授权访问，按后台已登录前提理解。

## 触发条件

- shishuocms 部署在 Tomcat 下，进程工作目录为 `catalina.home/bin`（通过 `catalina.bat`/`startup.bat` 启动时的默认行为）。
- 攻击者能访问后台照片上传接口（默认弱口令账号 shishuocms/shishuocms 或已取得后台会话）。
- 上传接口只做 MIME 判断，原始文件名与内容不被重命名/过滤。
- 尾链命令执行需要：能以启动脚本文件名写入有效脚本内容，且服务会被重启；原文未验证。

## 利用步骤

1. 登录后台，抓取照片上传请求，确认存在 `POST /manage/photo.htm`、字段名 `file`。
2. 构造 multipart 请求：`filename="caigosec.jsp"`，该 part 的 `Content-Type` 改为 `image/png`，内容任意。
3. 发送后观察 200 响应；查看服务器 `tomcat/bin` 目录可见新文件，证明任意文件名/内容落盘。
4. （原文推断、未实演）进一步把文件名改为 `catalina.bat` 并上传可执行的批处理内容，等待/诱导 Tomcat 重启以触发命令执行；实操前需确认目标文件内容与编码、服务运行账户权限。

## PoC

```http
POST /shishuocms_war/manage/photo.htm HTTP/1.1
Host: target:8800
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryTs2YvOQbPSOdQDxj
Cookie: JSESSIONID=<admin session>

------WebKitFormBoundaryTs2YvOQbPSOdQDxj
Content-Disposition: form-data; name="file"; filename="caigosec.jsp"
Content-Type: image/png

xxxxxxxxxxx
------WebKitFormBoundaryTs2YvOQbPSOdQDxj--
```

```text
# 原文响应：HTTP/1.1 200
# 落盘位置：apache-tomcat-8.5.0/bin/caigosec.jsp（截图确认）
```

## 变体与关联

- 与“后端仅信任 multipart Content-Type”通用卡同属 MIME 信任族；本卡的差异是 Java/Spring `MultipartFile.getContentType()`、原始文件名直接拼接、相对路径解析到 Tomcat `bin` 工作目录。
- 若落点在 `webapps/ROOT` 等 Web 可访问目录，可直接上传 JSP webshell（参见 catalina.home/webapps/ROOT 原始文件名上传卡）；本卡落点不可解析，只能走启动脚本覆盖方向。
- 若服务端改用 `getimagesize`/文件头检测，需同时伪造魔数；若对文件名清洗，可再结合双写/截断等。
- 边界：启动脚本覆盖 RCE 依赖重启时机与进程权限，且脚本内容必须是目标平台可执行的格式；仅上传任意文件到 bin 本身已是任意文件写入（完整性影响）。

## 检测与防御

- 检测：`tomcat/bin` 等安装目录出现非预期新文件（尤其 `.jsp`、`.bat`、`.sh`）；上传请求 part 的 `Content-Type` 与文件名后缀矛盾；后台弱口令登录后的上传行为。
- 防御：不要用 `MultipartFile.getContentType()` 判断类型，读取文件真实头或重新编码；扩展名白名单 + 服务端随机重命名；上传目录显式使用绝对路径并置于 Web 根之外；应用进程对 Tomcat 安装目录只读；后台强制强口令与鉴权。
