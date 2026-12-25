---
id: web-generic-file-inclusion-springboot-ignoreauth-download-filename-traversal
title: Spring Boot @IgnoreAuth /file/download 按 fileName 拼接 classpath:static 路径：../../db.sql 未授权穿越读数据库脚本
type: scenario
domain: web
path: web/generic/file-inclusion
technique: springboot-ignoreauth-file-download-filename-traversal
tags:
- web
- java
- spring-boot
- path-traversal
- arbitrary-file-read
- unauthorized
- ignoreauth
- download
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1027
  verified_at: '2026-12-10T05:06:41+08:00'
  notes: 已对照原文与图28/29核对：@IgnoreAuth @RequestMapping(/download)取fileName拼接ResourceUtils classpath:static的upload目录，canRead权限校验整段注释，POST /file/download?fileName=../../db.sql 未带Token下载到SQLyog导出的db.sql建库脚本，均一致；原文代码返回HttpStatus.CREATED，已将PoC响应示例200修正为201。原文未标注受影响版本，未设affected_versions；未复跑PoC
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-springboot-ignoreauth-download-filename-traversal/
draft: false
kb_aliases:
- file/download fileName 穿越
- '@IgnoreAuth 任意文件下载'
- classpath:static upload 目录穿越
- ../../db.sql 下载
- Spring Boot 下载接口未鉴权
- ResourceUtils classpath 路径拼接
---

## 一句话结论

Spring Boot 应用的 `@IgnoreAuth @RequestMapping("/download")` 接口把请求参数 `fileName` 直接拼到 `ResourceUtils.getURL("classpath:static").getPath()` 得到的 `static/upload/` 目录后 `new File(...)` 读取，既不校验 `..`、也不做 realpath 归一化，且原有的会话权限校验被注释掉；未登录请求 `POST /file/download?fileName=../../db.sql` 即可穿越到 classpath 根目录，下载含建库语句与数据的 `db.sql`。

## 原理

- **路径拼接**：`File path = new File(ResourceUtils.getURL("classpath:static").getPath()); File upload = new File(path.getAbsolutePath(), "/upload/"); File file = new File(upload.getAbsolutePath()+"/"+fileName);`。从 IDE 运行或解包部署时 `classpath:static` 是真实文件系统目录（如 `target/classes/static`），`upload` 为 `.../static/upload`；`fileName` 中的 `../` 由操作系统在 `File` 打开时解析，`../../db.sql` 命中 `target/classes/db.sql`（resources 下的初始化脚本会被复制到 classpath 根）。
- **过滤缺失**：代码只做 `file.exists()` 判断，没有 `getCanonicalPath`/`normalize`/`..` 黑名单，也没有限定后缀或允许清单；任何进程可读文件都能按相对路径取到。
- **鉴权缺失**：方法带 `@IgnoreAuth`，拦截器对其直接放行；源码中虽有一段 `fileService.canRead(file, SessionManager.getSessionUser())` 的权限判断，但被整段注释，因此未登录（`Token:` 留空）也能访问。
- **为什么成立**：`ResourceUtils` 返回的是文件系统路径而非 jar 内虚拟路径（在 fat jar 部署下该写法本身会失败或落到工作目录），一旦是目录形态，`File` 的路径语义就允许 `..` 穿越；`@IgnoreAuth` 则去掉了唯一的身份门槛。

## 触发条件

- Spring Boot 应用以 IDE/解包目录方式运行（classpath 为真实目录），或 `classpath:static` 解析到可穿越的文件系统路径。
- 存在 `@IgnoreAuth`（或拦截器白名单）的下载接口，参数直接作为文件名/相对路径拼接。
- 缺少 `..` 过滤、realpath/commonpath 校验与后缀白名单；下载目录的上级存在敏感文件（配置、SQL、日志、密钥）。
- 攻击者能构造请求并读取响应体（下载内容回显）。

## 利用步骤

1. 全局搜索 `download`、`transferTo`、`ResourceUtils`、`@IgnoreAuth`，定位下载接口与其基目录（常见为 `classpath:static` + `/upload/`）。
2. 未登录构造 `POST /file/download?fileName=../../db.sql`，观察响应头 `Content-Disposition: attachment; filename="db.sql"` 与响应体是否为 SQL 脚本。
3. 按目录层级调整 `../` 数量，读取 `application.yml`（数据库账号密码）、日志、备份、私钥等；也可用绝对路径（若拼接后仍能解析）。
4. 若 `..` 被部分过滤，尝试 `..%2f`、`....//`、`..;/`、URL 双重编码等变体（本接口原文无过滤，直接 `../../` 即可）。
5. 用拿到的数据库脚本/配置中的账号口令横向登录数据库或后台。

## PoC

```http
POST /yiyaoguanlixitong/file/download?fileName=../../db.sql HTTP/1.1
Host: 192.168.242.1:8081
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryjAVOsCyJC8wB9fbq
Token: 

------WebKitFormBoundaryjAVOsCyJC8wB9fbq--
```

```text
HTTP/1.1 201 
Content-Disposition: form-data; name="attachment"; filename="db.sql"
Content-Type: application/octet-stream

/* SQLyog Ultimate ... */
CREATE DATABASE /*!32312 IF NOT EXISTS*/ `yiyaoguanlixitong` ...
```

原文实测未授权下载到 `db.sql` 全量建库脚本。

## 变体与关联

- 通用下载穿越与其它 WAF/编码绕过见 [[web-generic-file-inclusion-download-path-abs-read-shadow-ssh]]、[[web-generic-file-inclusion-encoded-dotdot-predecode-blacklist-bypass]]、[[web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass]]。
- 同代码风格（毕业设计类 Spring Boot 系统）的 `classpath:static/upload` 拼接下载模式，常见于 upload/download 一对接口；上传接口若同目录可写，可进一步配合文件上传（本案例上传仅证明落地、未证明解析执行，未建上传卡）。
- 关联：`@IgnoreAuth` 免鉴权机制见 [[web-generic-auth-ignoreauth-resetpass-username-hardcoded-password]]；Java 下载接口 `Token` 解码后拼接的变体见 [[web-generic-file-inclusion-java-token-decode-traversal-download]]。
- 边界：使用 `send_from_directory` 类安全 API、realpath 校验、文件名白名单、或部署为 fat jar 使 `classpath:` 非文件系统路径时失效。

## 检测与防御

- **修复**：下载接口只接受文件 ID/白名单文件名，服务端映射真实路径；用 `File.getCanonicalPath()` 校验结果仍在基目录内（`startsWith(base + File.separator)`）。
- **加固**：下载接口恢复鉴权（去掉 `@IgnoreAuth`），按会话用户校验文件归属；下载目录与配置/源码/备份目录物理隔离；敏感文件不放在 classpath/Web 目录。
- **检测**：`fileName`/路径参数中出现 `../`、`%2e%2e`、绝对路径；未带 Token 访问 `/file/download` 且响应为附件下载；同一 IP 连续尝试不同层级路径读取 `application.yml`、`db.sql`、`/etc/passwd` 等。
