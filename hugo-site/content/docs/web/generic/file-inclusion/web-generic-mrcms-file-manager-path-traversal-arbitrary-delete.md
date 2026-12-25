---
id: web-generic-mrcms-file-manager-path-traversal-arbitrary-delete
title: MRCMS 文件管理 delete.do 不校验 path：目录穿越删除任意文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: mrcms-file-manager-path-traversal-delete
tags:
- web
- file-delete
- path-traversal
- java
- mrcms
- cms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1178
  verified_at: '2026-12-13T18:11:30+08:00'
  notes: 已对照原文与关键截图核对 delete接口path与name直接拼接后file.delete 穿越path=/../../与name=caigo.txt删除Tomcat目录文件成功 均与卡片一致 原文未声明受影响区间 未设置version 无source字段
url: /docs/web/generic/file-inclusion/web-generic-mrcms-file-manager-path-traversal-arbitrary-delete/
draft: false
kb_aliases:
- MRCMS 任意文件删除
- /admin/file/delete.do
- File.delete 路径穿越
- 删除 tomcat 目录文件
---

## 一句话结论

MRCMS（mushroom）3.1.2 后台文件管理的单文件删除接口把 `path` 与 `name` 直接拼成 `new File(REAL_PATH + path + File.separator + name)` 并调用 `file.delete()`，不校验 `path` 是否越出允许目录；`path=/../../` 等目录穿越即可删除 Web 根乃至服务器上任意可写路径下的文件，案例成功删除了 Tomcat 安装目录下的文件。

## 原理

- 删除 Controller（如 `/admin/file/delete.do`）接收 `path`、`name` 两个请求参数，直接拼接 `WebRealPathHolder.REAL_PATH + path + File.separator + name` 得到 `File` 对象并执行 `file.delete()`。
- 代码中没有 `getCanonicalPath()` 比较、没有前缀白名单、也没有过滤 `..`，因此 `path` 中的 `../` 会被 `File` 解析为上级目录；只要 Web 进程对该路径有写权限，`delete()` 就能删除对应文件。
- 典型危害：删除配置/安全文件（`.htaccess`、`web.config`、鉴权配置）、删除安装锁/升级标记替换文件、删除日志掩盖痕迹、删除业务静态资源；删除后再配合上传/写入等其它入口可组合出更强的破坏链。
- 删除操作在目标存在时返回 `{"message":"删除成功!","status":true}`，不存在时返回删除失败，可用作文件存在性探测（也构成任意文件存在性判断）。

## 触发条件

- MRCMS/mushroom 3.1.2（审计版本），攻击者拥有后台权限（文件管理可访问）。
- Web 进程对目标文件所在目录有写权限（删除文件需要对父目录有写权限）。
- 目标文件未被其它机制保护（只读挂载、ACL 拒绝）。

## 利用步骤

1. 登录后台，进入文件管理，触发单文件删除功能并抓包（案例路由 `/admin/file/delete.do`，参数 `path`、`name`）。
2. 将 `path` 改为 `../`/`../../` 等穿越层级，`name` 指向目标文件；例如 `path=/../../&name=caigo.txt`。
3. 发送请求，响应 `{"message":"删除成功!","status":true}` 表示删除完成；返回删除失败可用于探测文件是否存在。
4. 到目标目录确认文件消失（案例中 Tomcat 安装目录下的 `caigo.txt` 被成功删除）。

## PoC

```http
GET /mrcms/admin/file/delete.do?path=/../../&name=caigo.txt HTTP/1.1
Host: 127.0.0.1:8080
Cookie: <后台会话>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"message":"删除成功!","status":true}
```

关键代码：`File file = new File(WebRealPathHolder.REAL_PATH + encoding(path + File.separator + name)); if (file.delete()) return 删除成功;`——`path`/`name` 均来自请求且未规范化。

## 变体与关联

- 变体：`path` 可用多级 `../`、绝对路径（若拼接后仍能解析）指向任意可写目录；`name` 可用文件或目录（`File.delete()` 对空目录也有效）。
- 关联：同一文件管理功能的任意写入/上传（[[web-generic-file-upload-mrcms-file-manager-jspf-traversal-webshell]]）与模板编辑 SSTI（[[web-generic-ssti-mrcms-template-edit-freemarker-column-render]]）；删除常与写入配合（删除锁文件后重装/覆盖）。
- 边界：仅能删除 Web 进程有权限的路径；只读文件系统/ACL 保护时失效；后台鉴权缺失或会话限制会收窄攻击面。

## 检测与防御

- 删除接口对 `path` 做 canonical path 校验并强制限制在业务目录内，拒绝 `..` 与绝对路径；只允许按业务 ID 删除，不接收原始路径。
- 后台账号最小权限，文件管理功能单独授权；关键目录对 Web 进程只读。
- 检测：后台删除请求的 `path` 含 `../`、响应异常成功；文件系统审计（4663）中 Web 进程对非业务目录文件的删除；删除后紧随的上传/覆盖行为。
