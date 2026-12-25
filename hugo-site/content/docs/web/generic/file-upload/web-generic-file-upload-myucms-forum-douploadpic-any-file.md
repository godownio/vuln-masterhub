---
id: web-generic-file-upload-myucms-forum-douploadpic-any-file
title: MyuCMS 后台 Forum.php doUploadPic 任意文件上传：FileName 直入 move 无后缀校验，uploads 落地 PHP getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: myucms-forum-douploadpic-unrestricted-upload
tags:
- php
- myucms
- cms
- arbitrary-file-upload
- webshell
- backend
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1231
  verified_at: '2026-12-14T07:53:12+08:00'
  notes: 已对照原文及全部14张图片核对：图01 doUploadPic无validate直接move、图02/11回显uploads下php路径、图13上传后phpinfo、图14蚁剑同目录29字节webshell、图12连接被重置后换热点重试均一致；affected_versions原文未标注版本故未设置
url: /docs/web/generic/file-upload/web-generic-file-upload-myucms-forum-douploadpic-any-file/
draft: false
kb_aliases:
- MyuCMS 后台 getshell
- doUploadPic 任意上传
- application/admin/controller/Forum.php 上传
- MyuCMS 上传 shell
---

## 一句话结论

MyuCMS 后台 `application/admin/controller/Forum.php` 的 `doUploadPic()` 把 `FileName` 文件直接 `move(ROOT_PATH.DS.'uploads')`，既不调用 `validate()` 校验扩展名也不重命名过滤，管理员会话下可直接上传 `.php` 文件，响应回显落盘 URL，访问即执行，构成后台任意文件上传 getshell。

## 原理

- **源码数据流**：`doUploadPic()` 中 `$file = request()->file('FileName'); $info = $file->move(ROOT_PATH . DS . 'uploads'); if($info){ $path = WEB_URL . DS . 'uploads' . DS . $info->getSaveName(); echo str_replace("\\","/",$path); }`。`move()` 之前没有 `$file->validate([...])`，与前台 `Upload/Pic`（限制 `size` 与 `ext=jpg,png,gif`）形成鲜明对比，任何后缀都会被写入 `uploads/`。
- **为什么能执行**：落盘目录在站点根下的 `uploads`，Web 服务器按后缀解析；上传 `shell.php` 后响应直接给出 `/uploads/<日期>/<随机名>.php` 路径，访问该 URL 即执行 PHP 代码。原文上传后页面显示 phpinfo，蚁剑连接同目录下多个 29 字节 webshell。
- **前置条件**：该控制器位于 `application/admin/` 且入口为 `admin.php/forum/doUploadPic`，需要后台管理员会话；原文通过前台任意文件下载读取 ThinkPHP 运行日志取得后台 `username/password/kouling` 后登录（见关联卡），也可用弱口令/爆破/默认口令替代。
- **文件名校验缺失**：`move()` 的保存名由框架随机生成，但保留原始扩展名，因此 `.php` 后缀原样落地；不存在白名单/黑名单拦截。

## 触发条件

- 目标为 MyuCMS（原文未标注具体版本，以实际源码为准），后台 `admin.php/forum/doUploadPic` 可达。
- 攻击者持有后台管理员会话（弱口令、日志凭据泄露、其它漏洞获取）。
- `uploads` 目录位于 Web 根且可被 Web 进程写入、`.php` 可解析。

## 利用步骤

1. 取得后台会话后，抓取后台任意页面的 Cookie（如 `PHPSESSID`）。
2. 构造 multipart 请求 `POST /admin.php/forum/doUploadPic`，文件字段名 `FileName`，文件名 `shell.php`，内容为 PHP webshell。
3. 响应体回显落盘路径，如 `/cms/myucms/uploads/20191227/e8db0e801fd9d17294aa14b097d6e73e.php`。
4. 访问该路径验证执行（原文返回 phpinfo），或用蚁剑等工具连接同目录 webshell。
5. 若被 WAF/封 IP 拦截，可更换出口 IP 重试（原文切换手机热点后上传成功）。

## PoC

```http
POST /admin.php/forum/doUploadPic HTTP/1.1
Host: target
Cookie: PHPSESSID=<管理员会话>
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="FileName"; filename="shell.php"
Content-Type: application/octet-stream

<?php phpinfo(); ?>
------x--
```

响应：`/uploads/<日期>/<随机名>.php`，访问即执行。

## 变体与关联

- 取得后台会话的前置链：前台任意文件下载枚举 ThinkPHP 运行日志提取后台账号密码口令，见 [[web-generic-file-inclusion-myucms-bbs-download-log-credential]]。
- 前台 `Upload/Pic` 只允许 jpg/png/gif 且不重编码，可作 PHAR 载体（见同站点 PHAR 卡），但与后台 `doUploadPic` 的无校验上传是两条独立路径。
- 通用替代：默认/弱口令、SQL 注入读管理员哈希、验证码绕过等均可作为后台会话来源。

## 检测与防御

- 检测：`admin.php/forum/doUploadPic` 上传文件名以 `.php`/`.phtml` 等可执行后缀结尾；`uploads` 目录新增 PHP 文件；上传请求 Content-Type 与后缀不符。
- 防御：上传接口统一 `validate()` 白名单（图片后缀）并重编码；`uploads` 目录禁止 PHP 解析（Nginx `location ~* /uploads/.*\.php$ { deny all; }`）；后台口令强口令+验证码；及时修补前台任意文件下载与日志凭据泄露。
