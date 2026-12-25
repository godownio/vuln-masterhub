---
id: web-php-framework-thinkphp-file-op-endpoints-chain-traversal
title: ThinkPHP 多文件操作端点组合链：new 建目录 + up 写文件 + mv 第二参数未校验目录穿越到 web 根
type: scenario
domain: web
path: web/php/framework
technique: thinkphp-file-op-endpoints-chain-traversal-webshell
tags:
- thinkphp
- php
- file-write
- path-traversal
- webshell
- x-forwarded-for
- chain
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:43:40+08:00'
  notes: 已对照原文与截图核对；XFF伪造IP、new建目录、up写base64、mv第二参数穿越链与sha1目录名一致
url: /docs/web/php/framework/web-php-framework-thinkphp-file-op-endpoints-chain-traversal/
draft: false
kb_aliases:
- ThinkPHP 文件操作链
- file_put_contents 父目录
- rename 目录穿越
- checkDot 只查单参
- X-Forwarded-For 伪造 IP
---

## 一句话结论

当 ThinkPHP 控制器把“建目录 / 写文件 / 移动文件 / 删除”拆成多个端点、每个端点只做局部校验时，可以组合成任意文件写入：`new` 用可伪造的 `X-Forwarded-For: 127.0.0.1` 通过 IP 检查并在 `/tmp/<sha1(ip)>` 建目录（`file_put_contents` 要求父目录已存在），`up` 把 base64 内容写进该目录（`filename` 只查 `..`），`mv` 的 `filename1` 查了 `..`、`filename2` 却没查，直接 `../var/www/html/shell.php` 把木马搬进 web 根。

## 原理

- **端点集合**：`new()` 校验 `get_client_ip() !== "127.0.0.1"` 后 `mkdir("/tmp/".sha1(get_client_ip()))`；`up()` 把 `base64_decode(I("post.content"))` 写入 `/tmp/<sha1(ip)>/<filename>`，`filename` 经 `checkDot()`（只 `strpos($param,'..')`）；`mv()` 的 `rename("/tmp/".filename1, "/tmp/".filename2)` 只对 `filename1` 调 `checkDot`；另有 `delete()` 提供 `unlink/rmdir`。
- **第一步：伪造来源 IP**：ThinkPHP 的 `get_client_ip()` 默认信任 `X-Forwarded-For`，攻击者直接加 `X-Forwarded-For: 127.0.0.1`（经 nginx 反代转发）即通过 `127.0.0.1` 检查，并让目录名 `sha1("127.0.0.1")` 可预测。
- **第二步：必须先建目录**：`file_put_contents()` 不会递归创建父目录，路径中任一目录不存在就返回 false、写入失败；所以要先调 `new()` 创建 `/tmp/<sha1>`，否则 `up()` 落空。
- **第三步：写入临时文件**：`up()` 只拦 filename 中的 `..`，正常文件名可写入；内容 base64 解码后即任意 PHP 代码。
- **第四步：移动穿越**：`rename` 的第二个参数完全没有校验，`filename2=../var/www/html/shell.php` 使目标路径变为 `/tmp/../var/www/html/shell.php`（即 `/var/www/html/shell.php`），木马落到 web 根；第一个参数保持合法相对路径以通过 `.. `检查。
- **为什么能组合**：每个端点单独看都有“部分防护”（IP 检查、`..` 检查），但检查对象不完整（只查一个参数、只查一种穿越串）、且依赖的目录可由另一个端点创建；攻击者按依赖顺序串联即可绕开所有校验。

## 触发条件

- ThinkPHP 应用暴露自定义文件操作控制器（上传/移动/删除/建目录），存在“写临时目录 + 移动到目标”的多端点组合。
- `get_client_ip()` 信任 `X-Forwarded-For`（默认行为），且存在 127.0.0.1 之类来源限制。
- `rename/mv` 的源或目标参数至少有一个未做 `..`/绝对路径校验。
- 进程对临时目录与 web 根均有写权限（容器/镜像常为 777）。

## 利用步骤

1. 审计控制器：列出所有文件操作端点及其参数校验，确认 `file_put_contents` 的父目录来源与 `rename` 两个参数的校验差异。
2. 发送 `/new`，带 `X-Forwarded-For: 127.0.0.1`，得到 `/tmp/sha1(127.0.0.1)` 目录（响应回显路径）。
3. 发送 `/up`，同样带 XFF，`filename=shell.php`、`content=base64(<?php ... ?>)`，写入临时目录。
4. 发送 `/mv`，`filename1=<sha1 目录>/shell.php`、`filename2=../var/www/html/shell.php`，收到 `suc`。
5. 访问 `http://target/shell.php` 确认执行（phpinfo/命令执行）。
6. 若 web 根不可写，换其他可写目录/包含点（日志、缓存、模板目录）。

## PoC

```http
GET /index.php/Home/Index/new HTTP/1.1
Host: target:23333
X-Forwarded-For: 127.0.0.1

HTTP/1.1 200 OK
/tmp/4b84b15bff6ee5796152495a230e45e3d7e947d9
```

```http
GET /index.php/Home/Index/up HTTP/1.1
Host: target:23333
X-Forwarded-For: 127.0.0.1
Content-Type: application/x-www-form-urlencoded

filename=shell.php&content=PD9waHAgcGhwaW5mbygpOz8+
```

```http
GET /index.php/Home/Index/mv HTTP/1.1
Host: target:23333
Content-Type: application/x-www-form-urlencoded

filename1=4b84b15bff6ee5796152495a230e45e3d7e947d9/shell.php&filename2=../var/www/html/shell.php
```

说明：三组请求与 `sha1("127.0.0.1")` 结果来自题目样本，原文按此链把 webshell 移入 web 根并执行（PHP 7.0.33）；PoC 未在本机复跑。

## 变体与关联

- **校验差异变体**：只查 `..`（可用 `..././` 或 URL 编码绕过）、只查第一参数、只查扩展名、只查绝对路径；审计时逐参数列出“检查了谁”。
- **方向变体**：`rename` 的目标或源任一侧可控即可穿越；`copy`、`link`、`symlink`、`move_uploaded_file` 同理。
- **前置变体**：目录创建端点可由 `mkdir` 循环、压缩解压、日志写入替代；IP 检查可用 XFF/Client-IP/直连内网绕过。
- **关联卡片**：[[web-php-hadsky-filesmanager-arbitrary-file-write-getshell]]（文件管理器任意写）、[[web-php-dedecms-cve-2022-30508-upload-delete-path-traversal]]（上传/删除参数穿越）、[[web-generic-ssrf-host-header-routing-ssrf]]（同环境里用 Host 头选择上游服务的横向思路）。
- **边界**：`open_basedir` 限制、web 根不可写、`rename` 同分区限制、`checkDot` 升级为统一封装并校验两参，都会让链失效。

## 检测与防御

- **代码层**：所有文件操作参数统一校验（拒绝 `..`、绝对路径、控制字符），用 `realpath` 后检查是否仍在允许目录内；不使用用户可控 IP 参与路径。
- **配置层**：web 根只读、临时目录与 web 根分离，`open_basedir` 限制；关闭不必要的文件操作端点。
- **检测**：同一 IP 短时间依次调用“建目录→写文件→重命名”接口；`filename2` 含 `../`；`/tmp/<sha1>/` 下出现 php 文件后被 rename 到 web 目录；web 目录新增可执行文件。
