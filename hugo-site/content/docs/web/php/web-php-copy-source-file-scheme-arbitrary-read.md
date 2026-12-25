---
id: web-php-copy-source-file-scheme-arbitrary-read
title: PHP copy() 源 URL 未校验：file:// 读服务器任意文件并借业务回显（兼 SSRF）
type: scenario
domain: web
path: web/php
technique: php-copy-source-file-wrapper-arbitrary-read
tags:
- php
- copy
- file-wrapper
- arbitrary-file-read
- ssrf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1230
  verified_at: '2026-12-14T07:43:50+08:00'
  notes: 已对照原文全文与11张图核对；copy 源 file:///etc/passwd 经 OSS 回显 passwd 与 image04/05 一致，user_id 用 base64 编码的细节准确；未本地复现
url: /docs/web/php/web-php-copy-source-file-scheme-arbitrary-read/
draft: false
kb_aliases:
- copy file:// 任意文件读取
- copy 源可控 SSRF
- copy 读 passwd
- copy 包装器读取
---

## 一句话结论

当 PHP 代码把用户可控的 url 直接作为 `copy($url, $dst)` 的源，攻击者可用 `file:///etc/passwd` 等 file 包装器让服务器读取本地任意文件，再经 copy 的目标侧（本例把落盘文件上传到阿里云 OSS 并返回 URL）回显内容；同一入口也是 SSRF（http 内网探测/请求）。

## 原理

- `copy(source, destination)` 的 source 走 PHP 流体系，支持 `file://`、`http(s)://`、`php://` 等包装器；`file://` 是本地包装器，不受 `allow_url_fopen` 影响。
- 原文 uploadAvatar：`$url` 来自 POST 且未校验，`copy($url, '/tmp/avatar_'.$userId.$extension)` 成功后把落盘文件上传到 OSS，并返回 `IMAGE_DOMAIN.avatar_<userId>` 的可访问 URL——读取结果因此有回显通道。
- 构造 `url=file:///etc/passwd`、user_id 用 base64（如 `MQ==` 表示 1），响应返回 `https://.../avatar_MQ==`，GET 该地址即得到 passwd 内容（原文截图实测）。
- 同一参数未做协议/host 限制，也可用 http 指向内网地址形成 SSRF（原文明确指出 url 参数存在 SSRF）。
- 为什么成立：copy 把“读取任意 URL”当作普通文件操作，源协议完全由调用方决定；业务又把目标文件当作头像上传并提供访问地址，等于把读取内容带出。

## 触发条件

- 存在 `copy($userInput, $dst)`（或其他接受 URL 的函数：file_get_contents、fopen 等）。
- 读取到的内容有回显/带出通道：落盘文件可被访问、被上传到对象存储返回 URL、或内容写入可下载文件。
- 目标可读文件权限允许（如 /etc/passwd、应用配置、源码）。

## 利用步骤

1. 找到源 URL 可控的 copy/文件读取点（本例：头像裁剪接口的 url 参数）。
2. 构造 `url=file:///etc/passwd`，其余参数（extension/user_id）按业务要求填合法值（user_id 原文用 base64 编码）。
3. 从响应中取回带出地址（如 OSS URL），GET 得到文件内容。
4. 需要内网探测时把 url 换成 `http://内网IP:端口/`，按响应差异/耗时判断连通性（SSRF）。

## PoC

```text
POST /invite/uploadavatar
action=avatar&extension=333&url=file:///etc/passwd&user_id=MQ==

响应: {"code":0,"data":{"url":"https://<oss>/avatar_MQ=="},"message":""}
GET https://<oss>/avatar_MQ==  ->  root:x:0:0:root:/root:/bin/bash ...
```

变体：`url=php://filter/convert.base64-encode/resource=/path/to/index.php` 可把 PHP 源码以 base64 形式落盘带出（copy 支持 PHP 流包装器），避免源码直接落盘后受业务处理影响。

## 变体与关联

- 回显通道变体：落盘目录可访问（直接 GET）、对象存储/CDN URL、把内容写进可下载的导出文件等。
- SSRF 变体：url 指向内网服务；若校验 host 白名单，可把内容放到白名单 host（如自有 OSS）绕过，详见关联写文件卡的 host 白名单绕过一节。
- 关联：同一 copy() 目的参数穿越写文件 getshell 见 [[web-php-copy-destination-userid-extension-traversal-write]]；file:// 包装器基础见 [[web-php-file-inclusion-file-wrapper-local-read]]。
- 边界：`allow_url_fopen` 关闭时 http(s) 源不可用，但 file:// 等本地包装器仍可用；open_basedir 会限制 file:// 可达路径。

## 检测与防御

- 修复：url 参数严格限定 http/https 且校验 host 白名单，拒绝 file/php 等包装器；校验下载内容确为图片；读取文件不要用 copy 直通用户输入。
- 检测：上传/裁剪接口 url 出现 `file://`、`php://`、`gopher://` 等 scheme；user_id/extension 异常；服务器进程读取敏感文件后产生外发/存储行为。
- 加固：open_basedir 限制；如业务允许关闭 allow_url_fopen；出站网络限制。
