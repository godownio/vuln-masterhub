---
id: web-php-download-filename-token-encrypt-key-file-forge-read
title: PHP 文件下载接口 filename+token：token 是以 .key 为密钥对 filename 的加密值，复刻加密函数即可为 /flag 等任意文件算出 token 读取任意文件
type: scenario
domain: web
path: web/php
technique: php-download-filename-token-encrypt-key-forge-arbitrary-read
tags:
- php
- file-read
- token
- signature-forgery
- download
- key-file
- arbitrary-file-read
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:45+08:00'
  notes: 已对照原文核对：download.php 的 filename/token 参数、token 为以 .key 为密钥的加密值、.key 同批实例一致可改内容修复、/flag 读取请求 token=ksvRmpjGmpaUkZPF 与原文一致；加密函数在外链截图未核对已在卡内注明；卡内无比赛/题目名/靶场 IP；dedup 仅 related（下载/签名类），非同链；未本地复现。
url: /docs/web/php/web-php-download-filename-token-encrypt-key-file-forge-read/
draft: false
kb_aliases:
- filename token 下载接口
- .key token 伪造
- 下载 token 加密函数复刻
- 文件下载签名 token 绕过
- download.php token 任意文件读取
---

## 一句话结论

下载接口 `download.php` 接收 `filename` 和 `token`，`token` 是源码里加密函数以 Web 目录下可读的 `.key` 文件为密钥对 `filename` 计算出的值；当同一批部署的实例共用同一 `.key`（如 AWD 同镜像各队）时，攻击者可在自己的实例读出源码与 `.key`，复刻加密函数离线为 `/flag` 等任意文件算出 token，提交 `download.php?filename=/flag&token=<计算值>` 即可读取该文件；防守方修改 `.key` 内容（少数可写文件之一）即可让旧 token 全部失效。

## 原理

- 下载接口以 `filename`（目标文件路径）与 `token`（授权值）为参数；`download.php` 校验 `token == 加密函数(filename, .key)`，通过则读取该文件（原文可直接读 `/flag`）。
- 这个校验不是不可伪造的签名：加密算法在 PHP 源码里可见，密钥来自 Web 根目录的 `.key` 文件（可读）；知道算法与密钥即可对任意 filename 离线算出合法 token，授权校验形同虚设。
- 该场景中各实例（所有队伍的 `.key`）是同一份 → 攻击者读自己实例的 `.key` 与源码，算好 token 后即可攻击其他实例；防守方把 `.key` 内容改掉，旧 token 就失效（原文：“所有队伍的.key文件是一样的，所以将.key内容修改后，就可以修复该漏洞”）。
- 与标准签名 URL/HMAC 的区别：密钥放在 Web 目录、多实例共用同一份、算法可读 → 密钥已等价于公开；风险来自密钥暴露与签名可离线复刻。

## 触发条件

- 存在 PHP 下载接口（原文 `download.php`，参数 `filename`、`token`），对 `filename` 的读取以 token 校验为唯一门槛。
- 攻击者能拿到加密函数源码与 `.key` 内容（同镜像/同部署多实例共享同一 `.key`，或 `.key` 可读/泄露）。
- token 由 filename 确定性生成（同一 filename 的 token 固定）。
- 原文未给出加密函数细节与 PHP 版本（加密函数仅在原文截图中，未能核对）。

## 利用步骤

1. 从 `download.html` 等页面找到下载链接形态：`download.php?filename=...&token=...`。
2. 阅读 `download.php`，找出 token 的加密函数与密钥来源（`.key`）。
3. 取得 `.key` 内容（同镜像实例一致 / 目录可读 / 备份泄露）。
4. 本地用相同算法计算 `token = encrypt(filename)`，对目标 `/flag` 得到 token。
5. 请求 `download.php?filename=/flag&token=<计算值>` 读回文件内容。

## PoC

```http
GET /download.php?filename=/flag&token=ksvRmpjGmpaUkZPF HTTP/1.1
Host: <target>
```

```text
# 原文给出的可用请求；token 即 /flag 经加密函数（以 .key 为密钥）计算的结果
# 通用思路：
token = encrypt_with_.key(filename)
GET /download.php?filename=<任意文件>&token=<encrypt(filename)>
```

## 变体与关联

- 关联 [[web-python-ssti-tornado-cookie-secret-filehash-file-read]]：同为「filename 派生的签名 token 校验可被伪造读任意文件」（Python/Tornado 版，md5(cookie_secret+md5(filename))）。
- 关联 [[web-php-weengine-cloud-dock-download-signature-file-write]]：PHP 下载接口签名复原（md5 签名）导致文件写入。
- 关联 [[web-php-ossn-staticimage-site-key-encrypted-path-file-read]]：site key 加密路径的任意文件读（CVE-2020-10560）。
- 关联 [[web-generic-file-inclusion-django-token-download-szname-traversal-read]]：下载接口 token + 路径。
- 变体：token 可能是 `md5(key . filename)`、AES/自定义异或等；只要密钥可读、算法可复刻即可自算。
- 边界：token 是否还绑定会话/时效未知；原文只给出 filename+token 两个参数。

## 检测与防御

- 把签名密钥移出 Web 目录，逐实例随机生成（不要同镜像共用），并设为不可读不可写。
- 用 HMAC-SHA256 + 服务器侧随机 secret 且带短时效，或把可下载文件映射为白名单 ID（不让 filename 任意指定）。
- 检测：下载接口请求的 filename 出现 `/`、`..`、`/flag` 等绝对路径/敏感名；同一 filename 多个 token 试错；异常 token 长度/格式。
- 应急：改 `.key` 使旧 token 失效；排查下载日志中成功读取的非业务文件。
