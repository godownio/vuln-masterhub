---
id: web-generic-file-upload-zzzphp-upfolder-zip-autounzip-getshell
title: zzzphp ≤1.7.3 组合链 getshell：upfolder 可控任意目录上传 + zip 白名单 + up_data 自解压到 Web 目录
type: scenario
domain: web
path: web/generic/file-upload
technique: zzzphp-upfolder-controlled-zip-autounzip-webshell
tags:
- php
- file-upload
- zip
- autounzip
- path-traversal
- cms
- zzzphp
- getshell
- combo-chain
cve: []
severity: high
confidence: high
affected_versions: zzzphp <= 1.7.3（1.7.4 修复）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1236
  verified_at: '2026-12-14T09:10:39+08:00'
  notes: 已对照原文与全部10张图核对：图01 up_load 的 upfolder 直接取自 getform 可控、图02 default 分支以客户端 uptype 作扩展名白名单、图03 黑名单 php/asp/aspx/exe/sh/sql/bat、图04 upfolder 路径穿越上传 php5、图05 Apache 不解析 php5、图06 up_data 的 type=zip 分支 getfiles+ZipArchive::extractTo(RUN_DIR.update)、图07 runtime/update 下 a.php 执行 phpinfo（PHP 5.6.27）、图08 CNVD 收录（无 CVE）、图09-10 1.7.4 safe_word preg_replace('#\W#','') 修复，均与卡片一致；affected_versions 与原文“zzzphp<=1.7.3、1.7.4 修复”一致。未验证点：原文未讨论入口路由与鉴权，卡片已注明需按实际部署确认；未本地复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-zzzphp-upfolder-zip-autounzip-getshell/
draft: false
kb_aliases:
- zzzphp 文件上传
- zzzphp 组合利用链
- upfolder 目录穿越
- up_data 自解压
- zip 上传解压 getshell
- zzzcms 文件上传漏洞
---

## 一句话结论

zzzphp ≤1.7.3 的 `up_load()` 把请求参数 `upfolder` 原样作为上传目录（不存在会自动创建），`upload()` 又允许客户端用 `uptype` 自定义扩展名白名单，因此可把任意 `.zip` 上传到程序自己的 `zip/` 目录；随后调用 `up_data()` 的 `type=zip` 分支，程序用 `ZipArchive::extractTo()` 把该压缩包自解压到 Web 可访问的 `runtime/update/`，包内的 PHP 文件落地即可执行，两个各自不致命的点组合成任意文件上传 getshell。

## 原理

- **上传目录可控**：`save.php` 的 `up_load()` 中 `$upfolder = getform("upfolder", "both")`，未做过滤直接传给 `upload($file, $uptype, $upfolder, ...)`；`upload()` 在目标目录不存在时会自动创建。攻击者可借 `../` 或直接指定程序内部目录，把文件写到任意可写位置。
- **扩展名白名单由客户端决定**：`upload()` 按 `$uptype` 选择白名单：`file`/`video`/`image` 走配置数组，`default` 分支直接 `explode(',', strtolower($type))`——传 `uptype=zip` 时 `zip` 就成为合法扩展名；程序先过一遍黑名单（`php/asp/aspx/exe/sh/sql/bat`），再检查是否在白名单内。压缩包只校验后缀，不检查包内内容。
- **失败的旁路**：传 `uptype=php5`、文件名 `xxx.php5` 可以上传成功，但 Apache 默认不解析 `.php5`，页面只回显源码，无法利用；文章因此转向 zip。
- **自解压入口**：`up_data()` 的 `case 'zip'` 用 `getfiles($zipdir, 'zip', 'no')` 取出 `RUN_DIR/zip/` 下的压缩包（取第一个），`ZipArchive->open()` 成功后 `extractTo($savepath)`，而 `$savepath = RUN_DIR . 'update/'`。解压目标固定且位于 Web 根内，包内的 `.php` 直接可访问执行。
- **组合链本质**：单看上传——后缀白名单挡住 PHP、目录可控只算任意文件写；单看 `up_data`——只解压程序自己目录里的 zip。把"可控上传目录"指向 `zip/` 后，两个功能被串成"上传 zip → 触发解压 → PHP 落 Web 目录"的完整 getshell。
- **修复方式（1.7.4）**：`up_load()` 对 `upfolder`/`fileName` 调用 `safe_word()`/`safe_key()`，`safe_word()` 用 `preg_replace('#\W#','',$s)` 只保留 `[A-Za-z0-9_]`，去掉了 `/`、`\`、`.`，`upfolder` 无法再穿越到 `zip/` 等内部目录，链条断开。

## 触发条件

- 目标为 zzzphp ≤1.7.3（1.7.4 已修复）。
- 能访问 `save.php` 的 `up_load`/`up_data` 功能入口（原文未讨论鉴权，复现环境直接调用；实战需按目标路由确认可达性与所需权限）。
- PHP 启用 `ZipArchive` 扩展；`runtime/update/` 位于 Web 根内且 PHP 可执行（默认部署满足）。
- 上传目录可写，且攻击者能通过 `upfolder` 把 zip 放到 `RUN_DIR/zip/`（可用相对路径穿越）。

## 利用步骤

1. 制作恶意压缩包：把 `a.php`（phpinfo 或一句话）打进 zip，压缩包保持 `.zip` 后缀。
2. 调 `up_load` 上传：`uptype=zip` 让 zip 进入白名单，`upfolder` 指向 `RUN_DIR/zip/`（如 `../zip/` 或按目标路径调整），使压缩包落在 `up_data` 读取的目录。
3. 调 `up_data` 触发自解压：`type=zip`，程序取 `zip/` 下压缩包并 `extractTo(runtime/update/)`。
4. 访问解压出的 PHP 文件（形如 `/runtime/update/<子目录>/a.php`）确认执行（文章实测返回 phpinfo，PHP 5.6.27）。
5. 将 phpinfo 换成 webshell 或内存马载荷，完成持久化利用。

## PoC

```http
# 1) 上传 zip 到程序 zip 目录（参数名来自源码：uptype/upfolder；进入 up_load 的路由参数按目标实际部署调整）
POST /zzzphp/save.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="uptype"

zip
------x
Content-Disposition: form-data; name="upfolder"

../zip/
------x
Content-Disposition: form-data; name="file"; filename="evil.zip"
Content-Type: application/zip

<zip 内含 a.php>
------x--
```

```http
# 2) 触发自解压（up_data 的 type 参数为 post 取值；路由同上按部署调整）
POST /zzzphp/save.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

type=zip
```

```text
# 3) 访问解压结果（文章实测路径形态）
GET /zzzphp/runtime/update/<子目录>/a.php
# -> phpinfo / webshell 执行
```

端点与 action 名按目标实际路由调整；zip 内可带子目录控制落地路径。

## 变体与关联

- 变体：`upfolder` 还可把图片/PDF 等允许类型写到任意目录，单独构成任意文件写；与自解压组合时才升级为 getshell。
- 变体：若 `runtime/update/` 不可执行，可尝试把 zip 直接放到其它可执行目录后利用解析差异；或利用 zip 内路径控制落地子目录。
- 关联：[[web-generic-file-upload-lylme-update-zip-extract-rce]]、[[web-generic-file-upload-ipa-autounzip-jsp-webshell]]、[[web-generic-file-upload-classcms-13-downloadclass-unfiltered-url-zip]]（其它 CMS 的"上传 zip + 解压落 Web 目录"组合）；[[web-generic-file-upload-ebuycms-weapp-zip-install-htaccess-overwrite]]（解压覆盖配置）。
- 边界：`safe_word` 过滤后的 1.7.4+、上传目录固定白名单、zip 内容白名单校验或解压到非 Web 目录时失效。

## 检测与防御

- 检测：上传请求中 `upfolder` 含 `../`、`/`、`\` 或指向 `zip/`、`runtime/` 等内部目录；`uptype`/`type` 出现非常规值（zip、php5 等）；`runtime/update/` 出现新增 PHP 文件；短时间内"上传 zip → 调用 up_data"的连续请求。
- 防御：上传目录由服务端固定或白名单映射，禁止客户端传入路径；扩展名白名单服务端硬编码，不允许 `default` 分支由客户端决定；不自动解压用户上传的压缩包，确需解压时校验包内文件类型并解压到非 Web 目录。
- 加固：升级到 1.7.4+（`safe_word` 过滤路径字符）；`runtime/` 目录禁止 PHP 执行（Nginx/Apache 配置）；对上传目录做文件完整性监控。
