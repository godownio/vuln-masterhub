---
id: web-generic-file-inclusion-yccms-picaction-pid-unlink
title: YCCMS 3.4 后台图片管理 deletall 把 pid 数组直拼 uploads 路径进 unlink：pid[]=../任意文件 跨目录删除
type: scenario
domain: web
path: web/generic/file-inclusion
technique: yccms-picaction-pid-path-traversal-unlink
tags:
- php
- yccms
- cms
- arbitrary-file-delete
- path-traversal
- unlink
- backend
cve: []
severity: medium
confidence: high
affected_versions: YCCMS v3.4
status: verified
created: '2021-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V894
  verified_at: '2026-11-17T07:16:18+08:00'
  notes: 已对照原文与截图核对：img14 PicAction.class.php deletall 中 $fileDir=ROOT_PATH.'/uploads/'、foreach($_POST['pid'] as $value) 后 $filePath=$fileDir.$value 直入 unlink；img15/16 在 yccms 根创建 test_su.txt；img17 Burp 请求 POST /yccms/admin/?a=pic&m=deletall body pid%5B0%5D=../test_su.txt&send=...；img18 后台图片管理勾选删除；img19/21 目录中 test_su.txt 消失。pid 为数组、参数与卡内 PoC 一致。affected_versions 按原文 v3.4 源码包设置。判重：与 LMXCMS/BeesCMS/mydecms 等删除接口产品/端点不同，dedup 全 related，dup-scan 无本卡 pair。未复现。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-yccms-picaction-pid-unlink/
draft: false
kb_aliases:
- YCCMS 任意文件删除
- PicAction deletall
- pid 数组路径穿越
- unlink 删文件
- uploads 路径拼接
---

## 一句话结论

YCCMS 3.4 后台「图片管理」的删除功能（`PicAction::deletall`）把 POST 数组 `pid` 的每个值直接拼到 `ROOT_PATH.'/uploads/'` 后传入 `unlink()`，没有做 `..`、绝对路径或前缀校验；管理员登录后提交 `pid[]=../test_su.txt` 即可删除 uploads 上级目录（乃至站点其他位置）的任意文件，可配合删除 `install.lock`、配置文件、`.htaccess` 等。

## 原理

- **漏洞代码**：`controller/PicAction.class.php` 的 `deletall()` 在 `isset($_POST['send'])` 后：
  - `$fileDir = ROOT_PATH.'/uploads/';`
  - `foreach ($_POST['pid'] as $value) { $filePath = $fileDir.$value; if (!unlink($filePath)) { 删除失败提示 } else { 跳转 ?a=pic } }`
- **为什么可控**：`pid` 是数组，元素原样拼接到 uploads 目录后，`../` 未被过滤；unlink 接受相对路径并解析 `..`，可删除 uploads 父目录及更深层文件。
- **入口位置与鉴权**：删除动作位于后台图片管理模块 `?a=pic&m=deletall`。首篇审计文章演示时需管理员登录；后续另一篇审计文章给出未带会话 Cookie 的实测请求：仍返回 302 并新建 PHPSESSID、文件被删除——说明该版本 deletall 可能未强制校验会话（以目标环境实测为准）；若确需登录，可配合 CSRF（后台无 token 时）或弱口令扩大利用面。
- **危害**：任意文件删除，可删安装锁触发重装、删 `.htaccess`/配置、破坏站点或配合其他漏洞（如删配置后重装写马）。
- **测试方式**：在 uploads 上一级创建 `test_su.txt`，后台勾选图片触发删除请求，Burp 改 `pid=%5B0%5D=../test_su.txt` 发送后文件消失。

## 触发条件

- 目标为 YCCMS v3.4（原文标注）。
- 可访问后台图片管理模块 `?a=pic&m=deletall`（原文实测存在未携带会话 Cookie 即触发删除的样例，是否要求登录以目标环境为准）。
- Web 进程对目标文件有删除权限（Unix 下需目录写权限，Windows 下需文件权限）。
- 知道待删除文件的相对路径。

## 利用步骤

1. 登录后台，进入「其它功能 → 图片管理」，勾选一张图片并点击删除。
2. Burp 抓包得到 `POST /yccms/admin/?a=pic&m=deletall`，body 含 `pid%5B0%5D=<文件名>&send=...`。
3. 修改 `pid[0]` 为 `../test_su.txt`（uploads 上一级的测试文件），发送。
4. 响应 302/提示成功，检查目标文件已被删除。
5. 按需删除其他相对路径文件（如 `../../config/config.inc.php`、`../../data/install.lock`），结合重装/配置缺陷进一步利用。

## PoC

```http
POST /yccms/admin/?a=pic&m=deletall HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<admin-session>

pid%5B0%5D=../test_su.txt&send=%E5%88%A0%E9%99%A4%E9%80%89%E4%B8%AD%E5%9B%BE%E7%89%87
```

原文实测：`pid[0]=../test_su.txt` 提交后，uploads 上级目录的 `test_su.txt` 被删除。

## 变体与关联

- 同 CMS 其他 `unlink(ROOT_PATH . '/' . $file)` 类文件操作（如 `AdminAction`、`ArticleAction`、`NavAction` 中的 `if(!unlink(...))`）在审计结果中出现，可同样测试路径穿越。
- 任意文件删除 → 删安装锁重装、删配置/锁文件的可组合利用（库内 douphp/其他 CMS 重装卡）。
- Windows 下 `..\` 也可尝试；PHP 对混用分隔符容错。

## 检测与防御

- 检测：后台删除请求 `pid` 含 `..`、`/`、`\` 等穿越字符；删除路径解析后不在 uploads 目录内；站点文件异常消失。
- 防御：`unlink` 前用 `realpath()` 归一化并校验前缀必须为 uploads 目录；文件名白名单/只允许 basename；后台文件操作加 CSRF Token 与二次确认；Web 进程对站点目录最小写权限。
