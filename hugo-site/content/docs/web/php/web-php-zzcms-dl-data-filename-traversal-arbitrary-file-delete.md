---
id: web-php-zzcms-dl-data-filename-traversal-arbitrary-file-delete
title: ZZCMS 后台 dl_data.php filename 路径穿越任意文件删除：action=del 时直接拼接 ../dl_excel/ 后 unlink
type: scenario
domain: web
path: web/php
technique: zzcms-dl-data-filename-traversal-unlink
tags:
- php
- zzcms
- cms
- file-delete
- path-traversal
- audit
- admin
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:46:39+08:00'
  notes: 已对照原文与图01-02核对：dl_data.php action=del 时 $fp="../dl_excel/".$_GET["filename"] 直接 file_exists/unlink，请求 filename=../1.txt 成功删除，无过滤，与卡一致。原文仅称某 CMS 2019 版本，未明确受影响版本，未设 affected_versions。未验证点：未复现。
url: /docs/web/php/web-php-zzcms-dl-data-filename-traversal-arbitrary-file-delete/
draft: false
kb_aliases:
- dl_data.php 任意文件删除
- filename 路径穿越删除
- zzcms 后台文件删除
- dl_excel 目录穿越
- action=del unlink
---

## 一句话结论

ZZCMS 后台代理信息导入页 `/admin/dl_data.php` 在 `action=del` 时把 `$_GET['filename']` 原样拼进 `../dl_excel/` 后直接 `unlink()`，没有任何过滤或路径归一化；用 `filename=../1.txt` 这类相对路径即可穿越出下载目录，删除服务器上任意可写路径的文件（需后台会话）。

## 原理

- **漏洞代码**：
  ```php
  if ($action=="del") {
      $fp="../dl_excel/".$_GET["filename"];
      if (file_exists($fp)) {
          unlink($fp);
      } else {
          echo "<script>alert('请选择要删除的标签');history.back()</script>";
      }
  }
  ```
  `filename` 直接参与路径拼接，未做 `basename()`、`realpath()` 或目录白名单校验，`../` 序列可以跳出 `dl_excel/`。
- **为什么成立**：`unlink()` 以进程（Web 服务用户）权限执行，只要目标路径存在且可写就会删除；`file_exists()` 只判断存在性，不做目录限制。攻击者可以用 `../` 逐级上跳，甚至配合 `../../` 定位到站点根或系统临时目录。
- **危害**：后台任意文件删除可用于删除 `install.lock`/配置文件后触发重装流程、删除日志清除痕迹、删除关键模板/缓存造成业务异常等；属于后台功能缺陷，前置是拿到管理员会话。
- **原文验证**：请求 `127.0.0.1/admin/dl_data.php?action=del&filename=../1.txt` 后目标文件被删除（页面返回导入代理商信息界面）。

## 触发条件

- 目标为 ZZCMS 后台（原文称"某 CMS 2019 版本"，代码与 `zzcms_*` 表前缀对应 ZZCMS）。
- 攻击者已获得后台管理员会话（该功能位于 `admin/` 目录）。
- 目标路径对 Web 进程可写、存在。

## 利用步骤

1. 登录后台，打开"从 Excel 导入代理商信息"页面（`/admin/dl_data.php`）。
2. 请求 `GET /admin/dl_data.php?action=del&filename=../1.txt`，验证 `../` 穿越与删除。
3. 按需调整层级（`../../`、绝对路径、编码变体）删除目标文件，如安装锁、配置文件、日志。

## PoC

```http
GET /admin/dl_data.php?action=del&filename=../1.txt HTTP/1.1
Host: target
Cookie: <管理员会话>
```

```text
（目标 ../dl_excel/../1.txt 即站点 1.txt 被删除）
```

## 变体与关联

- 同类 CMS 的"下载中心/导入导出"删除功能常见同一模式：`dir . $_GET['file']` + `unlink`，缺少 `basename`/目录约束；与库内各类 `*-del-arbitrary-file-delete` 卡同属后台文件删除家族。
- 若目标支持上传，还可把删除与上传目录配合（删 `.htaccess`、删锁文件触发重装）扩大影响。

## 检测与防御

- 删除前用 `basename($file)` 取文件名，再用 `realpath()` 校验最终路径必须位于 `dl_excel/` 目录内。
- 文件名白名单（只允许 `^[A-Za-z0-9_.-]+$`）并拒绝 `..`、斜杠、绝对路径。
- 删除操作加 CSRF token 与二次确认；最小化 Web 进程对敏感目录的写权限。
