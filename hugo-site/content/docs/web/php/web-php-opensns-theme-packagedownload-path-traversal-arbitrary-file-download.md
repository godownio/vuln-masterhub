---
id: web-php-opensns-theme-packagedownload-path-traversal-arbitrary-file-download
title: OpenSNS 后台主题打包下载 theme 参数未过滤 ../，PclZip 打包 OS_THEME_PATH 之外的任意文件/目录并下载
type: scenario
domain: web
path: web/php
technique: opensns-theme-packagedownload-path-traversal-download
tags:
- php
- opensns
- cms
- path-traversal
- arbitrary-file-download
- pclzip
- admin-panel
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V891
  verified_at: '2026-11-17T05:23:50+08:00'
  notes: 已对照原文与截图核对：ThemeController::packageDownload 的 I('theme')→PclZip(themePath.aTheme) create/_download 代码与截图逐行一致，theme=../index.php POST 请求截图一致；原文未展示下载结果，卡已注明；版本原文未给具体号，未填 affected_versions
url: /docs/web/php/web-php-opensns-theme-packagedownload-path-traversal-arbitrary-file-download/
draft: false
kb_aliases:
- OpenSNS 任意文件下载
- 主题打包下载穿越
- packageDownload 路径穿越
- theme=../index.php
- PclZip 任意目录打包
- 后台任意文件/文件夹下载
---

## 一句话结论

OpenSNS 后台「主题管理 → 下载主题」的 `admin.php?s=/theme/packageDownload` 把 POST 的 `theme` 参数直接拼到 `OS_THEME_PATH` 后面交给 `PclZip` 打包并下载；`theme` 未过滤 `../`，提交 `theme=../index.php` 即可把主题目录之外的任意文件（或目录）打包成 zip 下载，造成任意文件/文件夹读取。

## 原理

- **入口与拼接**：`ThemeController::packageDownload()` 中 `$aTheme = I('theme','','text');`，非空时 `$themePath = OS_THEME_PATH;`，然后：
  - `new PclZip($themePath . $aTheme . '.zip')->create($themePath . $aTheme, PCLZIP_OPT_REMOVE_PATH, $themePath);`
  - 成功后 `$this->_download(get_url($themePath . $aTheme . '.zip'), $aTheme . '.zip');`
- **路径穿越**：`theme` 没有任何 `../`/绝对路径过滤，`$themePath . '../index.php'` 解析后指向主题目录的上一级（Web 根）的 `index.php`；PclZip 以 `$themePath` 为 remove-path 基准打包该文件，生成的 zip 通过 `_download` 返回给请求者。同理可提交 `../../` 指向更上层目录，或指定目录路径打包整个目录。
- **写入位置**：zip 文件写在 `$themePath . $aTheme . '.zip'`，即同样受穿越影响的位置（`../index.php.zip` 会落在 Web 根）；随后以 `$aTheme.'.zip'` 为下载文件名。
- **权限前提**：该功能位于后台，需要已登录的管理员会话（原文测试环境后台无口令，进入后台后即可直接利用）；利用效果是将目标文件/目录内容完整带回本地。
- **边界**：PclZip 只能打包 Web 进程可读的文件/目录，且目标路径需存在；在不同部署下 `OS_THEME_PATH` 的值与目录层级可能不同，`../` 的层数需按实际调整。原文给出了代码与请求，但未展示下载得到的 zip 内容截图。

## 触发条件

- 目标为 OpenSNS，后台主题管理存在 `packageDownload` 功能，`theme` 参数进入 `PclZip` 路径拼接。
- 攻击者已取得后台管理员会话（弱口令/默认口令、CSRF、后台接管等均可）。
- `OS_THEME_PATH` 及其上级目录存在可读的敏感文件/目录（源码、配置、数据库备份、SSH 密钥等）。
- Web 进程对 `$themePath . $aTheme . '.zip'` 的目标位置有写权限（默认主题目录可写时成立）。

## 利用步骤

1. 登录后台，进入「主题管理 → 下载主题」相关功能，抓取 `POST /admin.php?s=/theme/packageDownload` 请求。
2. 将 `theme` 改为 `../index.php`（或 `../../config/config.php` 等目标路径），发送。
3. 服务端将 `OS_THEME_PATH/../index.php` 打包为 `../index.php.zip` 并以下载响应返回，文件名 `../index.php.zip`。
4. 解压下载的 zip，得到目标文件内容；若要打包整个目录，把 `theme` 指向目录路径即可（如 `../` 或 `../../data`）。
5. 根据返回的源码/配置中的数据库口令、密钥等继续横向。

## PoC

```http
POST /admin.php?s=/theme/packageDownload HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<管理员会话>

theme=../index.php
```

对应代码路径：

```php
$aTheme = I('theme', '', 'text');
$themePath = OS_THEME_PATH;
$archive = new PclZip($themePath . $aTheme . '.zip');
$data = $archive->create($themePath . $aTheme, PCLZIP_OPT_REMOVE_PATH, $themePath);
if ($data) {
    $this->_download(get_url($themePath . $aTheme . '.zip'), $aTheme . '.zip');
}
```

## 变体与关联

- `theme` 也可用于打包整个目录（如 `../`、`../../data`），造成源码/备份/上传目录整体泄露。
- 同一后台还存在主题 zip 上传解压到 Theme 目录、`Authorize/ssoCallback` 写 `OcApi/oc_config.php` 后包含等点；原文中这两处因目录写权限被封未打通，本卡不展开。
- 与库内各类「后台路径穿越任意文件下载/读取」卡同类（如 `web-php-thinkphp51-words-import-file-get-contents-traversal-read`、`web-php-ipguard-mapplylist-getdatarecord-auth-bypass-file-read`），产品与 sink 不同。

## 检测与防御

- 对 `theme` 做白名单校验（只允许已知主题名/`^[A-Za-z0-9_-]+$`），并 `realpath` 规范化后强制校验前缀必须等于 `OS_THEME_PATH`。
- 禁用 `../`、绝对路径与目录分隔符；打包与下载的临时 zip 放到 Web 根之外并在下载后删除。
- 强化后台认证（去除默认/空口令、加验证码/2FA/来源限制），并对主题管理操作记审计日志。
- 监控对 `packageDownload` 的 `theme` 参数中 `..`、斜杠等异常特征，以及后台异常 zip 下载行为。
