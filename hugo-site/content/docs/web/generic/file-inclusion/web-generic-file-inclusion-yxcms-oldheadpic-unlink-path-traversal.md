---
id: web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal
title: yxcms 1.2.6 修改头像时 oldheadpic 未过滤直接拼 $this->uploadpath 后 @unlink：路径穿越任意文件删除（删全局过滤文件→注入 / 删安装锁→重装）
type: scenario
domain: web
path: web/generic/file-inclusion
technique: yxcms-oldheadpic-path-traversal-unlink-delete
tags:
- php
- yxcms
- cms
- file-delete
- path-traversal
- unlink
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
affected_versions: yxcms 1.2.6（原文标注）
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:18:59+08:00'
  notes: 已对照原文核对：yxcms 1.2.6 oldheadpic 直拼 uploadpath 后 file_exists+@unlink，原文两条利用思路（删全局过滤文件→注入、删安装锁→重装）一致；原文标注 yxcms1.2.6，affected_versions 一致；与 1.4.7 后台 files/del、photo/delpic 卡入口/参数/版本不同，非同一链；PoC 路由为推测（卡内已注明以目标为准）；未本地复现。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal/
draft: false
kb_aliases:
- yxcms 任意文件删除
- oldheadpic unlink 穿越
- yxcms 1.2.6 文件删除
- 删除防注入文件
- 删除 install 锁重装
- unlink 路径穿越
---

## 一句话结论

yxcms 1.2.6 修改头像时处理 `$_POST['oldheadpic']`：`$picpath = $this->uploadpath.$_POST['oldheadpic']; if(file_exists($picpath)) @unlink($picpath);`——用户参数直接拼在 `uploadpath` 后并 `file_exists`+`unlink`，未做 basename/路径归一化，提交 `../../../` 穿越的相对路径即可删除服务器上任意可定位文件；典型利用是删掉全局防注入包含文件（使全站失去过滤→注入）或删掉安装锁文件（→重装漏洞）。

## 原理

- **源码**（yxcms 1.2.6）：
  ```php
  if(!empty($_POST['oldheadpic'])){
      $picpath = $this->uploadpath.$_POST['oldheadpic'];
      if(file_exists($picpath)) @unlink($picpath);
  }
  ```
  `$this->uploadpath` 是用户上传目录的相对/绝对路径常量；`oldheadpic` 完全可控，拼接后未 `realpath` 归一化也未限制目录，`../` 即可穿越。
- **为什么可删任意文件**：`file_exists` 也受穿越影响，在路径存在时即 `@unlink`；`oldheadpic=../../inc/stopsqli.php` 之类可删掉站点任意已知路径的 PHP 文件。
- **高危利用思路（原文列出）**：
  1. 删除全局防注入文件（如 stopsqli/config 包含文件）→ 页面不再过滤 → 配合其它注入点。
  2. 删除安装锁（install.lock / 类似锁文件）→ 重新访问安装程序 → 重装漏洞 getshell。
- **前提**：能访问修改头像/资料的前台接口（登录用户即可）。

## 触发条件

- yxcms 1.2.6（或同逻辑版本），需要登录普通账号并可提交修改头像（oldheadpic）。
- 服务器上目标文件存在且 PHP 进程对文件/目录有删除权限。
- 知道要删的文件相对路径（可猜：/*/ 目录结构与锁文件标准命名）。

## 利用步骤

1. 登录普通用户，进入头像/资料修改上传请求。
2. 提交 `oldheadpic=../../<相对路径>/<目标文件>`（如全局过滤文件、install 锁文件）。
3. 若文件存在且可删，响应正常；随后验证目标文件 404 或行为变化。
4. 删过滤文件后打相应注入；删锁文件后访问 install 重装（写 config getshell 或重设管理员）。

## PoC

```http
POST /index.php?r=user/avatar HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <普通用户会话>

oldheadpic=../../inc/stopsqli.php
```

（具体路由/参数名以目标版本为准；核心参数即 `oldheadpic`。）

## 变体与关联

- 同类 unlink 路径穿越：见 web/generic/file-inclusion 同层多张 `...-unlink` 卡（baijiacms、bosscms、discuz 等）。
- 重装漏洞：[[web-generic-auth-cms-reinstall-install-lock-check-patterns]]。
- 边界：若 `oldheadpic` 被 basename/白名单处理、或删除权限不足则失败；删除后不可恢复，需谨慎测试。

## 检测与防御

- 修复：`$old = basename($_POST['oldheadpic'])` 或只允许记录在库中的头像名；`realpath` 前缀校验在 uploadpath 内；改 `unlink` 前用数据库值而不是用户输入。
- 检测：`oldheadpic` 含 `../`、绝对路径；日志中异常文件删除。
- 防御：文件权限最小化、限制 PHP 对配置目录的写删。
