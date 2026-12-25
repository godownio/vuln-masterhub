---
id: web-generic-file-inclusion-cms-recovery-action-delete-filename-traversal-unlink
title: 某 CMS 恢复接口 action=delete 对提交的 filename 直接 unlink：filename=../../index.php 路径穿越任意文件删除
type: scenario
domain: web
path: web/generic/file-inclusion
technique: cms-recovery-action-delete-filename-traversal-unlink
tags:
- php
- cms
- arbitrary-file-delete
- unlink
- path-traversal
- backend
- web
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1527
  verified_at: '2026-12-22T11:45:20+08:00'
  notes: 已对照原文核对：恢复接口 action=delete 对提交的 filename 直接 unlink、filename=../../index.php 路径穿越任意文件删除，机制/前提/PoC 与原文一致，产品名已匿名化为「某 CMS」；原文未给出响应结果与受影响版本，affected_versions 未设；17 张配图为同一失效占位图，卡片未依赖图中独有细节；dedup 仅自身命中，其余候选为不同 CMS/端点，非同链。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-cms-recovery-action-delete-filename-traversal-unlink/
draft: false
kb_aliases:
- 恢复接口任意文件删除
- action=delete filename 路径穿越
- recovery.php filename 删除
- 备份恢复删除接口 unlink
- 数据库恢复 delete 任意文件删除
---

## 一句话结论

某 CMS 的恢复/备份管理接口 `recovery.php` 在 `action=delete` 分支里对用户提交的 `filename` 参数不做路径校验：文件名不是 `.sql` 时直接把提交的文件名交给删除操作，因此 `filename=../../index.php` 这类相对路径可以穿越出备份目录，删除任意可删文件。

## 原理

- 恢复/备份管理功能需要删除备份目录下的 `.sql` 备份文件，删除对象来自请求参数 `filename`。
- 原文描述的逻辑：`action=delete` 时，若目标是 `.sql` 文件按备份流程删除；若提交的文件名不是 `.sql`，则直接按提交的文件名执行删除（unlink），没有 `basename`、`realpath` 或 `..` 过滤。
- 删除路径直接拼接用户输入，`../` 可让路径从备份目录上跳，指向站点根目录等任意位置，于是可以删除站点首页 `index.php`、安装锁 `install.lock` 等文件。
- 为什么有危害：删除入口文件可致站点不可用；删除 `install.lock` 可使安装向导重新可用，常可配合重装流程写入配置进一步利用（原文未展开该组合）。

## 触发条件

- 能访问该 CMS 的恢复/备份管理接口 `recovery.php`（通常需要后台管理员会话；原文未说明是否要求登录）。
- 存在 `action=delete` 分支，且删除的文件名来自用户可控的 `filename` 参数。
- Web 进程对目标文件有删除权限。

## 利用步骤

1. 确认目标使用该 CMS，访问 `recovery.php` 对应的恢复/备份管理功能，确认删除操作为 `action=delete`。
2. 构造 `filename` 为 `../` 穿越路径，指向备份目录之外的目标文件（如站点根目录的 `index.php`）。
3. 发送删除请求。
4. 观察目标文件是否被删除；若可删 `install.lock`，可尝试触发重装流程（原文未给出该步骤的实证）。

## PoC

```http
GET /recovery.php?&action=delete&filename=../../index.php HTTP/1.1
Host: target.com
```

原文未给出响应/删除结果截图，也未给出受影响版本。

## 变体与关联

- 同类「备份/恢复/模板/图片删除接口按用户提交文件名 unlink」的任意文件删除：[[web-generic-file-inclusion-tuzicms-database-delsqlfiles-unlink]]、[[web-generic-file-inclusion-baijiacms-file-delete-path-traversal-unlink]]、[[web-generic-file-inclusion-bosscms-backup-delete-id-traversal-unlink]]。
- 删除 `install.lock` 触发重装：[[web-generic-auth-cms-reinstall-install-lock-check-patterns]]。
- 后台删除接口的前置权限获取：弱口令、SQL 注入伪造管理员会话等。

## 检测与防御

- 删除前对 `filename` 做 `basename()`/`realpath()` 校验，限定在备份目录内，拒绝 `..`、绝对路径与空字节。
- 删除对象只接受备份记录 ID，由服务端查库得到文件名，不接受用户直接提交路径。
- 恢复/备份接口要求管理员鉴权并校验 CSRF token；Web 进程按最小权限运行，避免对站点源码目录有写/删权限。
