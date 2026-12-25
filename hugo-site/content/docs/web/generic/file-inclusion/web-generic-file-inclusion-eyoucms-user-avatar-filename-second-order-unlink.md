---
id: web-generic-file-inclusion-eyoucms-user-avatar-filename-second-order-unlink
title: 易优CMS 用户头像 filename 二次删除：先把 /robots.txt 设为头像，再次改头像触发 unlink 删除站点根目录文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: eyoucms-avatar-filename-second-order-unlink
tags:
- php
- cms
- eyoucms
- arbitrary-file-delete
- second-order
- unlink
- code-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1149
  verified_at: '2026-12-13T11:24:06+08:00'
  notes: 已对照原文全文与12张图片核对；老版本删除逻辑按图10修正为stristr取反加preg_replace加unlink，新版图12限制为handle_subdir_pic加格式与前缀校验；两次提交触发、robots.txt删除与200响应与图11一致；原文未给版本号，未复现
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-eyoucms-user-avatar-filename-second-order-unlink/
draft: false
kb_aliases:
- 易优CMS 任意文件删除
- edit_users_head_pic filename
- 头像二次删除
- 旧头像 unlink 删除
- EyouCMS arbitrary file delete
- filename=/robots.txt
---

## 一句话结论

老版本易优CMS 的用户头像编辑接口 `m=user&c=Users&a=edit_users_head_pic` 把请求参数 `filename` 直接当作新头像路径入库，并在下一次修改头像时删除"上一次的头像路径"；由于 `filename` 未限制为上传目录内的相对路径，先提交 `filename=/robots.txt`，再随便提交一次新头像，旧路径就会被 `unlink`，从而删掉站点根目录的 `robots.txt`（同理可删 `install.lock`、配置或缓存文件）。新版对该参数加了格式/目录限制后失效。

## 原理

- **入口与参数**：控制器 `Users::edit_users_head_pic()` 用 `$head_pic_url = input('param.filename/s', '')` 取用户可控的 `filename`；非 http URL 时把它写入当前用户的 `head_pic` 字段并更新（同时同步管理员表对应记录）。
- **二次消费点**：同一方法在更新成功后执行"删除之前的头像文件"逻辑。老版本（图10）在 `!stristr($this->users['head_pic'], '/public/static/common/images/')` 成立时，用 `preg_replace` 把旧 `head_pic` 规整成相对路径后 `@unlink('..'…)`；新版（图12）改用 `$old_head_pic` + `handle_subdir_pic()`，并增加 `filename` 正则格式与 `/uploads/user/<id>/allimg/` 前缀校验。危险值先入库、下一次请求才被删除，是典型的二次（存储型）文件删除。
- **为什么能删根目录文件**：`filename` 接受以 `/` 开头的绝对路径（示例 `/robots.txt`）；老版本只排除含 `/public/static/common/images/` 的默认头像路径，其余值经 `preg_replace` 处理后拼接 `..` 前缀 `@unlink`，相对站点入口目录解析即可命中根目录文件；老版本没有把路径限制在 `/uploads/user/<用户>/allimg/` 之类目录内，也没有 `basename()`/`realpath()` 前缀校验。
- **为什么要点两次**：第一次提交只是把 `/robots.txt` 存成 head_pic；第二次提交（任意合法新文件名）才触发"删除上一次头像"分支，把第一次存进去的路径 unlink。示例响应 200、请求体 `filename=/robots.txt&ajax=1`，站点根目录的 robots.txt 随后消失。
- **危害边界**：只能删除 Web 进程有权限删除的已存在文件；但可删除 `install.lock`（触发重装流程）、`.htaccess`、配置文件、缓存/日志、其它用户上传文件，为后续重装接管或拒绝服务铺路。
- **版本差异**：作者用新版复现时发现 `filename` 被限制（对格式/目录做校验），说明官方在新版修复了该入口；老版本（泄露源码对应的版本）无此限制。原文未给出具体版本号。

## 触发条件

- 目标运行存在该缺陷的老版本易优CMS，且用户头像编辑接口可达（登录用户/会员中心即可，部分站点未登录也可到入口）。
- `filename` 参数由客户端提交且未做目录/后缀/路径校验。
- 第一次提交的恶意路径能成功写入数据库（`head_pic` 字段）；第二次提交触发旧头像删除逻辑。
- Web 进程用户对目标文件有删除权限（站点目录通常可写）。

## 利用步骤

1. 登录/访问用户中心，抓取修改头像请求：`POST /index.php?m=user&c=Users&a=edit_users_head_pic`，请求体含 `filename`。
2. 第一次提交 `filename=/robots.txt&ajax=1`（或 `../../install.lock`、`/application/config.php` 等目标），确认返回成功、头像字段被更新为该路径。
3. 第二次提交任意新的 `filename`（如 `/uploads/user/1/allimg/xxx.jpg` 或另一个绝对路径），服务端进入"删除之前的头像文件"分支，对第一次保存的 `/robots.txt` 执行 `unlink`。
4. 访问/对比目标文件确认已被删除（如 `GET /robots.txt` 返回 404）。
5. 按需重复"设置目标路径 → 再改一次头像"删除多个文件；操作后恢复头像为正常图片减少痕迹。

## PoC

```http
POST /index.php?m=user&c=Users&a=edit_users_head_pic HTTP/1.1
Host: target
Cookie: PHPSESSID=...
Content-Type: application/x-www-form-urlencoded

filename=/robots.txt&ajax=1
```

```http
# 第二次提交任意新头像，触发删除上一次保存的 /robots.txt
POST /index.php?m=user&c=Users&a=edit_users_head_pic HTTP/1.1
Host: target
Cookie: PHPSESSID=...
Content-Type: application/x-www-form-urlencoded

filename=/uploads/user/1/allimg/20240101/1-1.jpg&ajax=1
```

说明：原文在泄露源码环境验证删除根目录 robots.txt，未给出 CMS 版本号；新版本已对 filename 加限制。PoC 未在本会话执行。

## 变体与关联

- **通用二次 unlink 删除**：先存路径、后删除的图片/附件/头像/备份字段均可套用，见 [[web-generic-file-inclusion-cms-image-url-second-order-unlink-delete]]（后台图片 URL 存 `../rmme.txt` 再删图）；本草稿的差异是前台/用户头像入口 + 绝对路径 `/robots.txt` + 改两次头像触发。
- **同类 CMS unlink 删除**：[[web-generic-file-inclusion-baijiacms-file-delete-path-traversal-unlink]]、[[web-generic-file-inclusion-bosscms-backup-delete-id-traversal-unlink]]、[[web-generic-file-inclusion-tuzicms-database-delsqlfiles-unlink]]。
- **变体**：`filename` 若被限制后缀，可试 `/.htaccess`、`/install.lock`、`/data/conf/config.php` 等带后缀目标；若只允许相对路径，用 `../` 穿越；若删除分支有目录前缀判断，尝试把恶意路径放在合法前缀子目录下。
- **边界**：目标文件不存在、Web 用户无删除权限、新版已限制 filename、或删除分支对旧路径做了 basename/realpath 校验时失效。

## 检测与防御

- **修复**：`filename` 只接受服务端生成的受控相对路径；入库前 `basename()` 并限定在 `/uploads/user/<id>/` 内；删除前 `realpath()` 后校验前缀，禁止绝对路径与 `..`、空字节。
- **设计**：数据库只存文件名/附件 ID，删除时由服务端按 ID 拼接受控目录；头像删除只删固定目录下的已知文件。
- **权限**：Web 用户不得对站点根目录、`install.lock`、配置文件有删除权限；上传/缓存/配置目录分离。
- **检测**：`edit_users_head_pic` 等接口的 `filename` 出现 `/` 开头、`..`、非图片后缀；头像字段指向站点根/配置路径；`robots.txt`、`install.lock`、`.htaccess` 等文件消失或完整性告警。
