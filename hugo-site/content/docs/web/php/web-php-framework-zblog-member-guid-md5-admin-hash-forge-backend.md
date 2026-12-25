---
id: web-php-framework-zblog-member-guid-md5-admin-hash-forge-backend
title: ZBlog 掌握数据库写权限后按 md5(md5(明文).guid) 构造管理员密码哈希改库登录后台，主题管理上传主题包落 PHP
type: scenario
domain: web
path: web/php
technique: zblog-member-guid-md5-hash-forge-admin-login
tags:
- php
- zblog
- password-hash
- admin-panel
- database
- webshell
- post-exploitation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1079
  verified_at: '2026-12-12T15:28:26+08:00'
  notes: 已对照原文全文与全部41张图片核对；GetPassWordByGuid公式、mem_GUID同行取盐、md5计算值30492f76均与图片一致；主题上传解压落马与图片相符；原文未声明受影响版本区间，故不设versions；PoC未实际执行
url: /docs/web/php/web-php-framework-zblog-member-guid-md5-admin-hash-forge-backend/
draft: false
kb_aliases:
- ZBlog 改库登录
- ZBlog 密码哈希 md5(md5(pass).guid)
- zb_member mem_Password mem_GUID
- ZBlog 后台主题上传 getshell
---

## 一句话结论

ZBlogPHP 的管理员密码存储为 `md5(md5(明文密码) . guid)`，其中 guid 是该用户记录里的 `mem_GUID`；在已获得数据库写权限时，按此公式用已知明文算出哈希替换 `zb_member.mem_Password` 即可登录后台，随后可借主题管理上传主题包在 `zb_users/theme/<主题>/template/` 落下 PHP 文件。

## 原理

- `zb_system/function/lib/base/member.php` 的 `GetPassWordByGuid($ps, $guid)` 返回 `md5(md5($ps) . $guid)`：先对明文做一次 MD5，再把用户唯一码 guid 当盐拼接后做第二次 MD5。
- guid 不是秘密：它就在同一行 `zb_member.mem_GUID` 中，拥有数据库读权限即可取得，因此可对任意已知明文预先算出合法哈希并写库，无需知道原密码。
- 例：明文 `123456` 的 MD5 为 `e10adc3949ba59abbe56e057f20f883e`，guid `24d876c8772572cf839674c5a176e41c`，拼接后再 MD5 得 `30492f76a0fbcf3906cce8b4b566d6b6`，与库中存储值一致。
- 登录后台后，主题管理支持本地上传并安装主题压缩包并解压到 `zb_users/theme/`；模板目录中的 PHP 文件可被直接访问执行（官方认为“管理员权限下上传 PHP”不构成漏洞，但作为后利用落点仍有效）。

## 触发条件

- 已获得 ZBlog 所在数据库的访问与写权限（本文从内网数据库跳板取得）。
- 能从源码或公开仓库确认密码哈希算法。
- `zb_member` 表可更新，后台主题上传功能可用。

## 利用步骤

1. 查询目标管理员记录：`select mem_ID, mem_Name, mem_GUID, mem_Password from zb_member where mem_ID=1;`
2. 本地计算 `md5(md5('已知明文') . '<mem_GUID>')`。
3. 更新哈希：`update zb_member set mem_Password='<计算值>' where mem_ID=1;`
4. 用已知明文登录 `/zb_system/admin/`。
5. 后利用：主题管理上传主题包（zba/zip）解压，将 PHP 文件放入主题 template 目录，访问 `/zb_users/theme/<主题>/template/<文件>.php` 执行。
6. 操作完成后恢复原哈希。

## PoC

```sql
-- guid 与哈希均取自目标库同一行数据
select mem_GUID, mem_Password from zb_member where mem_ID=1;
update zb_member set mem_Password='30492f76a0fbcf3906cce8b4b566d6b6' where mem_ID=1;
-- 30492f76a0fbcf3906cce8b4b566d6b6 = md5(md5('123456') . '24d876c8772572cf839674c5a176e41c')
```

## 变体与关联

- 若无法写库，可尝试弱口令 + 已知哈希直接碰撞。
- 盐来自库内字段的哈希方案均可按同一思路构造，与“控制数据库后重置管理员哈希登录后台”类手法同源。
- 后台主题/模板编辑落马属于管理员后利用，非独立未授权漏洞。

## 检测与防御

- 密码采用带随机盐的强哈希（bcrypt/argon2）；数据库账号最小权限，禁止业务账号更新管理员表；对 `zb_member` 变更审计；主题上传目录禁止 PHP 执行。
