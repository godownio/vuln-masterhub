---
id: web-php-jms-backend-file-delete-dir-traversal
title: 金微手机商城后台文件删除 dir 参数未过滤：dir=./ 回到根目录删除任意文件
type: scenario
domain: web
path: web/php
technique: backend-file-delete-directory-traversal
tags:
- php
- arbitrary-file-delete
- path-traversal
- unlink
- backend
- jms
- code-audit
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V951
  verified_at: '2026-11-18T04:37:43+08:00'
  notes: 已对照原文正文核对：后台文件管理删除请求，作者在站点根目录新建 2.txt，将 dir 改为 ./ 后删除成功，与卡内 dir 目录穿越删除链一致；原文未展示删除请求参数全文，dir/name 参数名为按请求结构复原。限制：32 张外链图全部失效未落盘，无法核对删除请求抓包；未复现。删除 install.lock 重装组合为卡内标注的变体扩展，原文仅证明任意文件删除。confidence 维持 low。
url: /docs/web/php/web-php-jms-backend-file-delete-dir-traversal/
draft: false
kb_aliases:
- 后台文件删除任意文件
- dir 参数路径穿越删除
- 删除 install.lock 重装
- 金微手机商城任意文件删除
- unlink 目录穿越
---

## 一句话结论

金微手机商城后台文件管理器的删除请求由目录参数 `dir` 与文件名共同组成目标路径，服务端未过滤目录穿越，把 `dir` 改成 `./` 即可从上传目录上跳到站点根目录并删除根目录下任意文件，可用于删除安装锁/配置文件等敏感文件。

## 原理

- 后台文件管理以“当前目录 + 文件名”定位要删除的文件，删除请求携带 `dir`（目录）与文件名参数，服务端拼接后直接 `unlink()`。
- `dir` 参数来自请求且没有 `basename()`、`realpath()` 前缀校验或白名单，`./`、`../` 可以跳出预设的上传目录；`./` 表示脚本当前工作目录（站点根），因此能回到根目录操作。
- 作者在站点根目录新建 `2.txt` 作验证，抓取删除请求后把 `dir` 改为 `./`，即成功删除根目录下的 `2.txt`，证明可删除 Web 进程权限内的任意文件。
- 危害不只是删文件：删除 `install.lock` 等安装锁后可重新触发安装向导，与安装向导写配置代码注入组合成 getshell 链；删除 `.htaccess`、配置文件、备份也可辅助后续利用。

## 触发条件

1. 攻击者已登录后台（后台文件管理功能可达），或删除接口未授权可访问。
2. 删除请求的目录参数 `dir`（或同类目录/路径字段）来自客户端且未规范化、未限制在站点目录内。
3. Web 进程对目标文件有删除权限（同用户部署时通常覆盖站点全部文件）。

## 利用步骤

1. 登录后台进入文件管理/上传管理，对任意文件发起删除并抓包。
2. 观察删除请求中的目录参数与文件名参数。
3. 把目录参数改为 `./`（或 `../` 多级）指向站点根目录，文件名改为目标文件（先用自建文件验证，如根目录 `2.txt`）。
4. 发送请求，确认目标文件被删除。
5. 删除 `install.lock` 后访问安装向导重新安装，配合安装参数写 `config.php` 的代码注入进一步 getshell。

## PoC

无完整 PoC：审计记录中的删除请求包未能还原，以下为按请求结构构造的最小示意。

```http
POST /admin.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

dir=./&name=2.txt
```

验证方式：在站点根目录新建 `2.txt`，把删除请求的 `dir` 改为 `./` 后发送，文件消失即穿越成功。实际参数名与接口路径以目标版本后台实现为准。

## 变体与关联

- 同类后台删除穿越案例：DedeCMS V6 文件管理器 `DeleteFile`、IBOS 数据库恢复 `key[]` 反斜杠穿越、BlueCMS `face_pic3`/`lit_pic` 直接拼 `unlink()`，均为“删除路径可控且无 realpath 校验”。
- 与“删除 install.lock 后重装”组合：先任意文件删除清掉安装锁，再走安装向导的参数写配置文件注入，形成完整 getshell 链。
- 若目录参数还参与后续上传/改名，同一穿越点可能扩展为任意目录写文件。

## 检测与防御

- 删除操作前用 `realpath()` 规范化目标路径并校验前缀仍在允许目录内，文件名统一 `basename()`。
- 目录参数不直接使用客户端值，改由服务端维护的目录 ID/白名单映射。
- 文件管理接口做权限分离与操作审计，删除操作记录完整路径与操作者。
- 安装锁文件设为只读并放在 Web 根目录之外，降低被删后重装的风险。
