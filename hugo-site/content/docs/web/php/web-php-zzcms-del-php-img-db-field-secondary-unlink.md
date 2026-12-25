---
id: web-php-zzcms-del-php-img-db-field-secondary-unlink
title: ZZCMS user/del.php 按数据库 img 字段二次拼接 unlink：先用 user/zssave.php 发布信息把 img 改成 /install/install.lock，再触发删除删锁重装 getshell
type: scenario
domain: web
path: web/php
technique: zzcms-del-php-db-img-field-secondary-unlink
tags:
- php
- cms
- zzcms
- arbitrary-file-delete
- second-order
- unlink
- reinstall
cve:
- CVE-2018-13056
- CVE-2018-16344
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:37:13+08:00'
  notes: 已对照原文核对（截图外链未归档）：CVE-2018-13056/CVE-2018-16344，user/del.php 55-69 行 tablename=zzcms_main 分支查 img/flv/editor，img!=/image/nopic.gif 时加 ../ 后 file_exists/unlink；user/zssave.php 发布信息可改 img=/install/install.lock 删锁重装；16344 需管理员开启视频上传；原文点名可配合安装漏洞 CVE-2018-8966 getshell（已补入正文，知识库与 staging md 同步）；『原文截图未归档，del.php 参数传递方式以目标版本为准』标注得当。dedup 仅命中自身，related 均为其它 CMS 删除或同站安装绕过卡，非同一链。cve 两项与原文一致；未设 affected_versions 合理；domain=web 与 path=web/php 一致；非 DoS。
url: /docs/web/php/web-php-zzcms-del-php-img-db-field-secondary-unlink/
draft: false
kb_aliases:
- CVE-2018-13056
- CVE-2018-16344
- zzcms 前台任意文件删除
- del.php tablename zzcms_main
- 删除 install.lock 重装
- img 字段二次文件删除
---

## 一句话结论

ZZCMS `user/del.php` 55-69 行：传入 `tablename=zzcms_main` 进入分支，查询 `zzcms_main` 的 `img`、`flv`、`editor` 字段值；`img` 不等于默认图 `/image/nopic.gif` 时就在前面加 `../` 并 `file_exists` 后 `unlink`——删除的路径来自数据库里的「二次数据」。而 `img` 可由 `/user/zssave.php` 发布信息时控制：上传图片后抓包把 `img` 改成 `/install/install.lock`，再访问 `del.php` 即删掉安装锁，配合安装向导重装漏洞直接 getshell。

## 原理

- **删除逻辑读库拼路径**：`user/del.php` 对 `tablename=zzcms_main` 分支执行 SQL 取出 `img`/`flv`/`editor` 三个字段；判 `img != '/image/nopic.gif'` 后把值前加 `../`（相对 user/ 目录向上）并 `file_exists` → `unlink`。路径完全由库字段决定，没有白名单或目录归一化。
- **二次数据可被用户写入**：`/user/zssave.php`（发布/保存信息）接收用户提交，`img` 值可以直接被抓包改成任意路径（原文改 `/install/install.lock`）。因为文件删除发生在稍后的 `del.php` 请求，「写入数据库 → 再次请求读库删除」构成二次（存储型）文件删除，与直接参数字符串过滤无关。
- **删安装锁 → 重装 getshell**：ZZCMS 安装向导在 `install.lock` 丢失后允许重新安装；原文点名可配合已爆出的安装漏洞 CVE-2018-8966 直接 getshell（该 CMS 还有安装向导 step 绕过/extract 覆盖写 `inc/config.php` 的漏洞，另卡），删锁后即可重装写 webshell。
- **CVE 区分**：CVE-2018-13056 走 `user/zssave.php` 的图片信息字段；CVE-2018-16344 思路相同但经由上传视频（对应 `flv` / 视频字段），该功能需管理员开启才可用。原文指出同类二次删除在 `user/manage.php` 等许多地方也存在。
- **破坏面**：只要文件路径可写成 `../` 之后能被 `file_exists` 放行且 Web 进程可写（安装锁在 Web 根下），即可删。

## 触发条件

- 目标为含该问题的 ZZCMS 版本（原文 8.3；CVE-2018-13056 / CVE-2018-16344）。
- 已注册任意前台账号，可访问 `/user/zssave.php` 发布信息（CVE-2018-16344 变体需管理员开启上传视频）。
- `del.php` 的 `tablename=zzcms_main` 分支未做鉴权/路径校验；目标文件存在且 Web 进程可写。

## 利用步骤

1. 注册并登录前台账号，进入 `/user/zssave.php` 发布信息（上传图片），抓包。
2. 把请求里的 `img` 改成要删的文件，如 `/install/install.lock`（原文按题目环境把 `../` 前缀后定位到 Web 根下的安装锁），提交保存。
3. 访问 `/user/del.php`（携 `tablename=zzcms_main` 一类触发参数）执行该删除分支。
4. 删除成功后页面/重定向会显示安装向导入口（「删除成功显示重装了」）。
5. 进入重装流程，结合安装向导绕过/extract 覆盖写 `inc/config.php` 的漏洞 getshell（见关联卡）。

## PoC

```http
# 1) 发布信息时把 img 改成目标文件（tablename=zzcms_main 分支的删除路径由该字段决定）
POST /user/zssave.php HTTP/1.1
Host: target
Cookie: <前台登录 Cookie>
Content-Type: application/x-www-form-urlencoded

...&img=/install/install.lock
```

```text
# 2) 触发 del.php 的 zzcms_main 分支，删除该文件
#    原文：访问 /user/del.php（带 tablename=zzcms_main），成功后站点提示重装
#    注：原文截图未归档，del.php 的参数传递方式（GET/POST）以目标版本为准
GET /user/del.php?tablename=zzcms_main HTTP/1.1
Host: target
Cookie: <前台登录 Cookie>

# 3) /install/index.php 重新安装 → 结合 install step 绕过写 config getshell
```

## 变体与关联

- 关联：[[web-php-rce-zzcms-install-step-lock-bypass-extract-config-code-injection]]（删锁后的下一步：不改 install.lock 直接 POST step 跳过检测，extract 覆盖 url 写 `inc/config.php` getshell）。
- 关联：[[web-php-zzcms-dl-data-filename-traversal-arbitrary-file-delete]]（同 CMS 另一处任意文件删除：后台 dl_data.php filename 直接路径穿越，非二次库字段）。
- 变体：CVE-2018-16344 走视频上传字段（需管理员开启视频功能）；同类删除还存在于 user/manage.php 等处。
- 边界：`flv`/`editor` 等其它字段是否同样被 unlink 取决于版本；`../` 前缀与 `file_exists` 约束了路径写法；删除发生在 Web 进程可写范围内。

## 检测与防御

- 检测：`user/zssave.php` 请求里 `img` 出现绝对路径或 `install.lock` 等非图片路径；随后 `del.php` 触发的 `unlink` 日志；`install.lock` 消失后的重装访问。
- 防御：删除路径使用白名单 + `realpath` 前缀校验且不得来自用户可控库字段；`img` 字段只允许已上传附件的相对文件名；不依赖 install.lock 单文件做安全边界（重装流程需鉴权/口令）。
