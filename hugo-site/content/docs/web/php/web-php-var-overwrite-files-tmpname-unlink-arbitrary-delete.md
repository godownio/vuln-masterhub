---
id: web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete
title: 变量覆盖漏掉 _FILES：用 GET 构造 _FILES[file][tmp_name] 控制上传校验失败分支的 unlink，任意删除文件（可删安装锁重装 getshell）
type: scenario
domain: web
path: web/php
technique: php-var-overwrite-files-tmpname-unlink-arbitrary-delete
tags:
- php
- variable-overwrite
- files
- unlink
- arbitrary-file-delete
- cms
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1275
  verified_at: '2026-12-14T22:18:15+08:00'
  notes: '已对照原文核对：注册循环仅遍历 _GET/_POST、黑名单 #^(GLOBALS|_GET|_POST|_SESSION|_COOKIE)# 漏 _FILES，GET 构造 _FILES[file][tmp_name] 与 name 后进入后缀校验失败分支 unlink(tmp_name) 任意删除，与原文示例一致；重装 getshell 为原文思路延伸、未复现，卡内已标注；原文未声明受影响版本，未设 affected_versions；无来源字段，路径合法。'
url: /docs/web/php/web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete/
draft: false
kb_aliases:
- _FILES 变量覆盖
- 任意文件删除
- tmp_name 控制 unlink
- 超全局 _FILES 未过滤
- 删安装文件重装
---

## 一句话结论

当全局变量注册循环只遍历 `_GET/_POST`、黑名单只列 `GLOBALS|_GET|_POST|_SESSION|_COOKIE` 而漏掉 `_FILES` 时，攻击者可用普通 GET 参数构造出整个 `$_FILES` 数组：`?_FILES[file][tmp_name]=test.txt&_FILES[file][name]=1.php`；上传处理代码按 `name` 判定后缀不是图片后执行 `unlink($_FILES['file']['tmp_name'])`，于是 `tmp_name` 指向的任意文件被删除——删除安装锁/安装文件后可触发重装流程，进而设置攻击者控制的管理员/数据库拿到 getshell。

## 原理

- **`$_FILES` 可以被请求参数伪造**：应用层 `foreach (array('_GET','_POST') as $r) { foreach ($$r as $k => $v) { ... ${$k} = _RunMagicQuotes($v); } }` 会把键 `_FILES` 注册成全局变量 `${'_FILES'}`，即整个 `$_FILES` 超全局被替换为攻击者数组。黑名单 `#^(GLOBALS|_GET|_POST|_SESSION|_COOKIE)#` 只拦截这几个名字，`_FILES` 不在其中，过滤直接放行。真实文件上传解析产生的 `$_FILES` 结构（`name/type/tmp_name/error/size`）与这里的伪造结构相同，后续代码无法区分来源。
- **上传校验失败分支的 unlink**：示例代码取 `$_FILES['file']['name']` 的后缀，判断不在 `['jpg','png']` 时执行 `unlink($_FILES['file']['tmp_name'])` 并退出。正常业务里 `tmp_name` 是 PHP 生成的临时文件，删除它是安全的；但 `$_FILES` 被覆盖后，`name` 与 `tmp_name` 都来自请求参数：把 `name` 设成 `1.php` 触发失败分支，把 `tmp_name` 设成任意路径，`unlink` 就会删除该路径。
- **为什么能升级为 getshell**：删除权限继承 Web 进程账号，可删站点内可写文件。典型路径是删除 `install.lock`/安装目录中的文件，使 CMS 重新进入安装流程；攻击者随后提交自己的数据库配置与管理员账号，安装完成后直接登录后台，再借后台写模板/上传等功能落 webshell。原文只演示了删除 `test.txt` 成功，重装 getshell 属于同一原语的自然延伸，未在该文中完整复现。
- **前提与边界**：需要应用层变量注册逻辑覆盖 `_FILES`（或黑名单遗漏）；上传处理在失败分支直接 `unlink` 用户可控的 `tmp_name`；目标文件对 Web 账号可删；若 `unlink` 前做了 `basename()`、固定临时目录前缀或 `realpath` 校验，则只能删临时目录内文件。PHP 自身会拒绝伪造的真实上传字段，但这里是应用层覆盖后的纯数组，与 `is_uploaded_file()` 校验无关（代码若先调用它则可阻断）。

## 触发条件

- 公共初始化存在 `foreach (_GET/_POST ...) ${$k} = $v` 注册，且黑名单未包含 `_FILES`（或过滤/注册集合不一致）。
- 文件上传处理在“后缀不允许”等失败分支中 `unlink($_FILES[...]['tmp_name'])`，且未校验该路径是否在系统临时目录、未用 `basename`/`realpath` 限制。
- Web 进程对目标文件有删除权限；若走重装 getshell，还需存在安装程序且安装锁可删。
- WAF 未拦截参数名 `_FILES[`。

## 利用步骤

1. 审计公共文件：确认变量注册遍历 `_GET/_POST`、黑名单缺少 `_FILES`，并找到使用 `$_FILES` 的上传接口与失败分支 `unlink`。
2. 构造请求覆盖 `$_FILES`：`?_FILES[file][tmp_name]=<目标路径>&_FILES[file][name]=1.php`，`name` 故意取非图片后缀以进入删除分支。
3. 发送请求，观察返回“文件后缀不允许”等提示；确认目标文件已被删除（可先删一个无害测试文件验证）。
4. 删除安装锁/安装目录文件（如 `install.lock`、`install/` 下的校验文件），访问安装入口重新安装。
5. 在安装流程中填写攻击者控制的数据库地址/管理员账号，安装完成后登录后台，通过模板编辑、备份恢复或上传功能写入 webshell。
6. 修复验证：变量注册拒绝 `_FILES` 键、上传失败分支用 `basename` 并限定临时目录后，任意路径删除应失效。

## PoC

```http
GET /?_FILES%5Bfile%5D%5Btmp_name%5D=test.txt&_FILES%5Bfile%5D%5Bname%5D=1.php HTTP/1.1
Host: target
```

解码后：`?_FILES[file][tmp_name]=test.txt&_FILES[file][name]=1.php`。上传处理看到 `name=1.php` 后缀不允许，执行 `unlink($_FILES['file']['tmp_name'])` 删除 `test.txt`；把 `tmp_name` 换成安装锁文件路径即可进入重装 getshell 路线。

## 变体与关联

- **其他超全局覆盖**：`_SESSION` 覆盖伪造会话见 [[web-php-seacms-variable-override-session-admin-hashstr-getshell]]、[[web-generic-auth-duomicms-variable-override-session-forge]]；`GLOBALS` 覆盖见 [[web-php-var-overwrite-superglobal-key-cookie-isset-globals-bypass]]。
- **任意文件删除的同类落点**：[[web-generic-file-inclusion-tuzicms-database-delsqlfiles-unlink]]（后台 sqlfilename 穿越删 `install.lock`）、[[web-php-rce-tongda-oa-v116-file-delete-auth-upload-traversal]]（删 `auth.inc.php` 使上传未授权再 getshell）、[[web-php-xdcms-data-delete-path-traversal-unlink-dir]]（路径穿越删目录）。
- **变体方向**：`_FILES` 覆盖也可用于伪造 `error=0`、`size` 等字段绕过其他上传检查；若代码对 `tmp_name` 做 `move_uploaded_file`，伪造路径同样可能把任意文件“移动”到上传目录（取决于实现）。
- **边界**：`is_uploaded_file()`/`move_uploaded_file()` 会校验真实上传临时文件，能阻断伪造的 `tmp_name`；仅当代码直接使用 `$_FILES[...]['tmp_name']` 做文件操作时成立。

## 检测与防御

- **代码审计**：grep `unlink($_FILES`、`tmp_name`、`move_uploaded_file`；检查变量注册黑名单是否包含 `_FILES` 及全部超全局名；上传失败分支是否直接信任 `tmp_name`。
- **修复**：变量注册先做键名白名单，拒绝 `_FILES`/`_SESSION`/`GLOBALS` 等超全局名；上传处理使用 `is_uploaded_file()`/`move_uploaded_file()`，失败时只删除系统临时目录内的真实临时文件（`basename` + 固定前缀 + `realpath` 校验）；安装完成后保留并校验安装锁，重装入口要求额外凭据。
- **检测/加固**：WAF 对参数名中出现 `_FILES[` 的请求告警；文件系统审计监控 Web 进程对安装目录、配置文件的删除；限制 Web 账号对站点目录的删除权限，安装目录设为只读。
