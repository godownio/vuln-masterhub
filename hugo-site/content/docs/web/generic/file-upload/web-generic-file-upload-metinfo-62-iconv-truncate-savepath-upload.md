---
id: web-generic-file-upload-metinfo-62-iconv-truncate-savepath-upload
title: MetInfo <= 6.2.0 前台任意文件上传：savepath/is_rename 参数可控 + Windows PHP<=5.3 iconv(utf-8→GBK) 截断路径写 PHP 木马
type: scenario
domain: web
path: web/generic/file-upload
technique: metinfo-iconv-truncate-savepath-upload
tags:
- php
- metinfo
- file-upload
- iconv
- truncate
- windows
- webshell
- cms
- uploadify
cve: []
severity: critical
confidence: high
affected_versions: MetInfo <= 6.2.0；Windows + PHP <= 5.3（原文明确）
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1300
  verified_at: '2026-12-15T11:03:34+08:00'
  notes: 已对照原文及9张图核对：01/02 doupfile 与 set_upfile/set_upload 源码、03 upload 黑白名单、04/05 set_savename(iconv) 与 upload 路径拼接+iconv、06 makedir、07 sqlinsert 反斜杠换斜杠、08 admin/index.php IN_ADMIN 与 m/n/c/a 路由均一致；09.gif 抽帧核实第52帧 upload 目录残留 a.php<0x80> 目录并出现 a.php、终端 python met.py 输出『存在Metinfo<=6.2.0 任意文件上传漏洞!!』，第158帧 Sublime 显示 upload/a.php 内容 <?php phpinfo();?>；卡片中 gif 残留目录名乱码已规范为 a.php<0x80>。affected_versions『MetInfo <= 6.2.0；Windows + PHP <= 5.3』与原文『Windows环境、PHP版本<=5.3』『漏洞影响至最新版 6.2.0』一致，未改动；原文无 CVE，cve 留空；dedup top 均为 related（MetInfo 5.0.4 met_admin_table 注入卡、ob_destruct 写文件卡及 NUL 截断类卡），非同链；无 sources 字段、无 CTF/比赛名、domain=web 与 path 第一段一致。未验证点：原文未给完整 EXP 数据包，未实机复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-metinfo-62-iconv-truncate-savepath-upload/
draft: false
kb_aliases:
- MetInfo 6.2.0 任意文件上传
- MetInfo iconv 截断上传
- iconv utf-8 GBK 截断
- MetInfo uploadify savepath 可控
- a.php%80
- MetInfo doupfile
- uploadify.class.php 任意上传
- MetInfo 前台任意文件上传
---

## 一句话结论

MetInfo <= 6.2.0 的 uploadify 上传模块把 `$_M['form']` 中用户可控的 `savepath`/`is_rename` 等直接写入 upfile 对象；在 Windows + PHP <= 5.3 下，`upfile::upload()` 对拼接出的 `$file_name = savepath.savename` 调用 `iconv("utf-8","GBK",$file_name)` 时遇到非法字节会截断。把 savepath 设成含 `a.php%80\..\`（`%80` 可作 Windows 目录名），`makedir` 建目录后 iconv 把整串截断为 `.../upload/a.php`，白名单内的 `1.jpg` 内容就写进 `.php` 文件；再经 `admin/index.php`（`define('IN_ADMIN', true)`）的 m/n/c/a 路由跳过 `sqlinsert()` 把 `\` 换 `/` 的处理，绕开 savepath 的 `./` 过滤，实现前台任意文件上传。

## 原理

- **用户可控的上传参数**：`app/system/include/module/uploadify.class.php` 的 `uploadify::doupfile()` 从 `$_M['form']` 取 `savepath/format/maxsize/is_rename/is_overwrite` 组成 `$info` 调 `set_upload($info)`；`set_upload()` 用 `$info['savepath']`、`$info['is_rename']` 等下发给 upfile（`set_upfile()` 默认 savepath 为 `file`）。`is_rename` 决定 `set_savename()` 是否重命名，置为不重命名时最终文件名取原始上传名。
- **后缀校验**：`upfile::upload()` 用 `getext($filear["name"])`（取最后一个 `.` 之后）做黑名单（`php/aspx/asp/jsp/js/asa`）与 `met_file_format` 白名单判断。上传名用白名单后缀（如 `1.jpg`）即可通过。
- **路径校验与拼接**：`upload()` 要求 `stripos($this->savepath, PATH_WEB.'upload/') === 0`（以 web 根下 `upload/` 开头）且 `!strstr($this->savepath, './')`；然后 `makedir($this->savepath)` 按 `/` 逐级 `mkdir`（任何一级失败即 error 返回），再拼绝对路径 `$file_name = $this->savepath.$this->savename;`；若 `stristr(PHP_OS,"WIN")` 为真执行 `$file_name = @iconv("utf-8","GBK",$file_name);`，最后 `move_uploaded_file`/`copy` 写入。
- **iconv 截断**：PHP <= 5.3（Windows）的 `iconv("utf-8","GBK", ...)` 遇到不能转换的孤立字节（如 `%80`）时截断输出、只保留非法字节之前的内容。savepath 取 `/.../upload/a.php%80\..\`、原始上传名 `1.jpg`（is_rename=false）时，拼接路径 `/.../upload/a.php\x80\..\1.jpg` 经 iconv 变成 `/.../upload/a.php`；后缀校验看到的是 `jpg`，写入的却是 `a.php`。
- **为什么是 `%80` 不是 `%81`**：`%81` 在 Windows 下不能出现在文件名/目录名中，`makedir()` 创建该级目录会失败导致流程提前终止（原作者遇到的坑）；`%80` 在 Windows 下可以作目录名（原文实测，直接打通）。`\` 是 Windows 路径分隔符，`..\` 不含 `./` 字面量，能过 `strstr(savepath,'./')` 检查，makedir 逐级创建 `a.php<0x80>` 目录后由 `..` 回到上层（原 gif 中 upload 下残留 `a.php<0x80>` 目录）。
- **sqlinsert 与 admin 路由绕过**：原文指出未定义 `IN_ADMIN` 时 `$_M['form']` 的数据会经 `sqlinsert()`（`common.func.php`）处理，其中 `str_ireplace("\\","/",$string)` 把 `\` 换成 `/`：payload 变成 `a.php%80/../1.jpg`，含 `./` 被 `strstr(savepath,'./')` 拦截。`admin/index.php` 开头 `define('IN_ADMIN', true)`，而它把 `$_GET['m'/'n'/'c'/'a']` 定义为 M_MODULE/M_NAME/M_CLASS/M_ACTION 后 `require_once '../app/system/entrance.php'` 路由到任意模块——经该入口走上传逻辑即可跳过 sqlinsert，保留反斜杠。

## 触发条件

- MetInfo <= 6.2.0（原文“漏洞影响至最新版 6.2.0”）；
- Windows 环境 + PHP <= 5.3（iconv utf-8→GBK 截断行为成立）；
- 有可被请求触发的 uploadify 上传入口（`$_M['form']` 的 savepath/is_rename 等可由请求控制；原文复现从后台找上传点抓包，按参数构造请求）；
- 能经 `admin/index.php` 的 m/n/c/a 路由触发同一上传逻辑使 `IN_ADMIN` 已定义（否则 sqlinsert 把 `\` 换 `/` 命中 `./` 过滤）。

## 利用步骤

1. 指纹确认 MetInfo <= 6.2.0、Windows + PHP <= 5.3。
2. 找到调用 uploadify 上传模块的功能点（后台的上传处），抓包，记录 `$_M['form']` 对应字段（`formname`、`savepath`、`is_rename` 等）。
3. 构造请求：`savepath` 设为 `<web根>/upload/a.php%80\..\` 形式（以 PATH_WEB.'upload/' 开头、不含 `./`），`is_rename` 设为不重命名，上传文件原始名用白名单后缀（如 `1.jpg`，内容为 PHP 代码）。
4. 通过 `admin/index.php?m=...&n=...&c=...&a=...` 的 m/n/c/a 路由发起同一上传逻辑，使 `IN_ADMIN=true`、跳过 sqlinsert 的反斜杠→斜杠替换。
5. 服务端 makedir 建 `a.php<0x80>` 目录，iconv 把 `/upload/a.php\x80\..\1.jpg` 截断为 `/upload/a.php`，上传内容写入该文件。
6. 访问 `/upload/a.php` 验证（原文 EXP gif 中该文件内容为 `<?php phpinfo();?>`），替换为 webshell。

## PoC

原文未给出完整 EXP，只给思路与关键 payload 片段（原文：登录后台找上传点抓包，按上述必要参数构造数据包）。核心 payload 形态：

```text
# savepath + savename 拼接后的后缀片段（Windows，PHP <= 5.3）
a.php%80\..\1.jpg
# 其中 1.jpg 是原始上传文件名（is_rename=false 不重命名），%80 使 iconv 截断 -> 实际写入 .../upload/a.php

# 若入口未定义 IN_ADMIN，sqlinsert() 的 str_ireplace("\\","/",...) 会把它变成：
a.php%80/../1.jpg     # 含 "./" 被 strstr(savepath,'./') 拦截
# 绕过：走 admin/index.php 的 m/n/c/a 路由（该文件 define('IN_ADMIN', true)）触发同一上传逻辑
```

关键代码路径（原文截图要点）：

```text
uploadify.class.php  doupfile(): $info['savepath']=$_M['form']['savepath']; ... $this->set_upload($info); $this->upload($_M['form']['formname']);
upfile.class.php     upload(): $this->set_savename($filear["name"], $this->is_rename);
                     if (stripos($this->savepath, PATH_WEB.'upload/') !== 0) error;
                     if (strstr($this->savepath, './')) error;
                     if (!makedir($this->savepath)) error;
                     $file_name = $this->savepath.$this->savename;
                     if (stristr(PHP_OS,"WIN")) { $file_name = @iconv("utf-8","GBK",$file_name); }
                     move_uploaded_file($file_tmp, $file_name) / copy(...)
common.func.php      sqlinsert(): $string = str_ireplace("\\","/",$string);
admin/index.php      define('IN_ADMIN', true); ... $_GET['m'/'n'/'c'/'a'] -> M_MODULE/M_NAME/M_CLASS/M_ACTION; require_once '../app/system/entrance.php';
```

原文 EXP 运行结果（gif）：终端 `python met.py` 输出 `存在Metinfo<=6.2.0 任意文件上传漏洞!!`；`WWW/upload/` 下出现 `a.php`（内容 `<?php phpinfo();?>`），及残留目录 `a.php<0x80>`。

## 变体与关联

- 同 CMS 其他上传漏洞：[[web-generic-file-upload-metinfo-uploadify-met-admin-table-injection-php]]（MetInfo 5.0.4 的 met_admin_table 注入 + met_file_format=jpg|php，原理不同）。
- 同类「截断导致后缀检查失效」：[[web-generic-file-upload-null-byte-path-truncation]]、[[web-generic-file-upload-php-multipart-filename-null-byte-truncation-waf-bypass]]（NUL 截断）、[[web-generic-file-upload-zip-entry-nul-windows-truncation]] 等。
- 同 CMS 其他卡：[[web-generic-file-inclusion-metinfo-thumb-dir-config-read]]。
- 变体：原作者用 `%81` 会 makedir 失败、需靠 `\..\` 穿越绕过；本环境换 `%80` 直接可用；白名单后缀也可以是其他允许的图片/文档后缀（只要 savename 用该后缀通过检查）。

## 检测与防御

- 修复：升级 MetInfo 到已修复版本；升级 PHP 到 >5.3；`iconv` 调用检查返回值/长度，改用 `mb_convert_encoding` 并校验转换完整。
- 服务端：上传文件名/路径一律服务端白名单生成并强制重命名（不信任客户端 savepath、is_rename）；上传目录禁止执行脚本。
- 检测：请求参数中出现 `savepath`/`is_rename` 被篡改，值含 `%80`/`%81` 等控制字节、`\..\`、`.php`；非 admin 路径请求携带 `m/n/c/a` 路由参数触发上传；`upload/` 下出现目录或文件名含非法字节（如 `a.php<0x80>` 目录）；新增 `.php` 文件且内容与上传原文一致。
- 加固：Web 目录最小权限；RASP 监控 `iconv`/`move_uploaded_file` 对 `.php` 后缀的截断写入。
