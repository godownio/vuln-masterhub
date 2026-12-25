---
id: web-php-xxxdisk-unauth-upload-ads-iconv-sqli-filename-getshell
title: XXXDISK 网盘前台未授权 Getshell：user_login 只 302 不 exit 放行上传 + Windows ADS 文件名 1.php:$data 绕黑名单 + ajax.php unserialize+iconv GBK 宽字节注入回显随机文件名
type: scenario
domain: web
path: web/php
technique: xxxdisk-unauth-upload-ntfs-ads-iconv-sqli-getshell
tags:
- web
- php
- code-audit
- file-upload
- auth-bypass
- missing-exit
- ntfs-ads
- wide-byte
- iconv
- sqli
- gbk
- windows
- getshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:35:40+08:00'
  notes: 已对照 content.md 全文核对（本篇图片均为 raw.githubusercontent.com 外链未落盘，无本地图可看）：mydisk.php 调 phpdisk_core::user_login 认证失败只 302 不 exit、upload_file/get_real_ext/filter_extension 黑名单、1.php:$data NTFS ADS 绕过、C/S 客户端上传默认关闭（open_phpdisk_client 分支 exit）、ajax.php 的 unserialize(base64_decode($data)) 绕全局过滤、iconv('utf-8','gbk',$sql) 宽字节 INSERT 回显、in_share=1、file_name/file_description 回显位、file_id 爆破均与原文一致。原文自述学校部署数据库报错未最终利用成功（各步示意均在原文截图，未落盘无法核图），卡内已如实标注并取 confidence medium。dedup 仅自身 exact 重复，top related 为 windows-ntfs-data-stream-extension-bypass(0.8994) 等通用技巧卡，非同链，dedup_review 成立；无 sources 字段；标题/别名/正文无比赛名；domain=web=path 首段；原文无受影响版本，不设 versions。
url: /docs/web/php/web-php-xxxdisk-unauth-upload-ads-iconv-sqli-filename-getshell/
draft: false
kb_aliases:
- XXXDISK 前台 Getshell
- 网盘系统前台 getshell
- phpdisk 未授权上传
- mydisk.php user_login 302 未 exit
- 1.php:$data 上传绕过
- ajax.php 宽字节注入
- unserialize base64_decode data 过滤绕过
---

## 一句话结论

Windows 平台 GBK 版 XXXDISK 网盘（PHP+MySQL）的 `mydisk.php` 在上传前只调用 `phpdisk_core::user_login()`，认证失败只发 302 跳转不 `exit`，脚本继续 include 上传模块 → 未登录即可上传；上传名写 `1.php:$data` 利用 NTFS 备用数据流绕过 `get_real_ext`/`filter_extension` 的扩展名黑名单，文件实际落为可解析的 `1.php`；落盘文件名强随机，于是再用 `ajax.php` 的 `$data` 经 `unserialize(base64_decode($data))` 绕过全局过滤、在 `iconv('utf-8','gbk',$sql)` 转换处触发宽字节 SQL 注入（INSERT 带回显），把 `in_share` 置 1 并用 `file_description` 回显真实文件名，按 `file_id` 访问文件信息拿到文件名后访问即 getshell。

## 原理

- **未授权访问上传**：`mydisk.php` 要求 `phpdisk_core::user_login();` 通过后才 include `upload` 模块；但 `user_login()` 认证未通过时只发 302 跳转、没有 `exit/die`，PHP 继续向下执行包含与上传逻辑，因此可无授权访问上传功能。
- **上传黑名单与 ADS 绕过**：所有上传封装在 `upload_file`，`get_real_ext` 用黑名单 `filter_extension` 给非法后缀追加 `.txt` 阻止解析。文件名写成 `1.php:$data` 时校验看到的后缀不是 `php`（含 `:$data`），黑名单不命中；Windows/NTFS 把 `file:$data` 当作该文件默认未命名数据流的别名，实际落盘就是 `1.php` 自身内容，Web 服务器请求 `1.php` 时照常交由 PHP 解析。
- **另一个上传入口被关闭**：C/S 客户端上传（`$settings[open_phpdisk_client]`）默认关闭，为假时直接输出提示并 `exit`，此前靠签名绕过的客户端上传已不可用，因此只能走 `modules/upload.inc.php` 的主上传。
- **随机文件名问题**：上传成功后的真实文件名是强随机生成的，不能直接猜；作者提出三条思路（SQL 注入取真实文件名 / 删除 `index.htm` 开目录列举 / Windows 下 PHP 部分函数的正则匹配），文中只打通了 SQL 注入。
- **宽字节 SQL 注入（iconv 转换）**：系统分 UTF-8 与 GBK 两个版本（由 `is_utf8()` 判断，可从响应 charset 区分）。`ajax.php` 中 `$file = unserialize(base64_decode($data));` 的 `$data` 来自用户输入：输入是 Base64 文本，绕过全局过滤（过滤只检查明文参数），解码反序列化成数组对象后直接拼进 SQL；执行时 `$db->query_unbuffered(is_utf8() ? $sql : iconv('utf-8','gbk',$sql));` 对整条 SQL 做 UTF-8→GBK 转换——转义发生在 UTF-8 阶段（`'` → `5C 27`），转换后若前面有 UTF-8 字符的 GBK 编码以 `0x5C` 结尾（如 U+9326 錦 → `E5 5C`），该尾字节与转义反斜杠组成转义过的普通反斜杠，后面的单引号失去转义而闭合字符串，形成宽字节注入（另一个 iconv 注入点在 UTF-8 版客户端部分，需开启客户端，默认不可用，所以必须是 GBK 版）。
- **回显与取文件名**：该注入点是 INSERT 语句，有回显不用盲注；为未授权查看文件信息，可在注入的 insert 里把文件属性 `in_share` 设置为 1；回显位只有 `file_name` 和 `file_description` 长度够用（作者用 `file_name` 作注入点、`file_description` 传数据；直接 `select ''+hex((select user))` 强转会因长度/精度丢失不可靠）。查看文件信息需要 `file_id`（有账号可自己上传一个文件拿 id 再减 1，无账号就爆破），访问到文件信息页即可得到真实文件名，随后访问上传的 `1.php` 执行。

## 触发条件

- 目标为 Windows + NTFS 上的 GBK 版 XXXDISK 网盘（PHP+MySQL）；UTF-8 版对应 iconv 注入点在默认关闭的客户端部分。
- `mydisk.php` 调用 `phpdisk_core::user_login()` 的分支只 302 不 exit，未登录可打到 `modules/upload.inc.php` 的 `upload_file`。
- 上传目录所在 Web 服务器会对 `.php` 解析执行（上传目录可执行）。
- `ajax.php` 的 `$data`（base64+serialize）参数可达，且数据库/代码路径为 GBK 分支（`is_utf8()` 为假）触发 iconv 转换。
- 全局过滤对明文参数生效，但不会解码 base64/反序列化内容。

## 利用步骤

1. 判断版本：看响应头 charset（`is_utf8()` 分支）确认是 GBK 版。
2. 不带 Cookie 直接向 `mydisk.php` 触发上传模块，multipart 文件名用 `1.php:$data`（利用 `get_real_ext`/`filter_extension` 黑名单缺陷），确认上传返回成功与随机文件名。
3. 在 `ajax.php` 构造注入：`$data = base64_encode(serialize([...]))`，反序列化数组的值被拼进 INSERT 语句；在 insert 中设置 `in_share=1`，把 SELECT 子查询放在 `file_description` 字段做回显。
4. 触发查询，从响应/回显中读取 SQL 结果（如数据库信息、文件表字段）。
5. 取 `file_id`：注册账号上传一个文件得到 id 后减 1，或直接小范围爆破 `file_id`；访问文件信息页读取 `file_name` 的真实值。
6. 访问该真实文件名（`1.php`）得到 webshell；也可（原文提到）直接注入管理员密码 md5，登录后台修改支持上传的黑名单后再上传。
7. 注意：原文作者对自己学校的部署宣称数据库报错、未最终打通；但每一步（上传成功、注入成功、拿到 filename、getshell 截图）原文均有示意。

## PoC

原文 PoC 的请求/响应均在图片中（本批次未随正文下载图片），正文只给出关键要素：

```text
# 1) 未授权上传（multipart）
POST /mydisk.php?... HTTP/1.1
Content-Disposition: form-data; name="..."; filename="1.php:$data"
<php 代码>

# 2) ajax.php 的宽字节注入参数（概念）
data = base64_encode(serialize(array( ... 'in_share' => 1, 'file_description' => '<SELECT 回显表达式>' ... )))
# 服务端：$file = unserialize(base64_decode($data));
#         $db->query_unbuffered(is_utf8() ? $sql : iconv('utf-8','gbk',$sql));
```

（具体参数名与 SQL 片段在原文截图中，未在正文给出，需按实际 `modules/upload.inc.php` 与 `ajax.php` 代码补全。）

## 变体与关联

- **通用手法**：[[web-generic-file-upload-windows-ntfs-data-stream-extension-bypass]]（NTFS `::$data` 后缀绕黑名单）、[[web-generic-auth-bosscms-admin-init-header-no-exit]]（header 跳转未 exit 鉴权绕过）、[[web-generic-sqli-gbk-wide-byte-escape-bypass]]（addslashes + `%df` 宽字节）、[[web-generic-sqli-iconv-utf8-to-gbk-wide-byte-unserialize-bypass]]（本链用到的 iconv UTF-8→GBK 宽字节注入 + unserialize 绕过滤）、[[web-php-rce-tongda-oa-api-ali-upload-work-php-json-eval-iconv]]（iconv 尾字节 0x5C 逃逸单引号的 eval 方向）。
- **变体**：`1.php::$data`/`1.php::$DATA` 大小写；用 `::$data` 之外的 ADS 命名流；删除 `index.htm` 让目录可列举以直接看随机文件名；Windows 下 PHP 通配符/正则猜文件名；注入读完文件名后改黑名单或直接注入管理员 md5。
- **边界**：非 Windows/NTFS 时 ADS 绕过不成立；SVN/其它 app 版本具体字段长度与回显位需按代码确认；原文为代码审计复现，未对作者学校系统打通（数据库报错）。

## 检测与防御

- **修复代码**：`user_login()` 失败后必须 `exit/die` 或 return（不能只 `header('Location')`）；SQL 全量参数化/预处理；不要在转义后再 `iconv('utf-8','gbk',$sql)`，应在连接层设置正确字符集并用字符集感知的转义（`mysqli_set_charset` + prepared statement）；上传名校验先 `basename()` 并拒绝 `:`/`::`/ADS 字符，用白名单后缀；上传目录禁止执行 PHP（`php_flag engine off`、单独域名）。
- **检测**：上传请求中出现 `:$data`/`::$DATA` 文件名；`ajax.php` 的 `data` 参数为长 base64 串；SQL 日志中出现 GBK 乱码字符+引号；响应 charset 与 `iconv` 分支异常。
- **观念**：编码转换顺序与转义顺序错位是宽字节注入的来源；全局过滤不能代替 sink 处参数化；header 跳转不是终止语句。
