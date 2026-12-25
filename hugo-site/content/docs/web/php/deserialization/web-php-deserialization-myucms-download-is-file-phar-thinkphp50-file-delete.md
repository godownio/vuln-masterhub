---
id: web-php-deserialization-myucms-download-is-file-phar-thinkphp50-file-delete
title: MyuCMS ≤2.2.1 前台图片上传 + 任意文件下载 is_file 触发 PHAR 反序列化：ThinkPHP 5.0.x 链任意文件删除
type: scenario
domain: web
path: web/php/deserialization
technique: myucms-download-is-file-phar-thinkphp50-chain
tags:
- php
- myucms
- thinkphp
- phar
- deserialization
- file-upload
- file-download
- is-file
- file-delete
cve: []
severity: high
confidence: medium
affected_versions: MyuCMS <= 2.2.1
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1231
  verified_at: '2026-12-14T07:51:18+08:00'
  notes: 已对照原文及图01-05与GIF抽帧核对：上传点Pic校验与路径回显、local=1经Http的download、is_file/readfile触发、demo与flag.txt删除均一致；已修正触发点归属为Http的download方法而非Index.php同名方法；affected_versions按标题MyuCMS<=2.2.1填写；EXP打码与install.lock未演示已在卡内如实标注
url: /docs/web/php/deserialization/web-php-deserialization-myucms-download-is-file-phar-thinkphp50-file-delete/
draft: false
kb_aliases:
- MyuCMS PHAR 反序列化
- MyuCMS 任意文件下载
- bbs/index/download is_file
- phar:// 上传图片触发反序列化
- is_file 触发 phar
---

## 一句话结论

MyuCMS ≤2.2.1 的前台注册用户可通过 `index/upload/Pic` 上传 jpg/png/gif 图片（内容不重编码），把带恶意 metadata 的 PHAR 改名 `shell.png` 落进 uploads；前台 `bbs/index/download` 对 `filename` 只做 `is_file()` 判断后 `readfile()`，提交 `phar://uploads/<文件>/test.txt` 即触发 PHAR metadata 反序列化，原文用 ThinkPHP 5.0.x gadget 链实现了任意文件删除（演示删除站点根 `flag.txt`，并称可删 `install.lock` 触发重装）。

## 原理

- **上传点**：`application/index/controller/Upload.php` 的 `Pic()` 先校验 session 中 `userid/username`（前台登录即可，注册开放），再 `validate(['size'=>50000,'ext'=>'jpg,png,gif'])->move(ROOT_PATH . DS . 'uploads')`，响应回显落盘路径。只限制扩展名与大小，不重编码图片内容，因此 PHAR 字节可原样落地。
- **PHAR 识别不依赖后缀**：`phar://` 包装器按文件内容（stub 中的 `__HALT_COMPILER();` 与 manifest）识别归档，`.png` 后缀不影响；stub 以 `GIF89a` 开头即可绕过图片头校验。
- **触发点**：`application/bbs/controller/Index.php` 的 `download($url,$name,$local)` 在 `$local==1` 时执行 `$down = new Http(); $down->download($url,$name);`，最终进入 `download($filename,$showname='',$content='',$expire=180)`：`if(is_file($filename))` 成立才继续，随后设置下载头，`$content==''` 时执行 `readfile($filename)`；`filename` 完全来自请求 `url` 参数，没有任何目录或协议过滤。`is_file()` 在参数以 `phar://` 开头时会打开 PHAR 容器并反序列化 metadata（PHP < 8.0）。
- **原文自证**：作者用自建 demo 证明 `is_file("phar://…/shell.png/test.txt")` 会触发类 `__destruct`（PHAR 由 `new Phar('2.phar')`、`setStub("GIF89a"."<?php __HALT_COMPILER();")`、`setMetadata($a)` 生成后改名 `shell.png`）。
- **利用链**：MyuCMS 基于 ThinkPHP 5.0.x，框架类即 gadget 来源。原文找到一条 TP5.0.x 反序列化链实现任意文件删除（EXP 被打码未公开），可删除 `install.lock` 使安装流程重新可访问；另提到一条可参考的 TP5.0 SSRF 链。删除 `flag.txt` 的过程在录屏 GIF 中演示成功。
- **版本边界**：PHP 8.0 起 `phar://` 打开时不再自动反序列化 metadata；该链在 PHP 5.6/7.x 环境成立（原文环境 apache2+mysql+php5.6）。

## 触发条件

- 目标为 MyuCMS ≤2.2.1（原文标题标注），前台注册开放，攻击者可取得普通会员会话。
- `index/upload/Pic` 可上传 jpg/png/gif；`bbs/index/download` 可访问且未做路径/协议白名单。
- PHP < 8.0（phar metadata 自动反序列化），站点含 ThinkPHP 5.0.x gadget 类。
- uploads 目录路径可知（上传响应直接回显）。

## 利用步骤

1. 注册并登录前台会员账号。
2. 本地生成 PHAR：stub 用 `GIF89a<?php __HALT_COMPILER();`，metadata 设为 TP5.0.x 删除链的对象图，保存后改名 `shell.png`。
3. `POST /index.php/index/upload/Pic`（multipart，字段 `FileName=shell.png`）上传，响应返回落盘路径，如 `/cms/myucms/uploads/20191228/<hash>.png`。
4. 请求 `GET /index.php/bbs/index/download?local=1&name=123.jpg&url=phar://uploads/20191228/<hash>.png/test.txt`（`test.txt` 为 PHAR 内任一存在条目，用于让 `is_file` 走到包装器）。
5. `is_file()` 触发 metadata 反序列化，执行 gadget 链：原文演示站点根 `flag.txt` 被删除；进一步可删 `install/install.lock` 走重装（该后续步骤原文未演示）。

## PoC

原文完整 EXP 被打码，仅给出触发最小验证（自建 demo）：

```php
<?php
class test { public function __destruct(){ echo "__destruct"; } }
$a = new test();
$phar = new Phar("2.phar");
$phar->startBuffering();
$phar->setStub("GIF89a"."<?php __HALT_COMPILER();");
$phar->setMetadata($a);
$phar->addFromString("test.txt", "123");
$phar->stopBuffering();
rename("2.phar", "shell.png");
```

```text
is_file("phar://…/shell.png/test.txt");   // 输出 __destruct，证明触发
```

上传与触发请求：

```http
POST /index.php/index/upload/Pic HTTP/1.1
Host: target
Cookie: PHPSESSID=<前台会员会话>
Content-Type: multipart/form-data; boundary=...

--...
Content-Disposition: form-data; name="FileName"; filename="shell.png"
Content-Type: image/png

<PHAR 字节>
--...--
```

```http
GET /index.php/bbs/index/download?local=1&name=123.jpg&url=phar://uploads/20191228/<hash>.png/test.txt HTTP/1.1
Host: target
```

## 变体与关联

- 同类"上传图片 + PHAR 触发"的其它 sink：`is_dir`（KiteCMS 等）、`file_exists`、`file_get_contents`、`getimagesize`，库内均有对应产品卡；本条的差异点是任意文件下载接口的 `is_file` 判断。
- 若目标没有可用的删除链，可换 TP5.0.x 其它 gadget（SSRF、写文件）或找图片包含点配合图片马 RCE（原文翻找后未发现可控包含点）。
- PHP 8.0+ 时需应用显式 `unserialize` metadata 或换用仍自动反序列化的组件，否则该触发失效。

## 检测与防御

- 检测：下载接口参数出现 `phar://`；uploads 下图片文件包含 `__HALT_COMPILER();` 或异常 metadata；`is_file`/`readfile` 收到用户可控路径且无白名单。
- 防御：下载接口对文件名做白名单/`basename`+固定目录校验，禁止协议前缀；升级 PHP 8+ 或 `phar.readonly`/禁用 phar 包装器；图片上传后重编码；升级 ThinkPHP 至修复版本。
