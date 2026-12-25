---
id: web-php-file-inclusion-upload-then-unlink-race-include-webshell
title: 上传即删的 /tmp 瞬时文件与文件包含条件竞争：删除窗口（可被内部 API 请求拉长）内并发上传+包含，先执行再二次落盘稳定 shell
type: scenario
domain: web
path: web/php/file-inclusion
technique: tmp-upload-unlink-race-include
tags:
- php
- file-inclusion
- race-condition
- temp-file
- unlink
- webshell
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V931
  verified_at: '2026-11-17T22:16:22+08:00'
  notes: 已对照原文核对：move_uploaded_file 落 /tmp 原名→apiRequest→file_exists 后 unlink 的顺序、条件竞争包含与二次落盘 TempClass2 均与原文一致；dedup 相对 save-then-validate race（Web 可直访）、session.upload_progress LFI、regex glob /tmp 上传执行、quoted-printable 崩溃驻留均非同一链。未复跑，原文无回显，confidence medium 保留。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-upload-then-unlink-race-include-webshell/
draft: false
kb_aliases:
- 上传即删条件竞争
- 临时文件包含竞态
- unlink 竞争包含
- 不可稳定上传点 + LFI 竞争
---

## 一句话结论

上传接口把文件以原始文件名落到 `/tmp`（或任意非 Web、但可被文件包含读取的路径），随后才 `unlink` 删除时，上传与删除之间存在时间窗口；攻击者一边并发重放上传、一边并发向可穿越的文件包含点请求包含该固定路径，只要有一次包含抢在删除前完成，就能执行 payload，并让 payload 在首次执行时写出新的持久文件，绕开“上传即删”的限制。

## 原理

- 代码模式：`move_uploaded_file($_FILES['uploadedFile']['tmp_name'], '/tmp/'.basename($_FILES['uploadedFile']['name']))`，随后把该文件作为内部请求的参数转发给另一个接口（`apiRequest`），最后 `file_exists($file) && unlink($file)`。
- **路径可预测**：`basename()` 保留原始文件名，落盘路径固定为 `/tmp/<攻击者指定名>`，不需要爆破随机临时文件名。
- **窗口被拉长**：删除发生在内部 API 请求之后，一次跨接口网络调用（可能包含文件转发/转存）把“移动→删除”的时间窗口从毫秒级拉长，条件竞争成功率高。
- **TOCTOU 包含**：包含请求与 `unlink` 并发执行。`include`/`require_once` 在打开文件并解析后会立即执行其中代码，即使随后文件被删，已解析的脚本仍然生效；窗口内命中一次即可。
- **二次落盘持久化**：payload 类/脚本在首次执行时把真正的 webshell 写到另一个无人删除的路径（如 `/tmp/TempClass2.php`），后续包含稳定文件即可长期利用，原临时文件是否被删不影响结果。
- 该手法把“不稳定上传”变成可用的文件写入原语，通常与目录穿越文件包含（如框架 Loader 的模型加载）串联。

## 触发条件

- 上传接口把文件落盘到可读路径、保留原始文件名或文件名可控，且删除发生在后续逻辑之后（而非校验失败即删）。
- 存在可控路径的文件包含点，且包含的路径能命中该落盘路径（`../` 穿越、绝对路径拼接等）。
- 攻击者能并发发起大量请求（Burp Intruder 两组并发、Python 多线程等）。

## 利用步骤

1. 准备 payload：文件名 `TempClass.php`，类名与文件名一致，`__construct()` 或顶层代码写入二次 payload（如 `/tmp/TempClass2.php`）或直接执行命令。
2. 构造上传请求（multipart，`filename="TempClass.php"`，Content-Type 可伪造为图片），和包含请求（`class=../../../../../../tmp/TempClass` 或对应包含参数）。
3. 两组请求各自高并发重放数百次：上传组维持 `/tmp/TempClass.php` 反复出现，包含组持续尝试包含。
4. 某次包含命中窗口：文件被 `require/include` 执行，构造函数写出 `/tmp/TempClass2.php`。
5. 改为包含稳定文件 `/tmp/TempClass2.php`，携带命令参数完成 RCE。

## PoC

并发模型（伪代码）：

```python
# 线程 A：持续上传
while True:
    post("/uplaodController/uplaodMethod",
         files={"uploadedFile": ("TempClass.php", payload_php, "image/png")})
# 线程 B：持续包含
while True:
    post("/Meathods/method1",
         data={"class": "../../../../../../tmp/TempClass", "method": "getData1"},
         headers={"X-Requested-With": "XMLHttpRequest"})
```

```php
<?php
class TempClass {
    function __construct() {
        file_put_contents('/tmp/TempClass2.php', base64_decode('...')); // 二次落盘
    }
}
```

## 变体与关联

- 变体：临时文件名随机时，可结合 `/proc/self/fd`、glob 爆破或同目录写入预测；删除前若会重新生成/备份，可直接包含静态路径；Windows 下对应 `C:\Windows\Temp`。
- 关联：`web-generic-file-upload-save-then-validate-race` 是“Web 目录可访问 + 直接请求执行”的同型竞态；本卡的差异是文件落在非 Web 可访问的 `/tmp`，执行依赖文件包含；`web-php-file-inclusion-session-upload-progress-lfi-shell` 则是把竞态载体换成 session 上传进度文件。
- 本卡与 CodeIgniter 模型加载目录穿越卡组合即构成原文完整 RCE 链。

## 检测与防御

- 检测：上传接口中 `move_uploaded_file` 与 `unlink` 之间隔有业务处理/网络调用；同一源对同一参数高频上传与包含；包含参数出现 `../` 指向临时目录。
- 防御：上传文件不在 `/tmp` 长期可见，处理完立即删除并随机化文件名；包含/模型加载路径白名单化并 `realpath` 限制；临时目录设为不可包含（open_basedir）；对上传+包含高频请求做限速与告警。
