---
id: web-php-file-inclusion-self-written-serialized-content-null-byte-include
title: 内容保存落盘为可预测 .dat + state 参数拼接 require：PHP 5.2 用 %00 截掉自动追加的 .php 后缀实现文件包含 RCE
type: scenario
domain: web
path: web/php/file-inclusion
technique: self-written-dat-require-null-byte-suffix-truncation-rce
tags:
- php
- file-inclusion
- null-byte
- require
- file-put-contents
- serialized
- rce
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: PHP < 5.3.29（原文表述，且 magic_quotes_gpc=off；实测 PHP 5.2.17）
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:37:27+08:00'
  notes: 已对照原文与10张图片核对；content 原样落盘 serialize、state 拼接 require、图10 PHP 5.2.17 下 state=../data/kuscuf.dat%00 包含 phpinfo 均与原文一致；affected_versions 按原文 PHP<5.3.29 且 GPC off 填写
url: /docs/web/php/file-inclusion/web-php-file-inclusion-self-written-serialized-content-null-byte-include/
draft: false
kb_aliases:
- file_put_contents + require
- .dat 文件包含执行
- state 参数文件包含
- '%00 截断 require'
- 序列化内容包含
---

## 一句话结论

后台保存文章时 `file_put_contents($file_path, serialize($data))` 把用户 `content` 原样写进 data 目录的 `.dat` 文件（序列化包裹不阻止 `<?php ... ?>` 被解析），随后同一控制器执行 `require '../mc-files/posts/index/'.$post_state.'.php'`；把 `state` 设为 `../data/<id>.dat%00`，在 PHP 5.2（<5.3.29、GPC off）下 `%00` 截掉自动追加的 `.php`，`require` 加载 `.dat` 中的 PHP 代码执行。

## 原理

- **写原语**：`page-edit.php` 处理保存请求时，`$post_content = $_POST['content']`，`$data['content'] = $post_content;`，随后 `file_put_contents($file_path, serialize($data))` 写入 data 目录下可预测的 `<id>.dat`。`serialize()` 只做类型序列化，不转义 `<?php ?>`，因此写入的文件中可包含可执行 PHP 标签。
- **包含汇点**：同一控制器用 `$post_state`（来自 `$_POST['state']`）拼接包含路径：`$index_file = '../mc-files/posts/index/'.$post_state.'.php'; require $index_file;`。`state` 完全可控，可用 `../` 跳出 index 目录指向 data 目录。
- **后缀截断**：拼接会自动追加 `.php`，而写入的是 `.dat`。在 PHP 5.2（原文表述 PHP < 5.3.29）且 `magic_quotes_gpc=off` 时，路径中的 `%00` 被当作 C 字符串结束符，`../data/<id>.dat%00.php` 实际打开 `../data/<id>.dat`，后缀绕过成立。
- **为什么序列化不影响执行**：PHP 包含文件时扫描整个文件内容中的 `<?php ... ?>` 标签并执行；序列化字符串只是包裹在外层，标签内的代码照常执行。
- 原文在 PHP 5.2.17 环境实测包含后 `phpinfo()` 成功输出，平台为 Windows + Apache；`%00` 截断同样适用于其他平台的 C 字符串路径解析。

## 触发条件

- PHP 版本 < 5.3.29 且 `magic_quotes_gpc=off`（原文表述；实测 5.2.17）。
- 后台存在"保存内容到可预测路径"的写原语，且同一或后续请求用请求参数拼接 `require`/`include` 路径。
- 攻击者已登录后台（保存与包含逻辑在鉴权之后），能把 `state` 设为带 `../` 与 `%00` 的值。
- 写入文件对 Web 进程可读、路径可推算。

## 利用步骤

1. 审计保存逻辑：确认 `content` 原样落盘、文件路径可预测（如 `<id>.dat`）、内容未过滤 PHP 标签。
2. 发布/保存一篇文章，`content` 填 `<?php phpinfo();?>`，记录生成的数据文件 id/文件名。
3. 在同一保存请求或后续请求中，把 `state` 改为 `../data/<id>.dat%00`（HTTP 中以 `%00` 提交），使 `require '../mc-files/posts/index/'.$state.'.php'` 解析到该 `.dat`。
4. PHP 5.2 下 `%00` 截掉 `.php` 后缀，包含成功，`phpinfo()`/任意 PHP 代码执行。
5. 替换 `content` 为功能更强的载荷（读写文件、执行命令）完成利用。

## PoC

```http
POST /minicms/mc-admin/post-edit.php HTTP/1.1
Host: 127.0.0.1
Cookie: mc_token=<有效后台 token>
Content-Type: application/x-www-form-urlencoded

_IS_POST_BACK_=true&title=x&content=%3C%3Fphp%20phpinfo()%3B%3F%3E&tags=x&state=../data/kuscuf.dat%00&id=8&save=1
```

原文响应为 PHP 5.2.17 的 `phpinfo()` 页面，证明 `.dat` 被作为 PHP 包含执行。

## 变体与关联

- 同类"上传写文件 + 后缀截断包含"：图片马 + `include($go.'.php')` + `%00`，见 [[web-php-file-inclusion-null-byte-truncation-image-shell]]；本卡的写原语是应用自身的保存逻辑（无需上传功能），目标为序列化 `.dat`。
- 其他写原语：日志/缓存投毒、phar 元数据写入、模板编译缓存；只要能写入可预测路径且内容可控即可替换本卡的 `file_put_contents`。
- 边界：PHP 已修复 NUL 截断（≥5.3.4/5.3.29 视函数而定）、GPC 开启、`state` 被白名单限制、或数据目录禁止脚本执行时，本链不成立。

## 检测与防御

- **修复**：`state` 只接受枚举值（draft/publish/delete），绝不拼接进 `require`；包含路径使用固定映射表；升级 PHP。
- **加固**：数据文件存到 Web 根之外，目录关闭脚本执行；保存内容时过滤/转义 PHP 标签；拒绝输入中的 `\u0000`（PHP 层显式检查）。
- **检测**：请求参数中出现 `%00` 与 `../`；`require`/`include` 加载非 `.php` 扩展名文件；数据目录出现含 `<?php` 的内容；异常 phpinfo/命令执行响应。
