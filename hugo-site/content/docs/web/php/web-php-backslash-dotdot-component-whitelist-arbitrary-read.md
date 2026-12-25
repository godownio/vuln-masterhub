---
id: web-php-backslash-dotdot-component-whitelist-arbitrary-read
title: 文件读取只拦字面量 "./" 且目录白名单任一段命中：Windows 下 ..\ 反斜杠穿越读取任意文件
type: scenario
domain: web
path: web/php
technique: backslash-dotdot-component-whitelist-file-read-bypass
tags:
- php
- zzzcms
- path-traversal
- backslash
- windows
- arbitrary-file-read
- whitelist-bypass
- admin
cve: []
severity: medium
confidence: high
affected_versions: 1.7.5
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1217
  verified_at: '2026-12-14T05:27:03+08:00'
  notes: 已对照原文与截图核对：file_path只拦字面量./、按/切段、upload/template/runtime任一段命中白名单、Windows下..\穿越读取config并回显均一致；受影响版本1.7.5为原文明确；未在本机复现
url: /docs/web/php/web-php-backslash-dotdot-component-whitelist-arbitrary-read/
draft: false
kb_aliases:
- ..\ 绕过 ./ 过滤
- 反斜杠路径穿越
- 目录白名单任一段命中绕过
- Windows 路径分隔符绕过
- zzzcms 任意文件读取
---

## 一句话结论

zzzcms 后台文件查看功能的路径校验只拒绝包含字面量 `./` 的输入，并把路径按 `/` 切分后要求“任一段命中 upload/template/runtime 白名单”；在 Windows 上 `\` 同样是目录分隔符，构造 `/runtime/..\config/zzz_config.php` 即可同时满足两层检查（含 `runtime` 段、无 `./` 字面量），实际文件却被解析到 `runtime` 之外的 `config` 目录，读取任意文件并回显。

## 原理

- **两层校验的实现**：`$file=G('type')` 来自用户；`file_path($path)` 先做 `if (strpos($path,'./')!==false) return error('404, ... 不支持相对路径!')`，再把目录部分按 `/` 切分返回各段；调用方用 `$safe_path=array('upload','template','runtime')` 与 `arr_search($file_path,$safe_path)` 判断，通过后执行 `load_file($_SERVER['DOCUMENT_ROOT'].$file)` 读取并回显。
- **过滤与文件系统语义不一致**：检查层只认字面量 `./`，不认 `..\`；切分只按 `/`，不按 `\`；而 Windows 的 PHP 文件函数把 `/` 和 `\` 都当目录分隔符，`..` 也会正常上跳。于是 `..\config` 在检查层是一个普通字符串段，在文件系统层却是“上一级目录 + config”。
- **白名单任一段命中**：`arr_search` 只要求切分后的某一段出现在白名单里，而不是“规范化后的真实路径必须位于允许目录内”。`/runtime/..\config/zzz_config.php` 按 `/` 切分得到 `['', 'runtime', '..\config']`，`runtime` 命中即放行。
- **演示**：后台登录态下请求 `GET /admin371/?module=log&type=/runtime/..\config/zzz_config.php`，页面 textarea 返回 `config/zzz_config.php` 的完整内容（含 Cookie 前缀、邮件/数据库等配置）。
- **根因**：路径安全判断依赖字符串层面的“点斜杠/分段白名单”，没有做 canonicalize（realpath）后的目录前缀比较，且忽略了平台相关的分隔符差异。

## 触发条件

- PHP 运行在 Windows（或目标环境把 `\` 视为目录分隔符）。
- 存在“用户可控路径 + 读取并回显”的后台功能，过滤逻辑只检查 `./`（或只删除 `/`）而没有拒绝 `..`、`\`。
- 白名单按“路径分段任一段命中”实现，而非规范化后校验目录前缀。
- 攻击者已获得可访问该功能的后台权限（本例通过验证码绕过+爆破获得）。

## 利用步骤

1. 逆向后台文件查看功能，确认 `$file` 参数直接拼接到 `DOCUMENT_ROOT` 后交给 `load_file/file_get_contents`，并记录过滤函数的行为（本例只拦 `./`、按 `/` 切段、任一段白名单命中即通过）。
2. 构造同时满足过滤、又能让文件系统上跳的路径：`/runtime/..\config/zzz_config.php`（`runtime` 满足白名单，`..\` 完成上跳且不含 `./`）。
3. 携带后台 Cookie 请求 `?module=log&type=<payload>`，在回显中读取目标文件；按需替换 `..\` 层数与文件名读取其他目录。
4. 若 `\` 在 HTTP 层被处理，可尝试 `%5C` 编码；若目标为 Linux，则改用能通过该过滤的其它形态或换用别的读取点。

## PoC

```http
GET /admin371/?module=log&type=/runtime/..\config/zzz_config.php HTTP/1.1
Host: 127.0.0.1
Cookie: zzz920_adminname=admin; zzz920_adminpass=0

# 响应：textarea 中回显 config/zzz_config.php 内容
```

要点：`..\` 在检查层不是 `./`，按 `/` 切分的分段里 `runtime` 命中白名单；Windows 文件系统把整串解析为 `<DOCUMENT_ROOT>/config/zzz_config.php`。未在本机复现。

## 变体与关联

- 同模式不同 sink：[[web-php-ibos-database-restore-key-unlink-traversal]]（数据库恢复只 `str_replace('/','')`，用 `..\` 反斜杠穿越实现任意文件删除）——同属“Windows 反斜杠绕过正斜杠过滤”，本卡 sink 是文件读取。
- 相邻手法：[[web-php-zentao-editor-edit-base64-pathtraversal-file-read]]（编辑器路径穿越读取）、[[web-php-pichome-textviewer-src-file-get-contents-arbitrary-read]]（查看器直接读任意路径）。
- 变体：只删 `/` 的过滤可用 `..\`；只查 `../` 的过滤可用 `..\` 或 `....//`；白名单为“任一段命中”时，把允许目录名放在穿越路径前面即可；`safe_path` 若改为全段都必须命中则需寻找其它绕过。
- 边界：Linux 下 `\` 是普通文件名字符，本 payload 不成立；使用 `realpath` 规范化后做前缀比较、拒绝 `..` 与两种分隔符、或只允许固定文件名列表时失效。

## 检测与防御

- 路径处理统一 canonicalize：`realpath()` 后与允许目录做前缀比较（注意结尾分隔符），拒绝任何 `..` 段，同时把 `\` 与 `/` 都视为分隔符处理。
- 白名单改为“规范化后的真实路径必须位于允许目录内”，不要用“分段任一段命中”的宽松判断；读取接口只暴露固定文件列表/ID 映射。
- 最小权限：Web 进程只对必要目录有读权限；用 `openat2` + `RESOLVE_BENEATH`（Linux）或等价机制限制在基准目录内。
- 检测：请求路径中出现 `..\`、`%5c`、连续混合分隔符；文件查看接口访问 `config`、`.php` 等非白名单目录/扩展名；同一后台账号短时间内批量读取配置文件。
