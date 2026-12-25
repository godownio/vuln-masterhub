---
id: web-generic-file-inclusion-required-dir-substring-check-dotdot-bypass
title: 文件读取接口只校验路径必须包含固定目录子串：携带该目录前缀再 ../ 穿越读取任意文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: required-directory-substring-check-dotdot-traversal
tags:
- php
- file-download
- arbitrary-file-read
- path-traversal
- blacklist-bypass
- substring-check
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T14:50:19+08:00'
  notes: 已对照原文与图09-11核对：example2.php 的 strstr 正向包含检查、payload /var/www/files/../../../etc/passwd 与回显一致；原文未标注受影响版本，未设置 affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-required-dir-substring-check-dotdot-bypass/
draft: false
kb_aliases:
- strstr 目录子串校验绕过
- 路径必须包含 /var/www/files/ 绕过
- 正向子串校验路径穿越
- 文件下载前缀包含检查绕过
- 包含固定目录再 ../ 跳出
---

## 一句话结论

下载/读取接口用 `strstr($file, '/var/www/files/')` 判断「路径必须包含允许目录」时，校验的是子串是否存在而非规范化后的目录归属：提交 `/var/www/files/../../../etc/passwd` 既满足包含检查，又用 `../` 跳出该目录，最终打开并输出任意文件。

## 原理

- **正向子串校验的缺陷**：代码要求路径字符串中出现过 `/var/www/files/` 才放行，检查对象是「子串是否存在」，而不是「路径规范化后是否仍位于该目录内」。攻击者在穿越路径前面拼上该目录即可满足检查，`..` 段随后把解析结果带回上层目录。
- **路径解析**：文件系统按段解析路径，`/var/www/files/../../../etc/passwd` 依次退三级到 `/`，最终等价于 `/etc/passwd`；`is_file()` 与后续 `fopen()/readfile()` 都对归一化后的真实路径生效，因此检查通过、读取的却是目录外文件。
- **为什么前缀拼接挡不住**：目录固定前缀只约束字符串开头，不约束 `..` 之后的落点；只要允许 `..` 出现在路径中，任何「包含/前缀」检查都可以被「合法目录 + 足够多的 ../」绕过。
- **与黑名单的区别**：本模式代码并没有过滤 `../`，只是做了一个正向包含检查，因此无需编码、双写等黑名单绕过技巧，直接把合法目录当跳板即可。

## 触发条件

- 存在文件查看/下载功能，路径参数完全可控并直接进入 `is_file`、`fopen`、`readfile`、`file_get_contents` 等文件函数。
- 代码只用 `strstr`/`strpos`/`in_array` 子串或包含判断要求路径中出现固定目录/关键字，未做 `realpath()` 归一化与目录归属校验，也未过滤 `..`。
- Web 进程对目标文件有读权限。
- 已知或可推断允许目录的绝对路径及其层级深度（可从报错、页面链接、默认安装路径获得）。

## 利用步骤

1. 找到读取/下载功能点，先传该目录内的正常文件（如 `/var/www/files/1.png`）确认功能与回显方式。
2. 构造「合法目录 + 多级 `../` + 目标文件」的路径，按目录实际深度调整 `../` 数量：`/var/www/files/../../../etc/passwd`。
3. 观察响应是否直接回显文件内容；若接口是下载，检查 `Content-Disposition`/文件长度。
4. 读取站点配置与源码（`config.php`、`database.php`、`.env`）、系统账号文件（`/etc/passwd`、`/etc/shadow`）、SSH 私钥（`/root/.ssh/id_rsa`、`/home/*/.ssh/id_rsa`）、命令历史（`.bash_history`）等，用配置中的数据库/云凭据继续横向。
5. Windows 目标改用反斜杠并调整盘符路径：`C:\www\files\..\..\windows\win.ini`、`C:\www\files\..\..\..\Windows\repair\sam`。

## PoC

有漏洞的校验逻辑（最小化）：

```php
$file = $_GET['file'];
if (!(strstr($file, "/var/www/files/")))
    die();
if (!is_file($file))
    die();
$handle = fopen($file, 'rb');   // 随后 fread 输出文件内容
```

绕过请求：

```http
GET /dirtrav/example2.php?file=/var/www/files/../../../etc/passwd HTTP/1.1
Host: target
```

响应正文出现 `root:x:0:0:root:/root:/bin/bash` 等 `/etc/passwd` 内容即成功。目录深度不同则增减 `../`：目标文件在允许目录上 N 级，就放 N+1 个 `../` 再拼绝对路径去掉开头 `/`。

## 变体与关联

- 同属「正向子串校验失效」：后台模板管理只校验路径包含 `template`，用 `template/../index.php` 穿越读写，见 [[web-generic-file-inclusion-template-substring-check-dotdot-read-write]]；本卡差异是未授权下载接口 + 目录绝对路径包含检查。
- 变体：要求包含关键字而非目录（如必须包含 `upload`、`.jpg`），可用 `upload/../../config.php`、`x.jpg/../../../etc/passwd` 这类「关键字 + 穿越」路径；若检查的是后缀结尾而非包含，需改用 NUL 截断、路径长度截断等手法。
- 变体：Windows 下用 `..\` 或混合斜杠；若代码同时过滤 `../`，转向双写、编码、反斜杠等黑名单绕过（库内已有对应卡）。
- 关联：[[web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass]]（strstr 黑名单 + 服务端自拼 `..` 的绝对路径绕过）、[[web-generic-file-inclusion-seacms-admin-files-del-prefix-traversal-unlink]]（前缀校验 + 穿越删除）。
- 边界：检查前先 `realpath()` 并校验结果前缀、或过滤 `..`/绝对路径、或按文件 ID 白名单映射时，本路径不成立。

## 检测与防御

- **规范化校验**：把用户输入拼成绝对路径后 `realpath()`，再检查结果是否以允许目录 + 分隔符开头；不要用 `strstr`/`strpos` 做「包含即放行」。
- **输入限制**：拒绝 `..`、绝对路径、反斜杠与多重编码；参数改为文件 ID，由服务端映射真实路径。
- **权限**：下载接口加认证与授权，Web 进程账户只读必要目录，敏感配置文件移出 Web 根。
- **检测**：请求参数同时出现允许目录名与 `../`（或 `..\`、`%2e%2e`）的异常组合；同一来源连续尝试不同层级 `../`；响应返回 `/etc/passwd`、`con_db_`、`DB_PASSWORD` 等敏感内容特征。
