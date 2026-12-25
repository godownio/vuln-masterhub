---
id: web-generic-file-inclusion-move-to-trusted-dir-then-download-two-step-read
title: 下载接口“先移动后下载”两段式任意文件读取：../ 校验仅告警未退出，先把目标文件移入受信目录再按纯文件名下载
type: scenario
domain: web
path: web/generic/file-inclusion
technique: move-file-to-trusted-dir-then-download-read
tags:
- php
- file-read
- arbitrary-file-download
- path-traversal
- missing-exit
- move-file
- chained-exploit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1237
  verified_at: '2026-12-14T08:59:28+08:00'
  notes: 已对照原文核对：downFile() 中 strstr(filename,'..') 命中仅 echo alert 未 exit，随后按用户 filename 拼源路径 moveFile 到 /web/data/hit_ips_pcap/<sysid>/，再以纯文件名 readfile 下载；5 图佐证第一包 JSON 告警后服务器目录出现 passwd、第二包 filename=passwd 返回 octet-stream 的 /etc/passwd 内容，两段式任意文件读取成立。PoC 与原文请求一致（token 取自原文第二包）。原文未给产品名/版本，未设 affected_versions；dedup 候选均为单步下载穿越，与本卡两段式组合机制不同。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-move-to-trusted-dir-then-download-two-step-read/
draft: false
kb_aliases:
- 先移动后下载组合利用
- downFile 两步文件读取
- 文件名检查未 exit
- 受信目录下载信任
- 移动文件绕过下载目录限制
---

## 一句话结论

下载功能对 `filename` 做了 `strstr($name,'..')` 检查，但命中后只输出前端 alert、没有 `exit`，函数继续把该文件名拼进路径执行 `moveFile` 移入固定的“受信”目录；下载阶段只从该目录按文件名读取且不校验内容。于是两次请求——先 `filename=../../../etc/passwd` 把目标文件移入受信目录，再 `filename=passwd` 下载——即可读取/下载系统上的任意文件。

## 原理

- **检查与执行脱节**：代码形如 `if (strstr($name,'..')) { echo "<script>alert('文件名不合法'); window.history.back();</script>"; }`，没有 `return`/`exit`，检查只影响响应内容，不中断后续逻辑。
- **移动源可控**：后续 `moveFile` 的源路径由用户传入的 `filename` 拼接而成，可指向受信目录之外的任意路径（相对路径经 `../` 穿越或直接绝对路径）；目标为固定的“安全”目录（含 `sysid` 子目录）。
- **下载阶段信任该目录**：第二步按 `$name` 从受信目录读取并输出（`Content-Type: application/octet-stream`），既不再做 `..` 检查（此时路径已无穿越符），也不校验文件内容，默认该目录下的文件都是可信的业务抓包数据。
- **组合后成立**：单看第一步只是“检查被绕过、文件被移入不可访问目录”，无直接危害；单看第二步只允许下载受信目录内文件，也无危害。把“可控移动源”与“受信目录按名下载”两步组合，才形成任意文件读取/下载。
- **边界**：移动需要 Web 进程对源文件有读权限、对目标目录有写权限；目标目录存在同名文件时可能移动失败或覆盖；两步需使用同一会话/`token`（`sysid` 由 `getvid()` 生成，需保持一致）；`moveFile` 为移动语义，会删除源文件。

## 触发条件

- 下载接口内部先对用户可控 `filename` 执行 `moveFile`（移动到固定目录），再按文件名从该目录读取下载。
- 文件名校验命中后未 `return`/`exit`，后续逻辑继续执行。
- Web 进程有权限读取目标文件（如 `/etc/passwd`、应用配置文件、源码）。
- 能发送两次请求并保持同一 `token`/会话（`sysid` 一致）。

## 利用步骤

1. 正常访问下载功能，获取 `token`（示例 `26C3d0f584BAD1e9`）与接口路径。
2. 请求 A：`filename=../../../etc/passwd`（或指向目标的绝对路径）。服务端弹“文件名不合法”告警但继续执行，把目标文件移入受信目录 `<safe>/<sysid>/passwd`。
3. 请求 B：`filename=passwd`。服务端从受信目录读取并返回文件内容，绕过下载目录限制。
4. 替换目标路径读取应用配置、源码、密钥等；注意移动会删除源文件，对生产系统需谨慎。

## PoC

```http
POST /DownFile/?userMark=8221cr2 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 38

filename=../../../etc/passwd&token=26C3d0f584BAD1e9
```

```http
POST /DownFile/?userMark=8221cr2 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

filename=passwd&token=26C3d0f584BAD1e9
```

```text
预期：
请求 A 返回“文件名不合法”告警（JSON 或脚本），但目标文件已被移动到受信目录（可在服务器上 ls <safe>/<sysid>/ 看到 passwd）；
请求 B 返回 Content-Type: application/octet-stream，正文为 /etc/passwd 内容（root:x:0:0:root:/root:/bin/bash ...）。
```

## 变体与关联

- 变体：`moveFile` 换成 `copy`/`rename`；受信目录换成临时目录、上传目录、备份目录；第二步用记录 ID 而非文件名取文件。
- 关联：检查缺失退出类问题 [[web-php-missing-exit-installer-lock-reinstall]]、[[web-generic-auth-bosscms-admin-init-header-no-exit]]；常规下载穿越类 [[web-generic-file-inclusion-base64-filename-traversal-download]]、[[web-generic-file-inclusion-django-token-download-szname-traversal-read]]。
- 审计提示：搜索 `strstr(...,'..')`、`alert(`、`window.history.back()` 后无 `exit`/`die`/`return` 的函数，再观察其后是否有文件操作；把“无害原语 + 受信目录/受信内容”的组合作为一类挖掘模式。

## 检测与防御

- 修复：校验命中后立即 `exit`/`return`；`moveFile` 的源与目标都用 `realpath` 限定在白名单目录内；下载目录内的文件同样视为不可信并做类型/大小限制。
- 检测：同一接口短时间内先出现带 `../` 的 `filename` 请求、随后出现纯文件名的下载请求；日志中文件移动源路径越出业务目录；下载响应出现系统文件特征（如 `root:x:0:0`）。
- 加固：下载功能改为按记录 ID 从数据库取文件路径，文件名仅作展示；敏感文件系统权限最小化。
