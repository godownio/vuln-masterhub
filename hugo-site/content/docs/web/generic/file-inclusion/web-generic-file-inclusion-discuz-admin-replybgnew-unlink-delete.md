---
id: web-generic-file-inclusion-discuz-admin-replybgnew-unlink-delete
title: Discuz!X 3.4 后台任意文件删除：版块编辑 replybgnew 仅过 parse_url host 检查即拼进 unlink
type: scenario
domain: web
path: web/generic/file-inclusion
technique: discuz-admin-replybgnew-unlink-delete
tags:
- php
- discuz
- arbitrary-file-delete
- path-traversal
- unlink
- admin
- cms
cve: []
affected_versions: Discuz!X V3.4（原文明确）
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1199
  verified_at: '2026-12-14T00:53:50+08:00'
  notes: 已对照原文及全部17张图片核对；后台版块编辑抓包、replybgnew与delreplybg参数、parse_url host检查与unlink路径、删除前后ls对比均与卡片一致；affected_versions按原文V3.4填写
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-discuz-admin-replybgnew-unlink-delete/
draft: false
kb_aliases:
- Discuz 后台任意文件删除
- replybgnew 文件删除
- delreplybg
- parse_url host 检查绕过
- 版块编辑删除任意文件
---

## 一句话结论

Discuz!X 3.4 后台「论坛→版块管理→编辑版块」处理回复背景图删除时，`admincp_forums.php` 只对 `replybgnew` 调 `parse_url` 检查是否存在 host（用于确认不是 URL），随后直接 `@unlink($_G['setting']['attachurl'].'common/'.$_GET['replybgnew'])`；带上 `delreplybg=1` 和 `replybgnew=../../../目标文件` 即可用管理员权限删除任意文件。

## 原理

- **入口**：`admin.php?action=forums&operation=edit&fid=<id>` 经 `admincpfile('forums')` 加载 `source/admincp/admincp_forums.php`。
- **触发分支**：未设置 `$multiset` 时进入 `if($_GET['delreplybg'])`；`parse_url($_GET['replybgnew'])` 返回结果中没有 `host`（即不是带域名的 URL）且 `file_exists(attachurl.'common/'.replybgnew)` 时执行 unlink，然后把参数清空。
- **校验缺陷**：`parse_url` 只用于排除「URL 形式」，对 `../`、绝对路径、`php://` 等路径穿越没有任何限制；`file_exists` 反而帮助确认目标存在。
- **路径拼接**：`$_G['setting']['attachurl']` 默认 `data/attachment/`，拼接 `common/` 与用户参数后为 `data/attachment/common/../../../目标文件`，穿越到任意可写路径删除文件。
- **权限前提**：需要管理员登录后台；属于后台功能中的路径穿越删除，常与前台删除漏洞互为补充（后台入口更直接但权限更高）。

## 触发条件

- 目标为 Discuz!X 3.4（原文明确）。
- 攻击者拥有后台管理员权限（会话/凭证）。
- 目标文件对 Web 进程用户可写。
- 请求中带 `delreplybg=1` 且不设置 `multiset`（保持默认即可）。

## 利用步骤

1. 登录后台，进入 论坛 → 版块管理 → 编辑任一版块，在提交表单处抓包。
2. 在请求中加入 `replybgnew=../../../目标文件&delreplybg=1`（GET 参数拼接在 `admin.php?action=forums&operation=edit&fid=..` 后）。
3. 发送请求，服务端经 parse_url 检查后 unlink 目标文件。
4. 在服务器上确认目标文件消失。

## PoC

```http
POST /admin.php?action=forums&operation=edit&fid=2&replybgnew=../../../testfile.txt&delreplybg=1 HTTP/1.1
Host: target:8001
Content-Type: multipart/form-data; boundary=----x

<原始版块编辑表单数据>
```

说明：原文在 Discuz!X 3.4 环境实测 `../../../testfile.txt` 被删除（删除前后 `ls | grep test` 对比）。穿越深度按 `data/attachment/common/` 相对目标位置调整。仅限授权环境。

## 变体与关联

- [[web-generic-file-inclusion-discuz-birthprovince-profile-unlink-delete]]：同版本的前台任意文件删除（资料字段二次存储 + 上传触发 unlink），本卡为后台直传参数版本。
- [[web-php-rce-discuz-install-lock-reinstall-tablepre-config-injection]]：删除 `data/install.lock` 后重装写配置 getshell，可作为本卡的提权后续。
- 变体：`parse_url` 检查对 `//host/...`、`http:` 前缀敏感，构造纯相对路径即可通过；其它后台参数若同样只做 URL 形式检查也存在同类风险。
- 边界：修复应使用 `basename()` 或固定目录+白名单；目标文件不可写或不在 Web 根下相对可达时删除失败。

## 检测与防御

- **修复**：删除前对参数做 `basename()`/realpath 校验并限定在附件 common 目录内，拒绝包含 `..` 或路径分隔符的输入。
- **加固**：后台操作二次确认与审计；附件目录独立、Web 进程最小权限。
- **检测**：后台请求参数中出现 `../`、绝对路径；对 `data/attachment/common/` 之外路径的 unlink；管理员会话异常操作。
