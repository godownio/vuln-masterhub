---
id: web-php-weengine-trojan-scan-view-file-read
title: 微擎后台木马查杀「查看文件」任意读取站点文件：读 data/config.php 取 authkey 与 Windows 大写路径绕过
type: scenario
domain: web
path: web/php
technique: weengine-scan-view-authcode-file-read
tags:
- php
- weengine
- cms
- arbitrary-file-read
- authcode
- authkey
- scan
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1198
  verified_at: '2026-12-14T00:00:56+08:00'
  notes: 已对照原文全文与全部图片核对：scan.ctrl.php do=view 的 authcode 解码、data/./config.php 查看回显 authkey、新版正则拦截与 Windows 大写路径绕过文字说明均与卡一致；未验证点：大写路径绕过原文未给报文
url: /docs/web/php/web-php-weengine-trojan-scan-view-file-read/
draft: false
kb_aliases:
- 微擎木马查杀任意文件读取
- WeEngine 查杀报告查看文件
- scan.ctrl.php do=view 文件读取
- data/config.php authkey 读取
- 大写路径绕过正则
- 后台功能读文件
---

## 一句话结论

微擎后台「木马查杀」可指定查杀目录与特征函数，扫描报告会为每个命中文件生成「查看文件」链接，其 `file` 参数是服务端用 `authcode` 编码的路径；把查杀目录改为 `data/.`、特征函数填 `password` 后，报告即列出 `data/config.php`，点击「查看文件」直接回显文件内容，从而读出 `authkey`（以及数据库凭据等），为后台任意文件写入链补齐密钥。新版对 `do=view` 增加 `/data.*config\.php/` 正则拦截，作者称 Windows 下可用大写路径绕过（正则区分大小写、NTFS 不区分）。

## 原理

- 查看逻辑：`web/source/system/scan.ctrl.php` 的 `do=view` 分支：`$file = authcode(trim($_GPC['file']), 'DECODE');` 先解码，`$file = str_replace('//', '', $file);` 去双斜杠，随后 `if (empty($file) || !parse_path($file) || preg_match('/data.*config\.php/', $file))` 判定"文件不存在"；通过后 `$file = IA_ROOT . '/' . $file;`，`is_file` 校验，再从 `cache_read(cache_system_key('scan_badfile'))` 的扫描结果中取出该文件的命中上下文渲染。
- 为什么能读：`file` 参数并非攻击者直接构造，而是扫描报告页面为每个命中文件生成的链接（服务端用站点 `authkey` 编码），所以不需要事先知道 `authkey`。扫描引擎以 Web 进程权限遍历指定目录，凡可读文件都能被列入报告，报告页再把路径回显给管理员——"扫描 + 查看"组合等价于一个后台任意文件读取功能。
- 为什么取 `data/config.php`：微擎把 `authkey`（`$config['setting']['authkey']`）和数据库连接凭据放在该文件；`authkey` 是 `authcode` 加解密的密钥来源（`md5(authkey)`），也是 `cloud dock download` 签名链还原 `cloud_transtoken` 的前提，因此该读取原语可把"仅后台权限"升级为"可写 webshell"。
- 正则绕过：`preg_match('/data.*config\.php/', $file)` 区分大小写，而 Windows 文件系统大小写不敏感；`DATA/./CONFIG.PHP` 一类大写路径不匹配正则，却解析到同一文件，作者称在 v2.5.7（202002140001）实测可绕过查看限制（未在文中给出完整报文）。

## 触发条件

- 已登录微擎后台（管理员或具有系统工具/木马查杀权限的账号）。
- 木马查杀功能可用，可指定查杀目录与特征函数/特征代码。
- 目标文件位于 `IA_ROOT` 下且 Web 进程可读（如 `data/config.php`）。
- 大写绕过另需 Windows 服务器且版本已加正则拦截。

## 利用步骤

1. 进入后台「木马查杀」，查杀目录选择/提交 `data/.`（拦截请求把目录改为该值），特征函数与特征代码填 `password`（或 `authkey` 等能命中配置文件的字符串）。
2. 提交扫描，等待报告生成；报告会列出命中文件，如 `data/./config.php`。
3. 点击该文件的「查看文件」，得到形如 `web/index.php?c=system&a=scan&do=view&file=<authcode编码值>` 的链接，页面回显文件内容，记录 `$config['setting']['authkey']` 与数据库凭据。
4. 若为新版且 `do=view` 被正则拦截，在 Windows 目标上改用大写路径（如把扫描目录设为 `DATA/.`，使报告链接中的路径为大写）再查看，作者称可绕过。
5. 用取得的 `authkey` 继续 `cloud dock download` 签名伪造写 shell。

## PoC

```http
GET /web/index.php?c=system&a=scan&do=view&file=<扫描报告链接中的 authcode 编码路径> HTTP/1.1
Host: target
Cookie: <后台会话>
```

说明：`file` 值由扫描报告页面生成（authcode 编码），攻击者无需自行构造；扫描提交的完整参数原文未给出，步骤 1 为后台界面/拦截改包层面的复现描述。原文截图确认了 `data/./config.php` 被成功查看并回显 `authkey`；大写路径绕过仅为作者文字说明，未给出报文。未在真实目标执行，仅限授权测试。

## 变体与关联

- 变体：特征函数换成 `password`/`authkey`/`DB_` 等可定位配置、密钥、日志文件；查杀目录也可指向其它敏感目录，读取任意 Web 进程可读文件。
- 变体：`str_replace('//','',...)` 会先去掉双斜杠，某些以 `//` 混淆的路径写法会被归一化；`parse_path` 与正则共同构成路径限制。
- 关联：同文"备份泄露破解管理员口令"卡提供后台入口；"dock download 签名伪造"卡消费本卡读到的 `authkey`；同类"后台扫描/诊断/预览功能回显文件内容"的通用模式可复用到其它 CMS。
- 边界：目标非 Windows 时大写绕过不成立；`do=view` 只回显扫描结果中存在的文件，未先扫描或未命中的文件无法直接查看；文件不可读或超出 `IA_ROOT` 时失败。

## 检测与防御

- 检测：后台木马查杀请求的查杀目录包含 `.`、`..`、`//` 或大小写混排的敏感目录；短时间内扫描 `data/` 等非代码目录并以 `password` 为特征函数；`do=view` 请求的文件路径命中 `config.php`、`.env`、`*.sql` 等敏感文件。
- 防御：`do=view` 对解码后的路径做 `realpath` 前缀校验并统一大小写/分隔符后再匹配黑名单（大小写不敏感）；禁止查看配置、备份、日志类文件；后台敏感工具仅对可信 IP 开放并记录操作审计。
