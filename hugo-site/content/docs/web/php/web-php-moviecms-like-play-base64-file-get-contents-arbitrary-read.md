---
id: web-php-moviecms-like-play-base64-file-get-contents-arbitrary-read
title: 电影 CMS data/like.php 的 play 参数 base64 解码后直传 file_get_contents：未授权任意文件读取（读后正则加工回显）
type: scenario
domain: web
path: web/php
technique: like-play-base64-file-get-contents-arbitrary-read
tags:
- php
- arbitrary-file-read
- file-get-contents
- base64
- unauthenticated
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T16:22:12+08:00'
  notes: '已对照原文与图01-02核对：data/like.php $fang=$_GET[''play'']; $jmfang=base64_decode($fang); $like=file_get_contents($jmfang); 后接两个 preg_match_all（猜你喜欢），play.php 同法（$player=base64_decode($_GET[''play'']); file_get_contents($player)）；空 play 产生 file_get_contents(): Filename cannot be empty ... like.php on line 4 与 Undefined offset Notice（line 14/17/19/21/23/25），原文称 fenlei.php 读取更好未展开。卡内 PoC 的 base64 例（ZGF0YS9saWtlLnBocA==、QzovV2luZG93cy93aW4uaW5p）已验算正确。无版本/CVE，无 sources 字段，路径 web/php 合法（domain=web），无比赛名；dedup2 判 new（0 duplicate/likely_duplicate），候选均不同 CMS/机制；dup-scan.json 无本篇 pair。未验证点：原文未演示任意路径原样回显，未实机复现。'
url: /docs/web/php/web-php-moviecms-like-play-base64-file-get-contents-arbitrary-read/
draft: false
kb_aliases:
- like.php play 任意文件读取
- base64 play 参数文件读取
- file_get_contents play 参数
- 电影CMS 任意文件读取
- play.php file_get_contents
- data/like.php 文件读取
---

## 一句话结论

电影 CMS 的 `data/like.php` 读取 `$_GET['play']` 并 `base64_decode()` 后直接作为路径传给 `file_get_contents()`（`$jmfang=base64_decode($fang); $like=file_get_contents($jmfang);`），`play.php`、`fenlei.php` 也有同一写法（`$player = base64_decode($_GET['play']); $tvinfo = file_get_contents($player);`）；该接口无需登录，传 `play=base64(目标文件路径)` 即可读取服务器任意文件——读到的内容被后续正则按“猜你喜欢”格式加工，页面不一定原样回显，但空路径/解析时的 PHP Warning/Notice 可佐证读取已发生。

## 原理

- **source → sink**：`$fang=$_GET['play']; $jmfang=base64_decode($fang); $like=file_get_contents($jmfang);` 没有任何路径校验、目录限制或 `basename()`。`base64_decode` 只是编码转换（其 ASCII 字符集不能阻断 `../`、盘符或路径分隔符），不是安全过滤。
- **响应加工**：`like.php` 随后用 `preg_match_all($likezz, $like, $likearr)` 与第二个正则 `$kikez1` 从内容中匹配“猜你喜欢”列表块再拼输出，所以“可以读取只是没有显示”（原文语）——目标文件内容只有匹配到特定结构时才部分出现在页面；但读取本身已完成，且空 `play` 时 `file_get_contents(): Filename cannot be empty in ...\data\like.php on line 4`、后续 `Undefined offset` Notice 暴露了路径与行号，说明读取路径直接来自参数。
- **无鉴权**：`data/like.php` 不在后台，无需登录会话即可访问（原文用 HackBar 直接 GET）。
- **同族**：`play.php` 里 `$player = base64_decode($_GET['play']); $tvinfo = file_get_contents($player);`；原文提到 `fenlei.php` 的文件读取“更好”，未展开。

## 触发条件

- 目标为 PHP 电影 CMS，`data/like.php`（及 `play.php`/`fenlei.php`）可未登录访问；
- `play` 参数直接 base64 解码进 `file_get_contents`，无 `open_basedir`/白名单目录限制；
- 读取的文件需满足后续正则才会在页面显示内容（否则仅能盲读/借报错判断存在性）；
- 目标文件对 PHP 进程用户可读（Web 进程权限）。

## 利用步骤

1. 浏览器/抓包访问 `data/like.php?play=<base64(路径)>`；空 `play` 会看到 `Filename cannot be empty ... like.php on line 4`，确认 `file_get_contents` 参数可控；
2. 把目标文件路径 base64 编码后放入 `play`，如读 `data/like.php` 自身：`play=ZGF0YS9saWtlLnBocA==`，页面出现 `Undefined offset` 等 Notice，说明文件被读入并进入正则解析；
3. 读 `C:/Windows/win.ini` 之类（`play=QzovV2luZG93cy93aW4uaW5p`）验证任意路径；
4. 若要“原样看内容”，找能满足 `like.php` 正则的已存在文件或转向 `play.php`/`fenlei.php`；也可读取配置文件（数据库连接、`inc/aik.config.php` 等）后用页面回显/报错推断；
5. 结果可用于进一步 getshell（读配置拿口令等）。

## PoC

```http
GET /tuana/data/like.php?play=ZGF0YS9saWtlLnBocA== HTTP/1.1
Host: target
```

（`ZGF0YS9saWtlLnBocA==` = base64("data/like.php")；空 `play` 时原文截图返回：

```
Warning: file_get_contents(): Filename cannot be empty in C:\phpStudy\PHPTutorial\WWW\tuana\data\like.php on line 4
Notice: Undefined offset: 0 in ...\data\like.php on line 14 ...
```

读原文件后只出现正则解析阶段的 Notice，说明 file_get_contents 已读到内容。）

`play.php` 同法：

```http
GET /tuana/play.php?play=QzovV2luZG93cy93aW4uaW5p HTTP/1.1
```

## 变体与关联

- **同类 `file_get_contents` 参数读文件**：[[web-php-pichome-textviewer-src-file-get-contents-arbitrary-read]]（textviewer `src` 直读）、[[web-php-phpmywind-admin-update-filename-arbitrary-file-read]]（后台 filename 读文件）。
- **输出被加工的二阶/盲读**：类似 [[web-php-tinyshop-admin-back-del-uninstall-widget-arbitrary-file-delete]] 类“看路径→找下一跳”思路；`fenlei.php` 回显更好，遇到可优先找同类文件。
- **与文件包含的区别**：这里不是 `include` 执行，只是读取；本 CMS 若另有 include 点可组合 LFI→RCE。
- **base64 参数常见于“防扫描/混淆”写法**：`base64_decode` 不是防护，检测应盯 `file_get_contents`/`readfile` 的用户输入。

## 检测与防御

- 不对用户输入直接 `file_get_contents`：路径走映射表/白名单目录，`basename()` 后再拼固定根目录；
- `open_basedir` 限制到 Web 根；`disable_functions` 禁用不必要文件函数；
- 关闭 `display_errors`，避免 Notice 泄露路径与参数；
- 检测：访问日志中 `play=` 为长 base64 串（=`/`、`:`、`\` 的 base64 特征）的请求；PHP Warning 日志 `file_get_contents(` 带用户路径。
