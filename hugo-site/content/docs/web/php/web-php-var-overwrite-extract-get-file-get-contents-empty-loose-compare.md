---
id: web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare
title: PHP extract($_GET) 变量覆盖：覆盖 $k 为空让 file_get_contents 失败返回空、$uid 置空用空串松散比较通过校验拿 flag
type: scenario
domain: web
path: web/php
technique: extract-get-variable-overwrite-file-get-contents-empty-loose-compare
tags:
- php
- extract
- variable-overwrite
- loose-comparison
- type-juggling
- file-get-contents
- ctf
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:52:56+08:00'
  notes: 已对照原文全文及图片核对：extract($_GET) 覆盖 $k 为空串并置 $uid 空，trim(file_get_contents($k)) 返回空串使松散比较 $uid == $content 成立读出 flag；代码、变量名、条件与原文一致；无比赛名/来源信息；dedup 仅自身 exact，related 候选（extract 覆盖序列化 gate 绕过、$$ 覆盖 config 数组）非同链；原文无受影响版本，未设 affected_versions。
url: /docs/web/php/web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare/
draft: false
kb_aliases:
- extract($_GET) 变量覆盖
- 变量覆盖 file_get_contents
- uid=&k= 空串绕过
- 松散比较绕过
- PHP 变量覆盖 CTF
---

## 一句话结论

一段校验代码先 `$k = 'hello'`，再 `extract($_GET)`，然后 `$content = trim(file_get_contents($k)); if ($uid == $content) echo $flag;`：用查询串把局部变量 `$k` 覆盖成空串、把 `$uid` 也置空（`?uid=&k=`），`file_get_contents('')` 失败返回 `false`，`trim(false)` 得 `''`，`'' == ''` 松散比较成立，直接输出 flag——变量覆盖让校验读的对象和比较值同时被攻击者控制。

## 原理

- **`extract($_GET)` 把请求参数注册为同名变量**：`extract()` 默认 `EXTR_OVERWRITE`，会用 `$_GET` 中的键值直接覆盖当前符号表里同名的局部变量（`$k` 从 `'hello'` 被覆盖；`$uid` 被“凭空”定义，从而通过 `isset($uid)`）。
- **`file_get_contents($k)` 的失败值**：`$k=''` 时 `file_get_contents('')` 产生 Warning 并返回 `false`，`trim(false)` 得 `''`；而 `$uid` 传空串也是 `''`，PHP 5/7 的 `==` 松散比较下 `'' == ''` 为 true → 进入 `echo $flag` 分支。若不覆盖 `$k`，`file_get_contents('hello')` 读不到文件同样返回 false 也能配 `uid=` 空串；但覆盖 `$k` 可指向任意可读文件配合 `$uid` 取其内容（如 `k=/etc/passwd&uid=<内容>` 或 `k=php://filter/...`）。
- **入口背景**：该隐藏 PHP 文件（原文文件名含站点标识，下文以 `f1ag!xxx.php` 代指）来自同一站点 `index.php?jpg=` 文件包含/读取页（源码对 `jpg` 做两次 base64 + hex2bin 解码，`preg_replace("/[^a-zA-Z0-9.]+/","",$file)` 只留字母数字点，`str_replace("config","!",$file)` 后用 `file_get_contents($file)` 读并以 `data:image/gif;base64,` 回显），配合站点遗留的 `.practice.txt.swp` 提示定位；这类隐藏 PHP 文件里常见的就是 extract 覆盖一类的校验代码。
- **为什么算漏洞**：用户输入通过 `extract()` 改写程序自身的局部变量（包括文件名 `$k` 和比较目标 `$uid`），再用松散 `==` 与“读取失败返回 false/空”的值比较，使校验形同虚设。

## 触发条件

- PHP 页面存在 `extract($_GET)`/`extract($_POST)`/`extract($_REQUEST)` 且未限定变量前缀或 `EXTR_SKIP`。
- 被 extract 的同名局部变量参与安全决策（文件名、路径、比较对象、校验值等）。
- 使用 `==` 松散比较（空串 == false == '' == 0 等）。
- 攻击者可访问该页面并控制查询串参数名与值（`uid=&k=`）。

## 利用步骤

1. 取得源码/提示：同站 `index.php?jpg=` 是双重 base64 + hex 文件名读取页；按提示发现 `.practice.txt.swp`，得知隐藏文件名形如 `f1ag!xxx.php`（`index.php` 里 `str_replace("config","!")` 可把 `f1agconfig…php` 变成 `f1ag!….php`）。
2. 读该隐藏 PHP 文件源码，找到 `$k='hello'; extract($_GET); if(isset($uid)) { $content=trim(file_get_contents($k)); if($uid==$content) echo $flag; }`。
3. 构造 `?uid=&k=`：`extract` 覆盖 `$k` 为 `''`、定义 `$uid=''` → `file_get_contents('')` 返回 false → `trim(false)==''` → `'' == ''` 成立 → 回显 flag。
4. （可选）`k=php://filter/convert.base64-encode/resource=...` 或 `k=/etc/passwd` + `uid=<文件内容>`，读取任意可读文件。
5. 若 `extract` 已加 `EXTR_SKIP`/前置 `isset` 防护，则换能覆盖的变量名或改走 `$_GET['uid']==...` 其它参数注入面。

## PoC

```http
GET /f1ag!xxx.php?uid=&k= HTTP/1.1
Host: target
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8

<flag>
```

```text
# 逻辑复现（PHP 5.x/7.x）
$k = 'hello';
extract($_GET);                         // uid=&k=  -> $uid = '', $k = ''
$content = trim(file_get_contents($k)); // file_get_contents('') -> false, trim -> ''
var_dump($uid == $content);            // bool(true)  -> echo $flag
```

注：PoC 按原文请求与源码整理（源文件名/flag 值未抄录）；未在本机复跑。

## 变体与关联

- 同类 PHP 变量覆盖/松散比较卡：[[web-php-var-overwrite-superglobal-key-cookie-isset-globals-bypass]]、[[web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete]]、[[web-php-var-overwrite-parse-str-querystring-key-check]]。
- 源码泄漏/隐藏文件定位：[[pentest-recon-vim-swap-file-source-recovery]]（.swp 恢复源码）。
- 变体：`extract($_REQUEST)`/`parse_str` 覆盖；`$uid == $content` 换成 `md5($uid) == md5($content)` 则需找哈希相等的可读文件；`file_get_contents($k)` 失败与其他假值（`''`、`'0'`、`false`、`null`）做比较时都可用 0 / 空串打；`strcmp()`/`in_array()` 非严格比较等松散点同理。
- 边界：`extract` 使用 `EXTR_SKIP` 或对键做白名单、比较用 `===` 时该链不成立；`file_get_contents` 被禁用/`open_basedir` 限制时仍可用空串触发 false 分支（'' == ''）；PHP 8 中 `'' == false` 仍成立。

## 检测与防御

- 检测：请求参数名与源码变量名一致（`k=`、`uid=` 等异常参数）；访问不存在的参数/空值参数诱导错误；`.swp`、`.bak` 等隐藏备份文件出现在 Web 目录。
- 防御：禁止对用户输入用 `extract()`（或 `EXTR_SKIP` + 明确白名单）；校验使用 `===` 严格比较并先判断 `is_string()/is_file()`；不要用用户可控变量同时充当“文件名”和“比较值”；清除 `.swp` 等备份文件、关闭错误回显；文件读取用固定白名单路径。
