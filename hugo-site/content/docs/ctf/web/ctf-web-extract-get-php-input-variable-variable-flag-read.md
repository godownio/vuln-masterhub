---
id: ctf-web-extract-get-php-input-variable-variable-flag-read
title: PHP extract($_GET) 覆盖局部变量读 flag：filename=php://input 让 file_get_contents 取请求体与 sign 全等，再用 folg=flag 经 $$falg 变量变量读真 flag 文件
type: scenario
domain: ctf
path: ctf/web
technique: extract-request-variable-overwrite-php-input-variable-variable-file-read
tags:
- ctf
- php
- extract
- variable-overwrite
- php-input
- variable-variable
- file-read
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:51:59+08:00'
  notes: 已对照原文及图04/05 核对：图04 GET /index.php?flag=php://filter/read=convert.base64-encode/resource=YWJvdXQ=.php 读 about 页源码（正文亦完整贴出 $filename/$flag/extract($_GET)/$sign === $file/$$falg 代码）；图05 POST /YWJvdXQ=.php?sign=123&filename=php://input&folg=flag、body 123、响应 Congratulation!<br>flag{...} 与卡内 PoC 逐字一致。dedup 首选 likely_duplicate web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare 属不同题目不同链（该卡为 == 空串松散比较；本卡为 === 严格比较，需 php://input 自证 + $$falg 变量变量展开），append_scenario 复核理由成立，非重复。
url: /docs/ctf/web/ctf-web-extract-get-php-input-variable-variable-flag-read/
draft: false
kb_aliases:
- extract($_GET) 变量覆盖
- php://input 绕过严格比较
- PHP 变量变量读文件
- $$falg
- file_get_contents php://input
- extract 覆盖文件名
---

## 一句话结论

PHP 源码 `$filename='flag.txt'; $flag='flag.txt'; extract($_GET);` 后接 `if(isset($sign)){ $file=trim(file_get_contents($filename)); if($sign === $file){ echo file_get_contents($$falg); } }` 时，`extract($_GET)` 会把请求参数注册成同名局部变量：传 `filename=php://input` 让 `file_get_contents` 读取请求体（由 `sign` 自身提供、严格相等必然成立），再传 `folg=flag` 把 `$falg` 设为 `'flag'`，使 `$$falg` 即 `$flag`（`'flag.txt'`）被读出，直接回显 flag 文件内容。

## 原理

源代码（原文完整贴出）：
```php
$filename = 'flag.txt';
$flag = 'flag.txt';
extract($_GET);

if(isset($sign)){
    $file = trim(file_get_contents($filename));
    if($sign === $file){
        echo 'Congratulation!<br>';
        echo file_get_contents($$falg);
    }
    else{
        echo 'don`t give up';
    }
}
```
- **`extract($_GET)` 覆盖局部变量**：`extract()` 把数组键当变量名在当前作用域注册，同名变量会被请求参数覆盖。默认 `$filename='flag.txt'` 因此可被 `filename=` 改写，`$sign` 也来自 GET。
- **`php://input` 制造全等**：`$file = trim(file_get_contents($filename))` 读的是 `$filename` 指向的内容。把它改成 `php://input` 后读到的就是本次请求的 body；只要 body 与 `$sign` 是同一个字符串（原文 `sign=123`、body `123`），`$sign === $file`（严格比较）恒真，跳过对文件内容的猜测。
- **`$$falg` 变量变量**：通过 `folg=flag` 让 `$falg='flag'`，`$$falg` 展开为 `$flag`，而 `$flag` 初始值是 `'flag.txt'`（未被覆盖，因为参数名用的是 `folg` 这种拼写错位名），于是 `file_get_contents($flag)` 读的就是 flag 文件名本身并回显。
- 之所以能把 `$sign` 与 `$file` 做成一致，是因为 `extract` 把校验用的“目标值”与“读文件路径”都暴露成了请求参数：校验对象和校验基准由攻击者同时控制。
- 原文背景：该页面对应文件是页面提示的 base64 文件名（`about` → `YWJvdXQ=` → `/YWJvdXQ=.php`），另有一个与真实源码不符的 `index.php.swp` 残留作干扰。

## 触发条件

- 存在 `extract($_GET)`/`extract($_POST)`/`extract($_REQUEST)` 一类调用，且其后用被覆盖的变量做文件名或比较基准。
- 校验分支要求 `$sign === $file` 之类“相等才输出”的逻辑（可用请求体自证）。
- 目标 PHP 允许访问 `php://input` 伪协议（默认开启）。
- `$$变量名` 变量变量指向的变量可由攻击者用另一参数名设置。

## 利用步骤

1. 读源码，确认 `extract($_GET)` 的存在以及 `$filename`、`$sign`、`$$falg` 的用法。
2. 令 `filename=php://input`，让 `file_get_contents` 读请求体；同时 URL 里带 `sign=<正文>`，使 `trim(body) === $sign` 成立。
3. 令 `folg=flag`，使 `$$falg` 展开为 `$flag`，读取初始值 `'flag.txt'`。
4. 发送 `POST /<页面>.php?sign=123&filename=php://input&folg=flag`，body 为 `123`，响应即出现 `Congratulation!<br>flag{...}`。

## PoC

```text
POST /YWJvdXQ=.php?sign=123&filename=php://input&folg=flag HTTP/1.1
Host: <target>
Content-Length: 7

123
```
响应（原文截图）：
```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

Congratulation!<br>flag{nevlr_glve_8p_axz}
```
（`YWJvdXQ=` 是目标页面文件名的 base64，原文页面提示了 base64 命名约定。）

## 变体与关联

- 变体：`extract($_POST)`/`$_REQUEST` 同理；若源码用 `$flag` 直接做文件名可省去 `folg` 这步，直接用 `filename=php://input` 之外的参数覆盖。
- 变体：不用 `php://input` 时，也可把 `filename` 指向已知内容的文件（如 `/etc/hostname`）并让 `sign` 等于该内容，或直接用 `data://` 伪协议（若 `allow_url_include` 或 `file_get_contents` 支持 data 包装器）自造内容。
- 关联：同族 PHP 变量覆盖/变量变量卡：`[[web-generic-auth-beescms-extract-post-session-overwrite]]`（extract($_POST) 覆盖 $_SESSION）、`[[web-generic-auth-php-variable-variable-config-array-bypass]]`（`$$key` 覆盖 $config 数组绕鉴权）、`[[web-php-var-overwrite-parse-str-querystring-key-check]]`（parse_str 覆盖校验变量）；本卡特征是用 `php://input` 满足严格比较 + `$$falg` 变量变量读文件。

## 检测与防御

- 代码层：禁止对请求数组调用 `extract()`（PHP 手册已不建议）；改为显式 `$name = $_GET['name'] ?? ''` 取值并白名单校验。
- 文件名只允许固定枚举值（如 `['flag.txt']` 内选择），不接受请求参数拼文件名；比较基准不要与用户输入同源。
- 检测：审计代码库中的 `extract(` 调用，尤其是 `extract($_GET/$_POST/$_REQUEST/$_COOKIE)` 后紧跟 `file_get_contents`、`include`、变量变量 `$$` 的代码；WAF 可关注查询参数中出现 `php://input`、`data://` 等包装器串。
