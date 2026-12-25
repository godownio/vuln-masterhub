---
id: web-php-file-read-double-base64-hex-allowlist-replace-construct-bang
title: PHP 文件读取参数编码与过滤顺序利用：双重 base64 + hex2bin 解码文件名，preg_replace 白名单后 str_replace('config','!') 构造被过滤字符读隐藏文件，结果以 data URI 回显
type: scenario
domain: web
path: web/php/file-inclusion
technique: php-file-read-double-base64-hex-filter-order-replace-bang
tags:
- php
- file-read
- filter-bypass
- base64
- hex2bin
- preg-replace
- str-replace
- source-disclosure
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T21:46:22+08:00'
  notes: 已对照原文全文与 18 张图核对：图01 Burp Decoder 对默认 jpg 参数两次 Base64 + 一次 Hex 得 flag.jpg；原文 index.php 的 hex2bin(base64_decode(base64_decode($_GET[jpg])))、preg_replace("/[^a-zA-Z0-9.]+/","")、str_replace("config","!")、base64_encode(file_get_contents($file)) 与 data:image/gif;base64 回显一致；编码脚本 binascii.b2a_hex→b64→b64 一致；CSDN 注释日期线索→swp 泄露隐藏文件名→f1agconfig… 传参后替换成 ! 读隐藏文件的链路与原文一致（隐藏文件名中的赛事前缀已按要求脱敏为 f1ag!hidden.php，见 verify.json）；图02 变量覆盖 ?k=php://input&uid=1 POST 1 收尾。affected_versions 留空正确。dedup 除自身外 top 候选为 php://filter 源码读取、preg_replace 反引等其它机制卡（related），非同链。未实测。
url: /docs/web/php/file-inclusion/web-php-file-read-double-base64-hex-allowlist-replace-construct-bang/
draft: false
kb_aliases:
- 双重 base64 + hex 解码文件名
- 白名单过滤后替换构造字符
- config 替换成感叹号读文件
- data:image/gif;base64 回显源码
- jpg 参数读源码
- php://filter 被白名单剥字符
---

## 一句话结论

文件读取页把文件名参数做两次 base64 解码再 `hex2bin` 得到路径，先用 `preg_replace("/[^a-zA-Z0-9.]+/","",$file)` 只保留字母数字点，再用 `str_replace("config","!",$file)` 把 `config` 换成 `!`，最后 `file_get_contents($file)` 并把内容 base64 塞进 `<img src="data:image/gif;base64,...">` 回显。过滤把 `php://filter` 中的 `:/=_-` 全剥掉让伪协议失效，但“先过滤、后替换”的顺序又允许在被过滤字符上做文章：要读含 `!` 的 `f1ag!hidden.php`，就传 `f1agconfighidden.php`——过滤时它全合法，替换后正好变成目标文件名；配合站点残留的 `practice.txt.swp` 泄露隐藏文件名，可读出任意 PHP 源码。

## 原理

- **入口代码形态**（原文 `index.php`）：
  ```php
  $file = hex2bin(base64_decode(base64_decode($_GET['jpg'])));
  $file = preg_replace("/[^a-zA-Z0-9.]+/", "", $file);
  $file = str_replace("config", "!", $file);
  $txt  = base64_encode(file_get_contents($file));
  echo "<img src='data:image/gif;base64," . $txt . "'></img>";
  ```
- **参数编码**：`base64(base64(hex2bin))` 反向即 `hex → base64 → base64`。原文写的编码脚本：`binascii.b2a_hex(filename)` → `base64.b64encode` → 再 `base64.b64encode`。Burp Decoder 里把默认 `jpg` 参数做两次 Base64 解码、一次 Hex 解码得到 `flag.jpg`。
- **过滤的双重效果**：
  - 白名单 `[a-zA-Z0-9.]` 会把 `php://filter/read=convert.base64-encode/resource=index.php` 的 `:`、`/`、`=`、`-` 全删掉，拼成无意义的字母串，`file_get_contents` 失败“没有任何返回”——所以不能靠伪协议包装器；
  - 改为直接读文件名即可：把 `index.php` 按 `hex→b64→b64` 编码后传入，页面读出源码并 base64 放进 `img src=data:...`，复制 data URI 后 base64 解码就是源码。
- **先过滤后替换（顺序缺陷）**：`!` 不在白名单里，直接传含 `!` 的文件名会被清掉；但 `str_replace("config","!",$file)` 在过滤之后执行，等于“过滤完之后还能插入被过滤字符”。因此传 `f1agconfighidden.php`：`preg_replace` 后保持不变（只含字母数字点），`str_replace` 后变为 `f1ag!hidden.php`，成功读取带 `!` 的隐藏文件。
- **隐藏文件名的来源**：`index.php` 源码注释里的 CSDN 链接和日期是线索（日期与博文不符，指向作者另一篇讲 vim 临时文件 `.practice.txt.swp` 的文章）；试 `.swp/.swo/.swn` 后去掉开头点访问 `practice.txt.swp`，返回文件名 `f1ag!hidden.php`。swap 文件元数据/内容泄露被编辑文件的名字。
- **读到源码之后**：`f1ag!hidden.php` 里是 `include('config.php'); $k='hello'; extract($_GET); if(isset($uid)){ $content=trim(file_get_contents($k)); if($uid==$content) echo $flag; }` 一类的变量覆盖校验，可用 `extract` 覆盖 `$k` 指向 `php://input`（或空串）配合 `==` 松散比较绕过（具体见关联卡）。
- **为什么成立**：编码只是让参数看起来不可读，不构成访问控制；白名单过滤无法弥补“替换发生在过滤之后”的顺序错误；把文件读取结果 base64 编码进 data URI 对攻击者反而是现成的源码回显通道。

## 触发条件

- PHP 页面以用户可控参数作为 `file_get_contents`/`readfile`/`include` 的文件名，且参数经过解码或编码（base64、hex、urlencode 等）。
- 文件名经过“先删除/白名单过滤，后用 `str_replace` 把某个子串替换成含被过滤字符的内容”的顺序处理（或其它过滤后再拼接的来源）。
- 响应会把读取到的文件内容回显（本例为 data URI/base64，也可为错误页、图片流等）。
- 目标目录/站点存在泄漏隐藏文件名的副产物（vim swap、备份、目录列表、注释等）。

## 利用步骤

1. 抓取默认请求 `index.php?jpg=TmpZMlF6...`，用 Burp Decoder 对参数做 Base64×2 + Hex 解码，得到 `flag.jpg`，确认解码顺序与编码方式。
2. 本地复现编码脚本：`b64(b64(hex(filename)))`，准备读取 `index.php` 的参数。
3. 传入 `index.php` 的编码值，拿到响应里的 `data:image/gif;base64,...`，base64 解码得到 `index.php` 源码。
4. 读源码注释/线索找隐藏文件名（本例经 vim swap 线索访问 `practice.txt.swp` 得知 `f1ag!hidden.php`）。
5. 直接传含 `!` 的文件名会被 `preg_replace` 删掉；改为传 `f1agconfighidden.php`（`config` 占位），经 `str_replace("config","!")` 得到目标名，读取隐藏文件源码。
6. 按隐藏文件源码里的逻辑继续利用（extract 变量覆盖 + `php://input` 或空串比较）。
7. 若回显为空，检查 `file_get_contents` 报错是否被关闭（`error_reporting`），尝试其它可读文件/路径或本地相对路径。

## PoC

```python
# 原文编码脚本（读 index.php / f1agconfighidden.php）
import binascii, base64
filename = input().encode()                 # 如 index.php 或 f1agconfighidden.php
hexstr = binascii.b2a_hex(filename)
base1 = base64.b64encode(hexstr)
base2 = base64.b64encode(base1)
print(base2.decode())
```

```
GET /index.php?jpg=<b64(b64(hex("f1agconfighidden.php")))> HTTP/1.1
Host: target
```

```php
// 解码后: f1agconfighidden.php
// preg_replace("/[^a-zA-Z0-9.]+/","",...) 后: f1agconfighidden.php（只有字母数字点）
// str_replace("config","!",...) 后: f1ag!hidden.php
// 响应 <img src='data:image/gif;base64,<base64(file_get_contents("f1ag!hidden.php"))>
```

后续变量覆盖利用（原文 `?k=php://input&uid=1` + POST body `1`；或 `?k=&uid=` 触发空串松散比较）：

```http
POST /f1ag!hidden.php?k=php://input&uid=1 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 1

1
```

## 变体与关联

- **同挑战后续**：[[web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare]]（`extract($_GET)` 覆盖 `$k`/`$uid`，`file_get_contents` 与 `==` 空串比较绕过；其背景已提到本卡的 jpg 解码页）。
- **vim swap 泄露文件名/源码**：[[pentest-recon-vim-swap-file-source-recovery]]（`.swp` 元数据/内容恢复；本卡只用它拿隐藏文件名）。
- **php://filter 源码读取**：[[web-php-file-inclusion-php-filter-base64-source-read]]（正常伪协议路径；本卡场景下被白名单剥字符反而失效）。
- **变体**：过滤可能是 `preg_replace("/[^a-zA-Z0-9_\\.]/","",...)` 等不同字符集，替换规则可能是 `str_replace('config','!')`、`str_replace('xx','..')` 等；核心判据是“替换后的字符串里出现了过滤时被禁止的字符”。若替换在过滤之前则不可用，需找其他编码/双写绕过。
- **文件名来源变体**：目录遍历接口、Git 泄露、备份文件、swap 文件、Web 服务器默认列表、注释/JS 中提到的路径。

## 检测与防御

- **修正过滤顺序/规则**：`str_replace` 等转换应在白名单校验之前完成，或对最终路径再做一次完整白名单/正则校验；不要用“删掉非法字符”的方式净化路径，改为 `basename` + 白名单映射。
- **禁止用户控制文件路径**：文件读取只接受固定 ID/枚举并映射到内部文件；必须校验 `realpath` 位于允许目录、拒绝 `..` 和特殊字符。
- **清理部署残留**：Web 根目录不保留 `.swp/.swo/.bak/~` 等编辑器临时文件、备份和源码；上线前清理目录。
- **减少回显面**：不要把读取内容 base64/data URI 直接回显；`file_get_contents` 失败时统一错误，不回显路径。
- **检测**：`jpg` 等参数出现超长 Base64 且解码后像十六进制/文件名；字符串包含 `config` 占位等异常；对 `*.swp`、隐藏文件、异常文件名发起访问的日志告警；WAF 对 `hex2bin/base64_decode` 链式解码请求做特征检测。
