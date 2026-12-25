---
id: code-analysis-reverse-obfuscation-php-three-line-strtr-key-len-decode
title: PHP 三行混淆（O0O0000O0 base64 壳 + strtr 自定义字母表 + base64）静态解密：正则从解出内容抽 key 与截取长度，strtr+base64_decode 还原源码
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: php-three-line-o0o-base64-strtr-key-length-decode
tags:
- php
- obfuscation
- base64
- strtr
- deobfuscation
- code-audit
- static-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:13:41+08:00'
  notes: 已对照原文核对：O0O0000O0 base64 壳 + strtr 自定义字母表 + base64 解密脚本与原文一致；已修正用法说明（脚本读 GET f，非 CLI -f）；未实际执行解密脚本。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-php-three-line-strtr-key-len-decode/
draft: false
kb_aliases:
- PHP 混淆解密脚本
- O0O0000O0 混淆
- strtr 字母表 base64 混淆
- 三行 PHP 混淆还原
- eval 改 echo 脱混淆
- decode_key str_length
---

## 一句话结论

一种三行结构的 PHP 源码混淆：第一/二行是 `O0O0000O0('<base64>')` 之类的调用，base64 解出后里面含有 `strtr` 用的自定义 from 字母表（`decode_key`）与密文截取起点（`str_length`），第三行是密文；用正则从解出的中间内容抽 key/长度、`substr` 取密文、再 `base64_decode(strtr($Secret, $decode_key, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'))` 即可离线还原出原始 PHP 源码（另可把 `eval` 改 `echo` 逐层套出）。

## 原理

- **混淆布局（原文章节）**：`$lines = file($filename)` 后，`$lines[1]` 里能匹配 `O0O0000O0('....')`：把括号里的内容去掉外壳再 `base64_decode` 得到中间内容；中间内容里还有 `strtr` 的密钥字母表（正则 `/\),'.*',/` 提取 `decode_key`）与一个数字长度（正则 `/,\d*\),/` 提取 `str_length`）。
- **密文在下一行**：`$Secret = substr($lines[2], $str_length)` 截掉前缀得密文；再用 `strtr($Secret, $decode_key, 'A-Za-z0-9+/（64 标准表）')` 把自定义字母表映射回标准 base64 字符集，最后 `base64_decode` 得到明文 PHP 源码。
- **快捷法**：代码混淆的最简单处理是把 `eval` 改成 `echo` 逐层输出，一直改到最后一次即可看到明文（原文说法）。
- **为什么可行**：混淆只是 `base64 + 单表替换 + base64` 的静态可逆变换，key 与长度都写在文件自身（`decode_key`、`str_length`），没有运行期状态/外部密钥，故可纯静态还原。

## 触发条件

- 拿到被该类混淆器处理过的 PHP 文件（三行、首行含 `O0O0000O0('...')` 形态的 base64 调用）。
- 能离线读文件（源码下载/目录遍历/备份等）。
- 有 PHP 可执行环境运行解密脚本（或改用 Python 复现同字节变换）。

## 利用步骤

1. 观察文件是否满足：第 1/2 行有 base64 壳调用，其后是超长密文行。
2. 用下面脚本：`preg_match("/O0O0000O0\('.*'\)/", $lines[1], $y)` → base64_decode 得 `$content`。
3. 从 `$content` 正则取 `decode_key` 与 `str_length`。
4. `$Secret=substr($lines[2],$str_length)` → `strtr($Secret,$decode_key,'ABC...+/')` → `base64_decode` → 写 `_decode.php`。
5. 阅读还原出的源码（本例即 earcms 前台上传点源码）；后续审计即可。

## PoC

```php
<?php
$filename=$_GET['f'];
$lines = file($filename);
$content="";
if(preg_match("/O0O0000O0\('.*'\)/",$lines[1],$y)){
    $content=str_replace("O0O0000O0('","",$y[0]);
    $content=str_replace("')","",$content);
    $content=base64_decode($content);
}
$decode_key="";
if(preg_match("/\),'.*',/",$content,$k)){
    $decode_key=str_replace("),'","",$k[0]);
    $decode_key=str_replace("',","",$decode_key);
}
$str_length="";
if(preg_match("/,\d*\),/",$content,$k)){
    $str_length=str_replace("),","",$k[0]);
    $str_length=str_replace(",","",$str_length);
}
$Secret=substr($lines[2],$str_length);
file_put_contents(rtrim($filename, '.php') . "_decode.php", "<?php\n" . base64_decode(strtr(
    $Secret, $decode_key,
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
)) ."?>");
?>
```

用法：原文脚本读 `$_GET['f']`，需以 Web 方式访问 `decode.php?f=xxx.php`（或把 `$_GET['f']` 改为 `$argv[1]` 后 CLI 运行 `php decode.php xxx.php`）。

## 变体与关联

- 其他 PHP 混淆还原：[[code-analysis-reverse-obfuscation-php-gzinflate-strtr-base64-unwrap]]（gzinflate+strtr+base64 多层）、[[web-php-rce-webshell-0o0o-nested-obfuscator-random-alphabet]]（0o0o 双随机字母表前置）。
- 还原出的源码审计：[[web-generic-file-upload-earcms-frontend-uplog-pack-hex-php-whitelist]]。
- 边界：混淆器若加 gzinflate/多层 eval 或运行期拼表（如 0o0o），需按层适配；`O0O0000O0` 函数名/正则形态因混淆器版本而异。

## 检测与防御

- 检测：源码/上传目录出现含 `O0O0000O0(`、超长 base64 行、`strtr` + `base64_decode` + `eval` 组合的文件；Web 访问 `*_decode.php` 或解密脚本。
- 防御：生产环境禁止上传/落地混淆 PHP；代码审计先静态解密再审计；上传目录不可执行。
