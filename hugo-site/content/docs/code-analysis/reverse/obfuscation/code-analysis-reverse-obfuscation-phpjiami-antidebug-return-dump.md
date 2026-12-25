---
id: code-analysis-reverse-obfuscation-phpjiami-antidebug-return-dump
title: phpjiami 混淆解壳：注释 4 处反调试后在解密函数 return 处断点 dump 明文（base64+XOR 流→gzuncompress→str_rot13）
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: phpjiami-antidebug-return-dump
tags:
- php
- obfuscation
- deobfuscation
- phpjiami
- anti-debug
- eval
- gzuncompress
- str-rot13
- xdebug
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V990
  verified_at: '2026-11-21T16:38:51+08:00'
  notes: 已对照原文全文与全部16张截图核对：文件头 PHP Encode by phpjiami 标记、4处反调试（cli退出、缺失SERVER变量退出、microtime超过100ms退出、文件完整性校验失败致命）与图03一致；return $v55 断点得明文与图04一致；func2 内 base64_decode、md5派生密钥流XOR、gzuncompress、str_rot13 与图06及正文一致。文件头域名原文为 Www.PHPJiaMi.Com，卡内写小写仅大小写差异不影响识别。原文未给版本，未设 affected_versions 正确。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-phpjiami-antidebug-return-dump/
draft: false
kb_aliases:
- phpjiami 解密
- phpjiami 反调试绕过
- phpjiami.com 混淆还原
- return 断点 dump 明文
- str_rot13 gzuncompress PHP 解密
- PHP Encode by phpjiami
---

## 一句话结论

phpjiami 加密的 PHP 文件在文件头带 `PHP Encode by https://www.PHPJiaMi.com/` 标记、标识符被替换成乱码；其解密逻辑被包在自定义函数里并在执行前布置了 4 处反调试（CLI 退出、缺失 Web 变量退出、>100ms 计时退出、文件完整性校验退出）。注释掉这些反调试分支后，在解密函数的 `return` 处下断点即可直接看到 `str_rot13(gzuncompress(func2(substr(...))))` 解出的明文源码，无需逆完整个解码函数。

## 原理

- **执行时自解密**：phpjiami 外壳把原始代码压缩加密后附在文件尾部，运行时由内置函数取出、解密并以 `eval` 执行；因此明文一定会在进程内存里出现，动态调试可以拿到。
- **加密层**：原文样本的解码链是 `func2(substr($v51,-974,...))` 取出尾部密文，`func2` 内部先做字符过滤 + `base64_decode`，再与 md5 派生密钥流逐字节 XOR，然后 `gzuncompress` 解压、`str_rot13` 变换，最终 `eval`。各层参数（偏移、密钥来源）都写在文件里，只是被乱码标识符掩盖。
- **反调试的 4 个点**（原文在 35-46 行）：
  1. `php_sapi_name()=="cli" ? die() : ''`：CLI 运行直接退出，防止命令行调试；
  2. `!isset($_SERVER["HTTP_HOST"]) && !isset($_SERVER["SERVER_ADDR"]) && !isset($_SERVER["REMOTE_ADDR"])` 时 `die()`：要求 Web 环境变量存在；
  3. 在 `eval("")` 前后取 `microtime(true)*1000`，间隔 `>100` 毫秒即 `die()`：断点停留稍久就触发，专门反调试；
  4. `!strpos(func2(substr($v51, ...)), md5(substr($v51, ...))) ? $v52() : $v53;`：对文件内容做完整性比对，比对失败调用不存在的函数直接致命错误。
- **为什么在 return 处断点有效**：以上防护都发生在解密函数执行之前/之中，且第 3 个只检测它自身那段计时代码；一旦放行到解密函数末尾，`$v55` 已是最终明文。断点停在 `return $v55;` 时读取变量即可绕过逐层逆向。
- **替代思路**：不调试也可以 hook `eval`（如 PHP 扩展 hook `zend_compile_string`）在引擎编译字符串时 dump 参数，对多层混淆通用（见既有 evalhook 卡）。

## 触发条件

- 拿到以 `/* PHP Encode by https://www.PHPJiaMi.com/ */` 开头、变量/函数名为非 ASCII 乱码的 PHP 文件。
- 能编辑样本副本并有 PHP 调试环境（Xdebug/phpdbg）或可写 PHP 扩展；样本必须在隔离环境，不能在生产/Web 根目录直接运行。
- 样本未再加壳（如加密层本身被二次加密）——否则需要先处理外层。

## 利用步骤

1. **整形与重命名**（可选，便于阅读）：用 `PhpParser\PrettyPrinter` 重新格式化，再用 `token_get_all` 把非 `[a-zA-Z0-9_]` 的变量/函数名替换为 `funcN`/`$vN`。
2. **定位反调试**：在解密函数体内搜索 `die`、`php_sapi_name`、`microtime`、`md5(`、`strpos(`，对照上述 4 个特征。
3. **注释反调试分支**：把 CLI 判断、Web 变量判断、计时判断、完整性判断整行注释（第 4 点整行注释即可，其失败分支才会致命）。
4. **下断点**：在解密函数的 `return $v55;`（或等价返回明文的变量）处设置断点并运行；若第 3 点未彻底移除，断点停留会触发计时退出，需先注释该行。
5. **读取明文**：命中后打印 `$v55`，得到形如 `?><?php @eval("//Encode by phpjiami.com,Free user."); ?><?php ...原始代码...` 的内容；把明文另存备份。
6. **复核**：确认明文中的业务代码完整（本例为 upload 挑战源码），再决定是否需要继续分析 `func2` 的密钥细节（用于批量还原同类样本时）。

## PoC

反调试特征的识别与处置（样本隔离环境下操作）：

```php
// 1) CLI 检测
php_sapi_name()=="cli" ? die() : '';
// 2) Web 变量存在性检测
if (!isset($_SERVER["HTTP_HOST"]) && !isset($_SERVER["SERVER_ADDR"]) && !isset($_SERVER["REMOTE_ADDR"])) { die(); }
// 3) 断点计时检测（调试时停留超过 100ms 退出）
$v46 = microtime(true) * 1000; eval(""); if (microtime(true) * 1000 - $v46 > 100) { die(); }
// 4) 文件完整性检测（失败调用未定义函数致命退出）
!strpos(func2(substr($v51, ...)), md5(substr($v51, ...))) ? $v52() : $v53;

// 解密链（在 return 处断点读取 $v55）
$v55 = str_rot13(@gzuncompress(func2(substr($v51, -974, $v55))));
return $v55;
```

调试器操作：注释 1/2/3/4 后，在 `return $v55;` 下断点，命中时求值 `$v55` 即得明文。

## 变体与关联

- 变体：不同加密等级下偏移量、XOR 密钥来源、`str_rot13` 是否存在都可能变化；识别特征是“尾部大段密文 + substr 偏移 + 自定义函数 + gzuncompress + eval”。
- 关联：[[code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump]]（hook eval 通用 dump，不依赖调试器）、[[code-analysis-reverse-obfuscation-php-eval-gzinflate-echo-unwrap]]（简单 eval(gzinflate(base64_decode)) 壳的 echo 还原）。
- 关联：[[web-php-rce-behinder-strrev-enphp-encoder-scanner-bypass]] 展示了第三方混淆器被用于 webshell 免杀的另一面。

## 检测与防御

- 检测：文件头 `PHP Encode by https://www.PHPJiaMi.com/`、大量非 ASCII 标识符、`php_sapi_name()=="cli"`/`microtime` 计时 + `die` 组合、`str_rot13(gzuncompress(...))` 尾部解码等特征可作为 YARA/静态规则。
- 防御：混淆不是安全边界，视为可疑样本在隔离沙箱分析；Web 侧禁止上传目录执行 PHP；对线上出现的自解密脚本告警。
