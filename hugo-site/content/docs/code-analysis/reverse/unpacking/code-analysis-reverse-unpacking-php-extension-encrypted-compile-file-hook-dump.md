---
id: code-analysis-reverse-unpacking-php-extension-encrypted-compile-file-hook-dump
title: PHP 扩展加密源码运行时还原：自写扩展 hook zend_compile_file 并先于解密扩展加载，dump 解密后的明文
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: php-extension-encrypted-source-compile-file-hook-dump
tags:
- php
- zend
- compile-file
- php-extension
- hook
- unpacking
- source-protection
- deobfuscation
- reverse
- extension-load-order
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1455
  verified_at: '2026-12-21T05:03:18+08:00'
  notes: 已对照原文核对：扩展级加密（磁盘密文 + zend_compile_file 阶段解密）用自写扩展 hook zend_compile_file，php.ini 中先写 decode.so 再写解密扩展（原文括注不保证），zend_stream_fixup 取缓冲打印并写 /tmp/decode.php，均与原文及截图一致（phpinfo.php 还原为 32 字节源码、login.php 还原 736 字节登录/上传页源码）；原文代码为 PHP 5.x 风格（TSRMLS_DC），卡片已注明 PHP 7+ 需适配签名；原文未给出受影响版本，卡片未设 affected_versions 正确；未验证点：原文 INI 顺序本身标注不保证，未在真实环境复测
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-php-extension-encrypted-compile-file-hook-dump/
draft: false
kb_aliases:
- zend_compile_file hook dump
- compile_file 钩子 dump 明文
- PHP 扩展加密解密
- 扩展加载顺序 hook
- 扩展级源码加密还原
- extension load order hook dump
---

## 一句话结论

当 PHP 源码以「扩展级加密」保护时——磁盘上是密文，站点加载一个解密扩展，在 `zend_compile_file` 阶段把文件解密后再编译——可以自写一个只做 dump 的小扩展接管 `zend_compile_file`：关键是把 dump 扩展排在解密扩展**之前**加载（php.ini 中先写 `extension=decode.so` 再写解密扩展），因为扩展 hook 是栈式链，先 hook 的后执行，这样 dump 扩展拿到的已经是解密扩展处理过的明文缓冲。

## 原理

- **扩展加密的形态**：源码文本先经加密（对称/非对称/自定义算法）后以密文存盘，运行时由扩展解密再编译执行；另一种形态是扩展在首次执行前发现源码未加密就自动加密。磁盘文件直接读（`cat`）是乱码/二进制，但 `php -f` 或 Web 访问正常执行，说明解密发生在引擎编译入口。
- **hook 点是 `zend_compile_file`**：PHP 编译文件走全局函数指针 `zend_compile_file`，解密扩展在启动时保存原指针并替换为自己的 `compile_file` 包装（编译前解密）。一切 PHP 源码最终都要过 Zend 引擎，所以只要在「解密之后、编译之前」拿到缓冲，就能还原明文。
- **扩展 hook 是栈式链（本手法的关键坑点）**：每个 hook 的扩展都做 `orig = zend_compile_file; zend_compile_file = mine;`——后加载的扩展包装的是先加载扩展留下的指针。引擎调用时后 Hook 的先执行、先 Hook 的后执行。因此：
  - 加载顺序「dump 扩展 → 解密扩展」：调用链为 引擎 → 解密扩展包装（先解密）→ dump 扩展包装（此时 `zend_stream_fixup` 取到的是**明文**缓冲）→ 原始 `compile_file`；
  - 若 dump 扩展后加载，引擎先调 dump 包装，此时文件尚未解密，只能看到密文。
  - 原文时序图即此结构：DecodeExt 先 Hook `compile_file`，DecryptExt 再在其上 Hook，执行期 DoDecrypt → decrypt_compile_file → decode_compile_file → 原始 zend_compile_file。
- **dump 实现**：在 `PHP_MINIT_FUNCTION` 保存并替换 `zend_compile_file`，`PHP_MSHUTDOWN_FUNCTION` 恢复；包装函数用 `zend_stream_fixup(file_handle, &buf, &size)` 把文件流物化到内存缓冲，打印/追加写入文件，再调用原 `compile_file` 继续正常编译——不影响样本运行。
- **适用边界**：只对「扩展把源码文本解密后再交给 `compile_file` 编译」的方案有效；若保护直接提供 opcode 或虚拟机指令（不经过 PHP 源文本编译），dump 出来的不是源码，需要转去执行层/OPCode 还原。文章明确未给出后者的方法。原文代码为 PHP 5.x 风格（`TSRMLS_DC` 宏），PHP 7+ 需按内核去掉 TSRMLS 宏并核对 `zend_stream_fixup` 签名。

## 触发条件

- 目标站点的 PHP 文件是扩展解密式加密：磁盘密文 + 正常执行；`phpinfo()` / `php -m` 能看到对应的解密扩展。
- 能拿到解密扩展 `.so`、密文源码以及服务器/中间件（含 PHP 版本等）信息，能在本地用 Docker 复现基本一致的环境并让解密扩展生效（原文认为「可以做到」）。
- 能在该环境编译并加载自写 PHP 扩展（phpize/开发头文件）。
- 能控制扩展加载顺序（php.ini 中自己的 `extension=` 写在解密扩展之前）。原文对 INI 顺序的做法括注「不保证」，不同 SAPI/版本需实测验证。
- 保护方式是「源码文本加密 + compile_file 解密」；opcode/虚拟机级保护不在此列。

## 利用步骤

1. **确认加密形态**：`cat` 磁盘 PHP 文件是乱码（原文示例 `cat phpinfo.php` 输出不可读二进制），`php -f` 却能正常执行；用 phpinfo/`php -m` 记录已加载扩展。
2. **复现环境**：收集解密扩展 `.so`、密文源码与目标服务器/PHP 版本信息，用 Docker 起基本相同的环境，加载解密扩展，确认密文能正常运行。
3. **写 dump 扩展**：MINIT 保存并替换 `zend_compile_file`，包装内 `zend_stream_fixup` 取缓冲 → `php_printf` 打印 + 追加写 `/tmp/decode.php` → 调原 `compile_file`；MSHUTDOWN 恢复。
4. **编译扩展**（phpize → configure → make），在 php.ini 中把 `extension=decode.so` 写在解密扩展 `extension=` 之前。
5. **运行/访问样本**：`php -f phpinfo.php` 输出 `code size : 32`、`source code : <?php phpinfo(); ?>`——原文示例中 32 字节的密文文件被还原为 12 行内的最小源码；`login.php` 同理解出 736 字节的完整登录/上传页面源码。
6. **批量还原与审计**：逐个触发目标页面累积 `/tmp/decode.php` 输出，另存原始密文与哈希，对还原出的源码做审计（硬编码口令、鉴权/上传逻辑等）。

## PoC

```c
/* 自写 dump 扩展：hook zend_compile_file，在解密扩展之后收到明文缓冲（PHP 5.x 风格） */
static zend_op_array *(*orig_compile_file)(zend_file_handle *file_handle, int type TSRMLS_DC);

/* PHP_MINIT_FUNCTION */
orig_compile_file = zend_compile_file;
zend_compile_file = decode_compile_file;
/* PHP_MSHUTDOWN_FUNCTION */
zend_compile_file = orig_compile_file;

static zend_op_array *decode_compile_file(zend_file_handle *file_handle, int type TSRMLS_DC)
{
    char *buf;
    size_t size, i;
    if (zend_stream_fixup(file_handle, &buf, &size TSRMLS_CC) == SUCCESS) {
        FILE *ff = fopen("/tmp/decode.php", "a+");
        php_printf("code size :\n%d\n\nsource code :\n%s\n\n", (int)size, buf);
        if (ff != NULL) {
            for (i = 0; i < size; i++)
                fprintf(ff, "%c", buf[i]);
            fclose(ff);
        }
    }
    return orig_compile_file(file_handle, type TSRMLS_CC);
}
```

```ini
; php.ini：dump 扩展在前，解密扩展在后（原文括注：不保证，需实测）
extension="decode.so"
extension="encrypt.so"
```

## 变体与关联

- **eval 壳式加密**（自解密外壳 + `eval`）是另一类：hook 点在 `zend_compile_string`，见 [[code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump]]。
- **静态逆法（同一类扩展加密的另一种解法）**：直接逆解密扩展 `.so`，提取算法与硬编码密钥离线解密，见 [[code-analysis-reverse-unpacking-php-beast-extension-header-aes-key]]；拿不到 `.so` 时只能走本卡的运行时 dump 思路。
- **同 sink 的攻防另一面**：站点用自定义扩展在 `compile_file` 阶段 RC4 解密时，攻击者可用同算法加密 Webshell 上传以绕过检测，见 [[web-php-rce-zend-extension-rc4-compile-file-encrypted-webshell]]。
- **不走 `compile_file`/`compile_string` 的保护**：opcode 化/非源码文本加密的方案需在执行层 dump op_array，见 [[code-analysis-reverse-unpacking-php-sourceguardian-oparray-dump-vld-hook]]。
- **变体**：扩展兼有「发现未加密源码就自动加密」行为的（原文提到的第二种加密方式），首次运行会改写磁盘文件，分析前先备份样本；不同解密扩展的加密算法/文件头不同，但 hook 点与加载顺序手法一致。
- **工程变体**：若无法调整 php.ini 顺序，可改 PHP 源码的 `compile_file` 或在引擎内打补丁插入等价的 dump 逻辑（同族思路）。

## 检测与防御

- **保护方视角**：扩展级源码加密只是提高逆向门槛——明文必然出现在编译入口的内存里，不能作为安全边界；密钥与敏感逻辑应放在服务端/外部，不应依赖 PHP 文件加密。
- **检测**：php.ini 出现未知的 `extension=` 或 extension_dir 出现陌生 `.so`（与 `php -m` 基线比对）；主机上出现 `/tmp/decode.php` 类转储文件；磁盘 PHP 文件为密文/带异常文件头的站点重点观察。
- **分析侧注意**：应在隔离环境/容器内运行样本与自写扩展，还原后的源码仅用于授权审计与应急。
