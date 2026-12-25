---
id: code-analysis-reverse-opcache-bin-disassemble-vld-opcode-restore
title: 从 OPcache 缓存 .bin 还原 PHP 源码：补 00 修复后 opcache_disassembler 粗反汇编，再把 system_id/timestamp 改成本地值让同版本 PHP 载入并用 VLD 导出精确 opcode
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: opcache-bin-disassemble-vld-opcode-restore
tags:
- php
- opcache
- bytecode
- reverse
- vld
- opcode
- decompile
- mt-rand
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:33:56+08:00'
  notes: 已对照原文与图 02 核对：flag 缓存 .bin 带 OPCACHE 头但解析失败，与正常 .bin 比对补 00 修复；opcache_disassembler.py -c -a64 粗反汇编（construct==2.8.22、treelib、termcolor）猜出 encrypt/encode 轮廓；本地装 php7.0-dev + vld-0.14.0 并开启 opcache.enable_cli，把 .bin 的 system_id/timestamp 改成本地值放 /tmp/cache 后用 vld.active=1、vld.execute=0 导出精确 opcode；线上 7.0 与生成缓存 7.2 的 mt_rand 同 seed 序列不同导致第一版脚本乱码（逻辑与 VLD 还原一致，卡内已据此修正表述）；XOR 自反即可解出明文。图 02 数值（mem_size 4824、timestamp 1522372452、checksum 140294588238260、filename /var/www/html/flag…）与卡一致。dedup 仅自身自比，余为 related 非同链；未实测复现。
url: /docs/code-analysis/reverse/code-analysis-reverse-opcache-bin-disassemble-vld-opcode-restore/
draft: false
kb_aliases:
- OPcache 缓存文件反汇编还原源码
- opcache_disassembler 还原 PHP
- opcache bin 修复 00 字节
- VLD 精确 opcode 还原
- opcache 缓存载入本地 PHP 读取 opcode
- PHP 字节码缓存逆向
---

## 一句话结论

拿到目标脚本的 OPcache 缓存文件（`OPCACHE` 头的 `.bin`）后，可先修掉损坏字节、用 `opcache_disassembler` 类工具反汇编出粗粒度 opcode；粗指令会丢信息，想精确就把 `.bin` 的 `system_id`/`timestamp` 改成自己本地的值、放到 `/tmp/cache/<system_id>/<原绝对路径>.bin` 让同版本 PHP 加载它，再用 VLD（`vld.active=1, vld.execute=0`）导出完整 opcode 还原源码；注意生成 `.bin` 的 PHP 版本要与本地一致（原文线上 7.0、缓存由 7.2 生成，`mt_rand` 同 seed 序列不同导致解密乱码）。

## 原理

- OPcache 文件缓存保存的是脚本编译后的 op_array（字节码）而非源码；文件头是 `_zend_file_cache_metainfo`（magic `OPCACHE`、`system_id`、`mem_size`、`str_size`、`script_offset`、`timestamp`、`checksum`），随后是 `cached_script`（`_string filename` 存原脚本绝对路径、`_op_array main_op_array`、function_table、class_table）。
- `opcache_disassembler`（公开的 php7-opcache-override 项目附带脚本，`opcache_disassembler.py -c -a64 <file>`）能解析 `.bin` 输出 opcode 序列（RECV、DO_FCALL_BY_NAME、ASSIGN、BW_XOR、MOD、SEND_VAL、PRE_INC、IS_SMALLER、JMPNZ、RETURN、ECHO、EXIT 等），但很多操作数缺失（None/占位），只能粗猜逻辑；原文据粗 opcode 猜出的 encrypt/encode 轮廓后来被 VLD 精确还原证实一致，但第一版脚本算出的结果乱码，后确认是生成缓存与线上的 PHP 版本不一致（7.2 生成、线上 7.0）导致 mt_rand 序列不同，而非逻辑还原错误。
- VLD 扩展在 PHP 编译/加载脚本时打印每条 opcode（操作数、CV 槽位、行号）；要让它作用在目标的 `.bin` 上，就把 `.bin` 当作本地 opcache 文件缓存「喂」给同版本 PHP：把 system_id/timestamp 改成本地值并放到本地 `/tmp/cache/<system_id>/<原绝对路径>.bin`。
- 版本差异坑：opcache 缓存与 PHP 版本强绑定，同 seed 的 `mt_srand`/`mt_rand` 序列在不同 PHP 版本（7.0 vs 7.2）不同——原文先用粗反汇编猜的代码算出乱码，后确认是版本不一致（线上 7.0、缓存由 7.2 生成）所致。
- 原文从 `file_get_contents('flag/93f4c28c...')` 拿到一个带 OPCACHE 头但解析失败的文件，与正常 `.bin` 对比格式后补一个 `00` 字节即可正常解析；从 `_string filename` 字段确认为 `/var/www/html/flag.php` 的 opcache 文件。
- 还原出的逻辑：`encrypt($pwd,$data)` 先 `mt_srand(1337)`，再逐字节 `chr(ord(data[i]) ^ ord(pwd[i % strlen(pwd)]) ^ mt_rand(0,255))` 并拼接；`encode()` 对结果 `dechex`/ord 逐字节转 hex；主流程 `encrypt('this_is_a_very_secret_key', $input)` 后与固定 hash 做 `IS_IDENTICAL` 比较，`ECHO` 对/错后 `EXIT`。
- XOR 自反：`c_i = p_i ^ k_i ^ r_i`，把密文直接再喂给同一个 `encrypt()`（同 key 同 seed 的 `mt_rand` 序列）即可还原明文。

## 触发条件

- 能拿到目标脚本的 OPcache 缓存文件（如任意文件读/下载、opcache 文件缓存目录可读、file_get_contents 可达）。
- 本地能装对应 PHP 版本与 VLD（原文 php7.0-dev + vld-0.14.0：`phpize`、`./configure --enable-vld`、`make && make install`），并开启 `opcache.enable_cli`。
- 能改本地 `/tmp/cache/<system_id>/...` 下的 `.bin` 且知道原脚本绝对路径（模板的 filename 字段给出）。
- 缓存文件的损坏可在对比正常 `.bin` 后修好（原文补一个 `00`）。

## 利用步骤

1. 判类型：文件以 `OPCACHE` 开头即是 opcache 缓存；解析报错就与正常 `.bin` 逐字节对比，补/删缺口字节（原文补一个 `00`）。
2. 用 010 Editor + `OPCACHE_x86_64.bt` 看字段：`filename` 给出原脚本绝对路径（原文 `/var/www/html/flag.php`）、`timestamp`、`checksum` 等。
3. 粗反汇编：`python opcache_disassembler.py -c -a64 <flag.php.bin>`（依赖 construct==2.8.22、treelib、termcolor），得到粗粒度 opcode（如 `DO_FCALL_BY_NAME 'mt_srand'`、`SEND_VAL 1337`、`BW_XOR`、`DO_FCALL 'mt_rand'`、`dechex` 等），猜出 `encrypt`/`encode` 的轮廓。
4. 精确还原：本地装同版本 PHP + VLD；本地建同样绝对路径的脚本并生成 opcache；用 010 Editor 把目标 `.bin` 的 `system_id`/`timestamp` 改成自己本地值，放进本地 `/tmp/cache/<system_id>/...` 对应目录。
5. 跑 `php -d vld.active=1 -d vld.execute=0 -d vld.save_paths=1 -f /var/www/html/flag.php`（原文整串为 `-dvld.save_dir=png -dvld.save_paths=1`），PHP 载入该缓存并打印 encrypt/encode 的完整 opcode，按行拼回源码。
6. 注意生成 `.bin` 的 PHP 版本要与线上一致（`mt_rand` 序列跨版本不同）；解密用 XOR 自反，把密文再喂进同函数即可（原文 `mt_srand(1337)` 后循环 `chr(ord(s[i]) ^ mt_rand(0,255) ^ ord(k[i]))`）。

## PoC

```php
// 由 VLD opcode 精确还原出的加密逻辑（原文）
function encrypt($var_0, $var_1) {
    mt_srand(1337);
    $var_2 = '';
    $var_3 = strlen($var_0); // key_length
    $var_4 = strlen($var_1); // flag length
    for ($var_5 = 0; $var_5 < $var_4; ++$var_5) {
        $var_2 .= chr(ord($var_1[$var_5]) ^ ord($var_0[$var_5 % $var_3]) ^ mt_rand(0, 255));
    }
    return $var_2;
}
// 主流程：encrypt("this_is_a_very_secret_key", $input) 后 encode() 成 hex，与
// 85b954fc8380a466276e4a48249ddd4a199fc34e5b061464e4295fc5020c88bfd8545519ab 做 IS_IDENTICAL

// 解密：XOR 自反，密文直接再进一次同样的循环
mt_srand(1337);
$t = '';
for ($i = 0; $i < 37; $i++) {
    $n = mt_rand(0, 255);
    $t .= chr(ord($s[$i]) ^ $n ^ ord($k[$i]));  // $k = 上述 key 的重复
}
```

```text
# 粗反汇编命令与本地精确还原用到的命令（原文）
python opcache_disassembler.py -c -a64 ../../flag.php.bin
php -d vld.active=1 -d vld.execute=0 -dvld.save_dir=png -dvld.save_paths=1 -f /var/www/html/flag.php
```

## 变体与关联

- [[code-analysis-reverse-php-vld-opcode-llm-decompile]] — VLD opcode 导出后交 LLM 还原源码结构的通用做法。
- [[web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp]] — 攻击侧：同一套 `.bin` 结构与 system_id/timestamp 字段用于 OPcache 二进制 webshell。
- [[code-analysis-reverse-unpacking-php-sourceguardian-oparray-dump-vld-hook]] — 另一种 op_array/opcode dump（加密 PHP 源码类）。
- PHP 版本差异：同 seed 的 `mt_srand`/`mt_rand` 序列在 7.0 与 7.2 上不同，还原加密时必须用生成该 `.bin` 的版本。

## 检测与防御

- 防御：收紧 opcache 文件缓存目录的读权限（不随 web 目录暴露）；flag 校验脚本的 opcache `.bin` 别放在 open_basedir 可达的目录；不要把敏感逻辑以可读的 `.bin` 形式外泄。
- 检测：对 web 可访问目录/临时目录里出现 `OPCACHE` magic 的 `.bin` 下载或读取告警。
- 审计：open_basedir 放行到含敏感脚本缓存的目录；任意文件读点能否读到 `/tmp/cache/<system_id>/...`。
