---
id: binary-pwn-php-hash-update-file-uaf-addcslashes-leak-edx-shellcode
title: PHP 5.2 hash_update_file UAF（MOPs-2010-001）：php_hash_register+0x2bf 的 call [edx+4] 被 pack('L',0x55555555) 控制 edx，配 addcslashes 信息泄露定位 shellcode
type: scenario
domain: binary
path: binary/pwn
technique: php-hash-update-file-uaf-addcslashes-leak-edx-shellcode
tags:
- php
- uaf
- heap
- windows
- shellcode
- info-leak
- addcslashes
- windbg
- alphanumeric-shellcode
- exploitation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T15:11:35+08:00'
  notes: 已对照原文与图08/09/17核对：目标 PHP 5.2.9-2；WinDbg 附加 httpd.exe 触发异常，模块 php5ts.dll、函数 php_hash_register+0x2bf 处 call dword ptr [edx+4]，edx=0x55555555 来自 PoC 首句 define OFFSET pack(L,0x55555555)；addcslashes 信息泄露从偏移 0x10 读指针再加 0x20 得可控变量地址的 hexdump 函数与原文一致；本机 Apache2.2 反弹 nt authority system（图09），目标 exp.php 返回 Access Violation at 00000019（图17），同环境 Win2003 ISAPI 反弹 nt network，作者判断目标开 DEP，卡内已注明；原文未贴完整 exp，卡内 PoC 已注明；MOPs-2010-001 出自原文公告链接；原文未给受影响版本区间（仅 5.2.9-2 测试版本与 5.2.13 以下为作者印象），affected_versions 未设；dedup 仅自匹配，相关 PHP 引擎卡非同链。未验证点：未复现。
url: /docs/binary/pwn/binary-pwn-php-hash-update-file-uaf-addcslashes-leak-edx-shellcode/
draft: false
kb_aliases:
- PHP hash_update_file UAF
- MOPs-2010-001
- php_hash_register+0x2bf
- addcslashes 信息泄露
- call dword ptr [edx+4]
- PHP 5.2 提权 shellcode
- php5ts.dll UAF
---

## 一句话结论

PHP 5.2.x 的 `hash_update_file()` 存在 use-after-free（原文称"Already Freed Resource Access"，MOPs-2010-001），崩溃点 `php5ts.dll!php_hash_register+0x2bf` 的 `call dword ptr [edx+4]` 中 `edx` 取值来自 PoC 首句 `define("OFFSET", pack("L",0x55555555))`（可控）；再配合同期 `addcslashes()` 信息泄露漏洞读出内存——泄漏数据偏移 `0x10` 处的指针 `+0x20` 即我们控制的变量值——算出 shellcode 所在变量地址，把 shellcode 地址摆到 `[edx+4]` 指向处，即可跳到 Metasploit 生成的字母数字 shellcode（原文本机 Win2003 得到 SYSTEM 反弹；目标因 DEP 失败）。

## 原理

- **漏洞**：原文目标 PHP 5.2.9-2（作者提到 5.2.13 以下出过多个 PHP 漏洞，其中 hash_update_file 这个较著名）。用 WinDbg 附加 Apache 的 `httpd.exe`，浏览器打开 PoC 触发异常：模块 `php5ts.dll`、函数 `php_hash_register` 偏移 `0x2bf`：

  ```text
  00a74fef ff5204   call dword ptr [edx+4]   ds:0023:55555559=????????
  ```

  WinDbg 寄存器 `edx=55555555`、`ecx=55555555`；反汇编显示 `php5ts!php_hash_register+0x2bf: call dword ptr [edx+4]`。
- **控制点**：PoC 第一行 `define("OFFSET", pack("L",0x55555555));` 把 0x55555555 装进二进制串，调试确认这句"开始代码的地址"控制了 edx；只要 `[edx+4]` 指向的地址放了精心构造的 shellcode 地址即可劫持控制流。
- **信息泄露配定位**：`PHP addcslashes() Interruption Information Leak` 可读内存；泄漏串中从偏移 `0x10` 开始保存一个指针，该指针 `+0x20` 处存我们控制的变量值。原文给的 hexdump 函数把泄漏字节拼回指针再加 0x20：

  ```php
  function hexdump($x) {
      $ret_long = ord($x[0x13]) * 0x1000000 + ord($x[0x12]) * 0x10000 + ord($x[0x11]) * 0x100 + ord($x[0x10]);
      $ret_long = $ret_long + 0x20;
      return $ret_long;
  }
  ```

  得到"放置 shellcode 的变量地址"后，再在某变量 A 处放 shellcode 的地址，`call [edx+4]` 就会跳到它。
- **细节**：原文提示还要"调一调"（生成纯字母数字 shellcode、调整 `edx+4` 落点等），再用 Metasploit 生成字母数字 shellcode。
- **实测**：本机 Win2003 + Apache2.2 调试环境成功反弹（图 9：`nt authority\system`）；之后把 exp.php 传到目标打开返回 `PHP has encountered an Access Violation at 00000019`（图 17），同环境 Win2003 + ISAPI 复现成功反弹 `nt network` shell，作者判断目标开了 DEP 导致失败（后续改走 aspx 路线）。

## 触发条件

- PHP 版本在受影响区间（原文 5.2.9-2，作者提示 5.2.13 以下；实测为 Windows）。
- PHP 跑在 Windows Apache（php5ts.dll）或 Win2003 ISAPI；攻击者能执行 PHP 代码（webshell/文件包含/上传）。
- 可调用 `hash_update_file` 与 `addcslashes`；目标未开启 DEP（或已绕过）。
- 32 位进程、无 ASLR 干扰（`0x55555555` 固定地址）。

## 利用步骤

1. `phpinfo()` 确认 PHP 版本/SAPI/OS（原文目标 5.2.9-2 Windows）。
2. 在本地同版本环境 WinDbg 附加 httpd.exe，跑漏洞 PoC 确认崩溃点 `php_hash_register+0x2bf` / `call [edx+4]` / `edx=0x55555555`。
3. 组合 addcslashes 信息泄露：调用后用 `hexdump()` 从泄漏串偏移 0x10 取指针 +0x20 得到可控变量地址。
4. 在该变量放 Metasploit 字母数字 shellcode；把 shellcode 地址布置到 `[edx+4]` 可读处（调好 edx 偏移）。
5. 写成 exp.php 上传/触发；本机 `nc -vvlp 4444` 监听，浏览器访问 exp。
6. 拿到反弹 shell（原文本机 SYSTEM/交互式 shell）；目标若开 DEP 需另寻绕过或改用其它入口。

## PoC

```php
<?php
// PoC 首句（原文）：把 OFFSET 写入二进制串，控制 edx
define("OFFSET", pack("L", 0x55555555));

// 由 addcslashes 泄漏串计算变量地址（原文引用友人给出的 hexdump）
function hexdump($x) {
    $ret_long = ord($x[0x13]) * 0x1000000 + ord($x[0x12]) * 0x10000 + ord($x[0x11]) * 0x100 + ord($x[0x10]);
    $ret_long = $ret_long + 0x20;
    return $ret_long;
}
// 1) $leak = addcslashes(...); $addr = hexdump($leak);
// 2) 把 session shellcode 放在 $addr 指向的变量；变量 A 放 shellcode 地址
// 3) 触发 hash_update_file 路径 → call [edx+4] → shellcode
```

（原文未给出完整 exp 代码，仅给出 OFFSET 定义、hexdump 及调试结论/截图；未在本机复现。）

## 变体与关联

- 变体：不需 addcslashes 时可在已知固定地址布置；或换其它泄露原语找 shellcode 地址。
- 关联（PHP 引擎内存破坏/IDX 类）：[[binary-pwn-php-jsonserialize-dateinterval-object-uaf-zend-string-arbitrary-rw]]、[[binary-pwn-php-zend-assign-dim-side-effect-uaf-arbitrary-rw]]、[[binary-pwn-php-extension-array-length-oob-strlen-got-system]]。
- 关联：[[binary-pwn-awdp-uaf-patch-clear-pointer-slot]]（UAF 主题）。
- 边界：目标开 DEP 时原文失败（本身就是这次失败的原因）；仅 Windows TS 版验证；PHP ≥ 5.2.13 已修补；需能执行 PHP 代码。

## 检测与防御

- 修复：升级 PHP 到已修补版本（≥ 5.2.13 或有修复的更新分支），淘汰 EOL 的 PHP 5.2。
- 加固：启用 DEP；WAF/规则拦截 `hash_update_file`、`addcslashes` 异常调用与 `pack("L", 0x5555...` 特征；禁用不必要函数。
- 检测：PHP 进程 Access Violation 崩溃、`php5ts.dll` 崩溃转储出现 `call dword ptr [edx+4]`；上传/落盘的 PHP 文件含 `hash_update_file`/`addcslashes`/`pack("L"`。
