---
id: code-analysis-reverse-unpacking-php-sourceguardian-reflection-zend-is-identical-patch
title: SourceGuardian 加密 PHP 的反射探测 + zend_is_identical 补丁：反射取 flagPath/getHash 后改 PHP 内核令 === 恒真，触发 verify 的 RSA 解密分支
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: php-sourceguardian-reflection-zend-is-identical-patch
tags:
- php
- zend
- sourceguardian
- reflection
- unpacking
- kernel-patch
- strict-compare
- rsa
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:58:41+08:00'
  notes: 已对照原文全文与关键截图核对：数组参数 warning 泄露 /ctf/sdk.php line 66、php://filter base64 读源码、ReflectionClass('\interesting\FlagSDK') 取 getHash/verify/flagPath（/var/www/html/flag.txt，getHash 返回 a356bc8d...）、Zend/zend_execute.h 的 zend_vm_init_call_frame 加 printf("FUNC %s\n",...) 日志、改 zend_is_identical 返回 1 使 === 恒真进入 verify 的 base64+RSA 解密分支，均与原文一致。无 sources/source_url，domain 与 path 首段一致，未含赛事/题目名；无版本声明。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-php-sourceguardian-reflection-zend-is-identical-patch/
draft: false
kb_aliases:
- zend_is_identical return 1
- 修改 PHP 内核绕过 ===
- SourceGuardian 反射
- FlagSDK 反射取属性
- getHash 反射调用
- 加密 PHP 不解密运行
- zend_vm_init_call_frame 打 log
- PHP 加密代码本地运行
---

## 一句话结论

遇到 SourceGuardian 加密的 PHP SDK（作者声明不要/不能解密）时，可以先用 PHP 反射摸清加密类的结构：`ReflectionClass('\interesting\FlagSDK')` 列出 `getHash`/`verify` 方法与 `flagPath` 属性，`getProperty('flagPath')->getValue($obj)` 得 `/var/www/html/flag.txt`，`getMethod('getHash')->invoke($obj)` 得固定的 sha1 值；随后在本地编译同版本 PHP 并加载匹配的 SourceGuardian 扩展，把内核函数 `zend_is_identical` 的返回值改成 1，使 `sha1($key) === $this->getHash()` 恒真，就能让原加密 `verify()` 进入解密分支 `base64_decode(file_get_contents($this->flagPath))` + `openssl_private_decrypt(...)` 拿到 flag（也可在 `zend_vm_init_call_frame` 打日志跟踪加密代码调用的函数）。

## 原理

- **加密只保护源码/OPCode，不隐藏类的运行时结构**：SourceGuardian 把 `sdk.php` 加密成 `sg_load` 一类 loader，但加载后 PHP 用户态仍能通过标准 Reflection API 查看类的方法名、属性名与默认值，并能调用 public 方法（`setAccessible(true)` 访问 private/protected）。因此 `verify`/`getHash`/`flagPath` 可被枚举：原文 `ReflectionClass` 输出两个方法 `getHash`、`verify`，一个属性 `flagPath`（值 `/var/www/html/flag.txt`），反射调用 `getHash` 得到固定返回值 `a356bc8d9d3e69beea3c15d40995f395425e7813`。
- **判断以退化**：提示只给出 `if (sha1($key) === $this->getHash()) ...`；但反射调用显示 `getHash()` 只是返回常量，而 `verify` 真正价值在通过校验后的分支。题目提示与本地运行都阻止直接解密 sdk.php，于是转向“改变运行时比较结果”。
- **内核对 `===` 的实现**：PHP（Zend）的严格相等由 `zend_is_identical(zval *op1, zval *op2)` 判定（`ZEND_IS_IDENTICAL` 指令、相关 `===` 表达式会调用它）。在本地把其返回值改为恒 1（原文直接 patch 源码后编译），则 `sha1($key) === $this->getHash()` 无论 key 是什么都为真，进入原加密 `verify()` 的解密分支；这是修改程序语义而不是解密密文，等价于把校验“短路”。
- **函数调用跟踪**：在 `Zend/zend_execute.h` 的 `zend_vm_init_call_frame` 处加入 `printf("FUNC %s\n", ZSTR_VAL(func->common.function_name));`（原文 diff）即可在本地运行时打印 `getHash`/`verify` 等被调函数，确认加密代码逻辑（也确认了 getHash 只是常量返回）。
- **被加密的 verify 逻辑（从行为/还原得出）**：

  ```php
  public function verify($key) {
      if (sha1($key) === $this->getHash()) {
          $a = base64_decode(file_get_contents($this->flagPath));
          return openssl_private_decrypt($a, "RSA_KEY");
      }
      return false;
  }
  ```

  即校验通过后读取 flagPath 指向的 base64 密文并用 RSA 私钥解密返回明文（私钥来自加密代码里/题目附件，原文说“很容易也就能把他的 RSA 密钥解出来”）。
- **为什么能跑**：需要与目标相同版本的 PHP 源码编译、并加载与 PHP 版本匹配的 SourceGuardian 扩展才能执行加密文件；把题目给的 flag.txt 放到本地 `/var/www/html/flag.txt`（或在本地替换 flagPath）后，用打过补丁的 PHP 运行 SDK 即可得到 flag。
- **前置侦察（原文入口）**：扫描发现 `?route=app/index`、`app/Up10aD`、`app/flag`；给参数字符串位置传数组，PHP 警告 `sha1() expects parameter 1 to be string, array given in /ctf/sdk.php on line 66` 泄露绝对路径；再以 `php://filter/read=convert.base64-encode/resource=app/index` 读路由源码、读到 `/ctf/sdk.php`（SourceGuardian 加密）。

## 触发条件

- 目标为 SourceGuardian 等加密 PHP，源码不可直接读，且含 `===` 校验分支；类/方法/属性仍在 PHP 运行时可见（Reflection 未被禁用）。
- 能获得与目标同版本 PHP 源码并自行编译；能取得匹配版本的 SourceGuardian 扩展以加载加密文件。
- 有本地运行条件（可放置/替换 `flagPath` 指向的文件），并且 `openssl` 扩展、RSA 私钥可用。
- 在授权/CTF 场景中允许修改本地 PHP 内核；真实环境无此前提，仅用于理解加密逻辑与漏洞证明。

## 利用步骤

1. **找入口与源码**：目录扫描/路由探测找到 `app/index`、`app/flag` 等；给字符串参数传数组（如 `?route=app/flag&x[]=1`）触发 warning 得绝对路径 `/ctf/sdk.php`；用 `php://filter/read=convert.base64-encode/resource=app/index` 读路由源码、再读 `/ctf/sdk.php`（得到的是 `sg_load(...)` 加密块）。
2. **反射摸底**：`$a = new ReflectionClass('\interesting\FlagSDK'); var_dump($a->getMethods(), $a->getProperties());` 获取 `getHash`、`verify`、`flagPath`；`$p = $a->getProperty('flagPath'); echo $p->getValue(new \interesting\FlagSDK());` 得 `/var/www/html/flag.txt`；`$m = $a->getMethod('getHash'); $m->setAccessible(true); echo $m->invoke(new \interesting\FlagSDK());` 得固定 sha1。
3. **搭本地环境**：clone PHP 源码，按同版本编译；下载匹配版本的 SourceGuardian PHP 扩展并安装加载，确认能加载 sdk.php。
4. **打日志（可选）**：在 `Zend/zend_execute.h` 的 `zend_vm_init_call_frame` 内加入 `printf("FUNC %s\n", ZSTR_VAL(func->common.function_name));`，编译后运行加密 SDK，观察调用了哪些函数（getHash/verify 等）。
5. **改比较语义**：定位 `zend_is_identical`（Zend 严格比较函数），把返回改成 1（或让 `ZEND_IS_IDENTICAL` 恒真）；重新编译并运行（注意它会影响所有 `===`，在本地隔离环境使用；不行就只针对目标调用栈/该 opcode 打补丁）。
6. **放 flag.txt 并运行**：把题目拿到/本地的 `flag.txt` 放到 `/var/www/html/flag.txt`（或改 flagPath 指向本地文件），用打过补丁的 PHP 执行 `verify($key)`，响应/输出即 flag（RSA 私钥解密后的明文）。
7. 若只需还原逻辑：结合前一步的 `FUNC` 日志与反编译/行为推断（如 `openssl_private_decrypt`）即可写出明文等价 PHP，不必长期保留全局 `===` 补丁。

## PoC

反射读 `flagPath` 与 `getHash`：

```php
$a = new ReflectionClass('\interesting\FlagSDK');
$b = new \interesting\FlagSDK();

$p = $a->getProperty('flagPath');
$p->setAccessible(true);
echo $p->getValue($b);            // /var/www/html/flag.txt

$m = $a->getMethod('getHash');
$m->setAccessible(true);
echo $m->invoke($b);              // a356bc8d9d3e69beea3c15d40995f395425e7813

$v = $a->getMethod('verify');
$v->setAccessible(true);
var_dump($v->invoke($b, 'guess')); // 原行为 false；补丁后进入解密分支
```

内核打点（`Zend/zend_execute.h` 的 `zend_vm_init_call_frame`，原文 diff 思路）：

```c
printf("FUNC %s\n", ZSTR_VAL(func->common.function_name));
```

内核改严格比较（`zend_is_identical` 的返回值）：

```c
/* 本地编译的 Zend 中，把严格相等判断恒真，使 sha1($key) === getHash() 总成立 */
return 1;
```

加密 verify 的等价明文逻辑（据原文还原）：

```php
public function verify($key) {
    if (sha1($key) === $this->getHash()) {
        $a = base64_decode(file_get_contents($this->flagPath));
        return openssl_private_decrypt($a, "RSA_KEY");
    }
    return false;
}
```

## 变体与关联

- **不破加密、只改语义**：同类思路包括改 `ZEND_IS_IDENTICAL`/`zend_is_identical`、Hook `sha1`/`openssl_*`、在 Zend VM 里把比较指令短路；与“dump OPCode 还原源码”互补。
- **SourceGuardian 的其它攻法**：VLD/魔改 Zend 的 op_array dump、`zend_begin_func_decl` 注册函数表、`zend_compile_file`/`zend_compile_string` hook 等见 [[code-analysis-reverse-unpacking-php-sourceguardian-oparray-dump-vld-hook]]、[[code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump]]；本卡不依赖 dump 源码，而是反射 + 内核补丁直接跑出结果。
- **入口侦察**：数组参数触发 warning 泄露绝对路径、`php://filter/read=convert.base64-encode/resource=` 读源码见 [[web-php-file-inclusion-php-filter-resource-check-bypass]] 等通用 LFI 卡（本卡仅作为前置步骤引用）。
- **PHP 版本差异**：PHP 8 的 Zend 比较函数/opcode 可能改名；`ReflectionProperty::getValue` 在 PHP 7.4 前后签名不同（先实例化对象再取非静态属性默认值需 `setAccessible`）；SourceGuardian 扩展只支持特定 PHP 版本，必须匹配。
- **边界**：`disable_functions` 禁 Reflection（少见）或类未加载；目标 PHP 版本无法编译/无匹配扩展；`open_basedir` 使 flagPath 不可读；`flag.txt` 不存在时需先通过其它入口写/读；全局 `===` 补丁可能破坏其它逻辑，需隔离或在局部生效。

## 检测与防御

- **分析侧**：遇到 SourceGuardian/加密 PHP 先试反射（方法、属性、常量、默认属性值）；再考虑改内核比较/日志的本地法。不要只把“源码加密”当作不可分析。
- **保护方**：不要把安全边界放在客户端/可本地运行的加密 PHP 里（flag、RSA 私钥、校验逻辑都在服务端）；源码加密只能提高阅读成本，不能阻止运行时观察与修改。
- **检测信号**：生产 PHP 进程/二进制被替换或加载非官方扩展（SourceGuardian/VLD）、php.ini/扩展目录异常、php 二进制哈希变化；对加密 SDK 的调用日志/文件读取异常。
- **加固**：生产环境禁用 `display_errors`/详细 warning 路径泄漏、设置 `open_basedir`；限制 `zend_extension` 用户可控加载；敏感逻辑与密钥放服务端并使用最小权限。
