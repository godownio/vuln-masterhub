---
id: web-php-rce-spldoublylinkedlist-unset-uaf-fake-closure-system
title: 'PHP SplDoublyLinkedList unset UAF（bug #80111）：任意地址读 + 伪造 closure 的 handler 指向 zif_system 绕过 disable_functions'
type: scenario
domain: web
path: web/php/rce
technique: php-spldoublylinkedlist-unset-uaf-disable-functions
tags:
- php
- php7
- disable-functions
- uaf
- spl
- spl-doubly-linked-list
- memory-corruption
- arbitrary-read
- fake-closure
- zif-system
- proc-self-maps
- rce
cve: []
severity: high
confidence: medium
affected_versions: PHP 7.4.10、7.3.22、7.2.34（原文实测可触发；2020-09 报告时官方尚未修复）
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V980
  verified_at: '2026-11-20T23:33:48+08:00'
  notes: '已对照原文全文核对（文章无图片）：bug #80111 删除顺序（dtor在traverse_pointer置空前）、结构体大小0x28、zend_string.len偏移0x10的任意读原语、/proc/self/maps找2MB chunk、open_basedir下120MB大chunk两级爆破（0x8000000/0x20000）、closure handler改造调zif_system、原文PHP段/Python段脚本均一致；affected_versions 7.4.10/7.3.22/7.2.34 为原文明确实测版本，保留正确；与concat UAF/backtrace UAF/var_hash UAF卡为不同原语，dedup related 成立。卡内无sources/URL/文章ID，wiki链接均存在。未验证点：未在7.4.10/7.3.22/7.2.34复跑利用脚本。'
url: /docs/web/php/rce/web-php-rce-spldoublylinkedlist-unset-uaf-fake-closure-system/
draft: false
kb_aliases:
- PHP bug 80111
- SplDoublyLinkedList UAF
- 双向链表 traverse_pointer UAF
- disable_functions UAF 绕过
- 伪造 closure handler system
- /proc/self/maps 泄露 PHP Chunk
- open_basedir 下爆破 PHP Chunk
---

## 一句话结论

PHP 内置双链表 `SplDoublyLinkedList` 在 `unset` 删除元素时，先执行元素析构器（会回调用户 `__destruct`），之后才把 `traverse_pointer` 置空并释放元素；利用这个顺序可以在析构器里通过 `current()`/`next()` 再次操作已释放的元素，用可控字符串重叠被释放元素的 `data` zval，伪造出 `zend_string` 得到**按地址逐 8 字节任意读**，再泄露 closure 对象与其 handler 地址、在 standard 模块函数表里定位 `zif_system`，把 closure 的 handler 改成 `zif_system` 后调用，即可在 `disable_functions` 禁用命令函数的情况下执行 `system`。原文在 PHP 7.4.10/7.3.22/7.2.34 实测成功（Docker php:7.4.10-apache 一句话木马场景），`open_basedir` 开启时用大块内存申请 + 地址爆破替代读取 `/proc/self/maps`。

## 原理

- **disable_functions 的边界**：它只让被禁函数不出现在 PHP 用户态函数表中，用户代码调用时得到 "has been disabled"；一旦攻击者能在 PHP 进程内做内存破坏，就可以绕开函数表检查直接调用 C 层 `zif_system`。
- **UAF 根因（bug #80111）**：`SplDoublyLinkedList` 删除元素的 C 代码顺序是：接通前后邻居 → 处理头/尾 → `llist->count--` → `llist->dtor(element)`（销毁 zval，触发用户对象的 `__destruct`）→ 最后才判断 `if (intern->traverse_pointer == element) { SPL_LLIST_DELREF(element); intern->traverse_pointer = NULL; }`。也就是说析构器执行期间，`traverse_pointer` 仍指向正在销毁的元素；析构器里调用 `$list->current()`/`next()` 会访问这块已/正被释放的内存，若再嵌套 `unset` 让下一个元素也被释放，就形成稳定的 UAF。
- **用字符串接管被释放元素**：`spl_ptr_llist_element` 结构为 `prev/next/rc/zval data`（约 0x28 字节），而 `zend_string` 头为 `gc(8) + h(8) + len(8) + val`，内容可控。析构器里申请一个内容可控的字符串即可覆盖被释放元素的 `data` zval：把 value 写成标记值 `0x1234567812345678`、type 写成 0x04（IS_LONG），`$list->current()` 就返回这个标记值——脚本以此确认 UAF 已成功且内存布局受控。
- **任意读原语**：把重叠字符串的 type 改成 0x06（IS_STRING）、value 写成 `addr - 0x10`，此时元素 data 被解释为指向 `addr - 0x10` 的 `zend_string`；`strlen($list->current())` 读的正是 `zend_string.len`（偏移 0x10），即返回 `[addr]` 的 8 字节值。每次调用读一个 8 字节，配合掩码可做 4/8 字节读。
- **定位 system**：先用任意读 + `/proc/self/maps` 找到 PHP 的 2MB 级 rw-p 匿名映射（PHP Chunk），按 0x1000 步进搜索标记值定位链表元素，再沿元素的 `prev` 指针回溯到 closure 元素，泄露 closure 对象指针与其 handler（`zend_closure` 的函数指针）；在 handler 附近的 `zend_internal_function` 结构里按函数名 "system" 匹配，取其 handler 字段即 `zif_system`。
- **伪造 closure 调用**：把原 closure 的结构复制到受控内存，将 handler 改为 `zif_system`，让链表的 `current()` 返回指向伪造 closure 的 zval 并像函数一样调用 `($list->current())('<命令>')`；调用发生在引擎内部函数层，不经过 disable_functions 检查，命令以 Web 进程用户权限执行。
- **open_basedir 下没有 `/proc/self/maps`**：无法直接得到地址，改为先申请一个很大的 chunk（如 120MB 字符串，利用 memory_limit 上限），它通常排在 Apache so、PHP Chunk 上方；从 `0x7f0000000000` 起每 `0x8000000` 用任意读试探（读失败/越界会让 Apache 子进程崩溃，但父进程保留地址布局），命中大 chunk 后再每 `0x20000` 缩小定位 PHP Chunk 与链表元素，之后流程与无 open_basedir 相同。
- **为什么可行**：`disable_functions` 是解释器层的黑名单，不是内存安全边界；该链完全在同一个 PHP 进程内完成越界读、指针伪造与内部函数调用，不依赖外部命令、扩展或配置缺陷。

## 触发条件

- 攻击者已能在目标上执行任意 PHP 代码（WebShell、文件包含、模板/代码注入等）。
- 目标 PHP 为原文实测版本 7.4.10、7.3.22、7.2.34（bug #80111 可触发；其他版本需按实际偏移/修复情况核对），64 位 Linux，SPL 可用（默认内置）。
- `disable_functions` 禁用了 `system`/`exec`/`shell_exec` 等命令函数，但未启用 seccomp/AppArmor 等阻止内存破坏或进程崩溃的强隔离；`memory_limit` 允许申请大块内存（open_basedir 爆破路径需要，如 120MB < 128MB 上限）。
- 无 open_basedir 时需可读 `/proc/self/maps`；有 open_basedir 时需能承受大量请求与 Apache/FPM 子进程崩溃重启（父进程存活则地址布局基本不变）。

## 利用步骤

1. 确认版本与 `disable_functions`、`open_basedir`、`memory_limit`；确定走"读 maps"还是"爆破"分支。
2. 构造链表：依次 push `Trigger` 对象、普通字符串、一个 closure、大量标记值 `0x1234567812345678`，`rewind()` 后 `unset($s[0])`。
3. `Trigger::__destruct` 中嵌套 `unset($s[0])` 制造第二个被释放元素，随即申请内容受控的字符串覆盖被释放元素 data；通过 `current()`/`next()` 校验返回值等于标记值，确认 UAF 与布局。
4. 把 zval 切换为 IS_STRING 并指向 `addr-0x10`，用 `strlen($list->current())` 实现任意读。
5. 无 open_basedir：读 `/proc/self/maps` 找长度 0x200000–0x300000 的 rw-p 映射即 PHP Chunk；在 Chunk 内按 0x1000 步进搜索标记（同时校验相邻 refcount 0x01）定位元素地址。
6. open_basedir：先申请 120MB 字符串，从 `0x7f0000000000` 每 `0x8000000` 爆破大 chunk（约上千次），再每 `0x20000` 定位 PHP Chunk 与元素（数十次探测，可能伴随子进程崩溃）。
7. 从元素 `prev` 找到 closure 元素，泄露 closure 对象与 handler；在 handler 附近扫描 `zend_internal_function`，按名字 `system` 取其 handler 地址。
8. 复制 closure 结构到受控内存、handler 改为 `system`，调用伪造闭包执行命令（原文 `php -v` 验证）；命令建议分步、短输出，避免破坏进程。
9. 结束后清理内存/恢复指针，避免析构时崩溃；实际攻击中反复请求即可。

## PoC

最小 UAF 触发与任意读骨架（与原文脚本同构，精简示意；完整利用需按目标版本的内存布局补全元素/closure 定位与伪造）：

```php
<?php
error_reporting(0);
$a = str_repeat("T", 120 * 1024 * 1024);   // open_basedir 爆破用的大 chunk，可删

function i2s(&$a, $p, $i, $x = 8) {
    for ($j = 0; $j < $x; $j++) { $a[$p + $j] = chr($i & 0xff); $i >>= 8; }
}
function s2i($s) { $r = 0; foreach (str_split($s) as $c) { $r = ($r << 8) | ord($c); } return $r; }

function leak(&$a, $address) {                // 任意读：返回 [address] 的 8 字节
    global $s;
    i2s($a, 0x00, $address - 0x10);           // 伪造 zend_string 指针
    return strlen($s->current());             // 读 zend_string.len
}

class Trigger {
    function __destruct() {
        global $s;
        unset($s[0]);                                   // 嵌套删除制造 UAF
        $a = str_shuffle(str_repeat("T", 0xf));
        i2s($a, 0x00, 0x1234567812345678);              // zval.value 标记
        i2s($a, 0x08, 0x04, 7);                         // zval.type = IS_LONG
        $s->current(); $s->next();
        if ($s->current() !== 0x1234567812345678) die("[!]UAF Failed");
        i2s($a, 0x08, 0x06, 7);                         // zval.type = IS_STRING，进入读模式
        echo dechex(leak($a, 0x7f0000000000));          // 示例：读任意地址
    }
}

$s = new SplDoublyLinkedList();
$s->push(new Trigger());                                // index 0，unset 时触发析构
$s->push("Twings");
$s->push(function ($x) {});
for ($x = 0; $x < 0x100; $x++) { $s->push(0x1234567812345678); }
$s->rewind();
unset($s[0]);
```

说明：以上只保留 UAF 触发与 8 字节读原语，省略了原文中"定位链表元素 → closure → system handler → 伪造 closure"的完整代码；原 exploit 还包含引用计数处理与版本相关的结构偏移。未在真实目标执行。

## 变体与关联

- **同一目标的不同内存破坏原语**：`[[web-php-rce-php7-backtrace-uaf-disable-functions-bypass]]`（Bug #76047 `debug_backtrace` UAF，PHP 7.0-7.4.3）、`[[web-php-rce-concat-array-error-handler-uaf-fake-closure-zif-system]]`（Bug #81705 concat 数组 UAF，PHP 7.3-8.1）、`[[web-php-rce-uaf-memory-corruption-disable-functions-bypass]]`（PHP 8 Serializable var_hash UAF）——本卡是 `SplDoublyLinkedList` 析构顺序导致的第三条独立原语，最终目标同为伪造闭包/对象 handler 调 `zif_system`。
- **变体**：只要能实现"改 zval 指针 + 读 len"的任意读原语，尾段"从 standard 模块函数表找 system、伪造 closure handler"可复用；若不想复制 closure，可改为伪造 zend_object 的 handler 或直接构造 execute_data 调 `zif_system`。
- **open_basedir 变体**：不能读 `/proc/self/maps` 时，原文用"申请大 chunk + 两级地址爆破"，利用 Apache/FPM 子进程崩溃不改变父进程内存布局的特性；也可尝试 `/proc/self/stat`、`phpinfo` 泄漏等其他地址来源。
- **边界**：修复该 bug 的 PHP 版本失效；结构偏移依赖 64 位 Linux 与具体 PHP 版本，32 位/Windows 需重新适配；命令权限受 Web 进程用户与 seccomp/AppArmor/open_basedir 限制；`disable_functions` 本身不是安全边界，但可靠的进程隔离会显著限制危害。

## 检测与防御

- **修复**：升级 PHP 到修复 bug #80111 的版本；不要把 `disable_functions` 当作唯一防线，配合 `open_basedir`、只读文件系统、容器/seccomp/AppArmor、低权限运行 PHP-FPM。
- **检测**：Web 请求/上传内容中出现 `SplDoublyLinkedList` 与 `current()`/`next()`/`__destruct` 组合、`/proc/self/maps` 读取、120MB 级 `str_repeat` 申请、连续大量导致 PHP 子进程崩溃（500/502）的请求；PHP 错误日志中链表/析构相关崩溃；进程内出现异常 `zend_string`/`zend_closure` 篡改迹象（EDR/eBPF 监控 `execve`）。
- **响应**：发现可疑内存破坏利用后隔离实例、保留内存与日志、轮换密钥；排查同主机其他 PHP 进程是否被同一入口植入 WebShell。
