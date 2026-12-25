---
id: code-analysis-reverse-unpacking-php-sourceguardian-oparray-dump-vld-hook
title: SourceGuardian 类 PHP 源码加密扩展破解：不走 compile_file/compile_string 时，魔改 VLD 在 zend_execute_ex / i_init_func_execute_data 处 dump 被调函数 op_array（或执行前 dump EG(function_table)）还原 OPCode
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: php-sourceguardian-oparray-dump-vld-execute-hook
tags:
- php
- zend
- opcode
- op-array
- vld
- sourceguardian
- unpacking
- php-extension
- hook
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1318
  verified_at: '2026-12-16T01:39:24+08:00'
  notes: 已对照原文与 4 张图核对：php-cli→php_execute_script→zend_execute_scripts→zend_compile_file/zend_execute 链路、zend_compile_file/compile_string 函数指针定义、zend_begin_func_decl 登记 CG(function_table)、zend_execute 代码与 DO_FCALL/INCLUDE_OR_EVAL、DO_ICALL/DO_UCALL/CALL_TRAMPOLINE/DO_FCALL_BY_NAME 分类、i_init_func_execute_data 钩子、EG(function_table) 非运行时 dump、VLD vld_execute_ex 调 vld_dump_oparray 均与原文一致；图 02 为 Swoole Compiler 的 VLD 输出（INIT_FCALL 函数名改名 _1679709305、伪 ASSIGN_ADD 等），图 03/04 为 function_name 被改为 _36241993297 及 function_table 中改名函数、图 05 为 handler=ZEND_ECHO_SPEC_CONST_HANDLER 而 opcode=ZEND_ASSIGN_ADD_SPEC_UNUSED_HANDLER 的对照，card 中 Swoole 仅列为「不能照搬」符合原文对半条链的描述且未建 Swoole 卡。dedup 重跑 top 均 related（最高 0.928/0.9077/0.8869），dedup_review 理由成立；无 sources 字段、domain=code-analysis 与 path 首段一致、无比赛名。原文仅引用 PHP 7.3.5 源码，无组件受影响版本声明，已 --clear 不设 affected_versions。未验证点：未实际编译魔改 VLD 复现。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-php-sourceguardian-oparray-dump-vld-hook/
draft: false
kb_aliases:
- SourceGuardian 解密
- SourceGuardian opcode dump
- 魔改 VLD
- vld_execute_ex dump op_array
- i_init_func_execute_data hook
- EG(function_table) op_array dump
- PHP 加密扩展 OPCode 还原
- Zend VM dump PHP 源码
- PHP 源码加密破解
---

## 一句话结论

php-beast/php_screw 这类扩展只是在 `zend_compile_file`/`zend_compile_string` 前把源码原样解密后交给 `compile_file`，hook 这两个函数（或 VLD）即可拿源码；但 SourceGuardian 不调用 `compile_file`/`compile_string` 也不 eval，磁盘上只看到 `sg_load`。破解思路转到 Zend VM 的 OPCode 层：函数在编译期就被 `zend_begin_func_decl` 把函数名与 `op_array` 地址登记进 `CG(function_table)`，**只要函数被执行，其 OPCode 一定已在内存里**——魔改 VLD，在 `vld_execute_ex(execute_data)` 里 `vld_dump_oparray(&execute_data->func->op_array)`（或钩 `i_init_func_execute_data` 导入例程），就能在 `DO_FCALL`/`DO_UCALL`/`DO_FCALL_BY_NAME` 执行加密函数时把它的 OPCode 全部 dump 出来；非运行时方案是 `zend_compile_file` 之后、`zend_execute` 之前遍历 `EG(function_table)` 把全量 `op_array` 导出后人工还原 PHP。

## 原理

- **PHP 执行链（php-cli 入口）**：`php_cli.c main()` → `cli_seek_file_begin(&file_handle, script_file)`（顺带处理 `#!/bin/php` 头）→ `php_execute_script(&file_handle)`（同时引入 auto_prepend）→ `zend_execute_scripts(ZEND_REQUIRE, ...)`，其中两个关键调用：
  - `op_array = zend_compile_file(file_handle, type)`——把 PHP 源码编译成 OPCode（`zend_op_array`），以及
  - `zend_execute(op_array, retval)`——执行 OPCode。
- **两个可 hook 的编译入口**：`ZEND_API zend_op_array *(*zend_compile_file)(zend_file_handle*, int)` 与 `ZEND_API zend_op_array *(*zend_compile_string)(zval *source_string, char *filename)`，默认指向 `compile_file` 和 `compile_string`。php-beast/php_screw 等「加密」扩展没有处理/变形 PHP 代码，只是把源码原样加密、运行时解密后调用原始 `compile_file`，所以在这两个 hook 点打印 `source_string`/解密后源码即可还原（OPCache、VLD 也是 hook 这两处；VLD 还能在此自己调 `compile_file` 拿 op_array）。
- **为什么 SourceGuardian 不同**：它不走 `compile_file`/`compile_string`，也不用 eval（读文件只能读到 `sg_load` 调用），VLD 常规用法拿不到它的代码。但 Zend 编译器的 `zend_compile` → `zend_compile_top_stmt` → `zend_compile_func_decl` 流程里，`zend_begin_func_decl` 会**先把函数名和对应 `op_array` 地址插入 `CG(function_table)`，再编译函数体**——所以「只要求执行某函数，它的 OPCode 一定已经在内存里」（无论是扩展注册的、还是被 `sg_load` 加载后建立的）。
- **`zend_execute` 与调用帧**：
  ```c
  ZEND_API void zend_execute(zend_op_array *op_array, zval *return_value) {
      execute_data = zend_vm_stack_push_call_frame(ZEND_CALL_TOP_CODE | ..., (zend_function*)op_array, ...);
      ...
      i_init_code_execute_data(execute_data, op_array, return_value);
      zend_execute_ex(execute_data);          // 真正的 OPCode 解释循环入口
      zend_vm_stack_free_call_frame(execute_data);
  }
  ```
  每次调用函数 PHP 都把参数等压到这条 VM 调用栈（跟踪函数轨迹可监控 `zend_vm_stack_push_call_frame`）。`DO_FCALL`（普通函数调用）与 `INCLUDE_OR_EVAL` 指令会触发 `zend_execute_ex`——`INCLUDE_OR_EVAL` 对 SourceGuardian 意义不大（不用 eval），但**未加密代码里调用加密函数会编译成 `DO_FCALL`，把该函数的 OPCode 送上门**。
- **方案一（运行时 dump，魔改 VLD）**：VLD 的 `vld_execute_ex` 在 `zend_execute_ex` 链上执行 `vld_dump_oparray(&execute_data->func->op_array)` 即可导出被调函数的 OPCode；除了个别指令结果临时变量名未知（顺序增长，可猜），其他（含变量名——SourceGuardian 为保留 `$$a` 等动态语法未去变量名）都能拿到。
- **方案二（覆盖其它调用指令）**：除了 `DO_FCALL`，`DO_UCALL`、`DO_FCALL_BY_NAME`（以及 `__call`/`__callStatic` 的 `CALL_TRAMPOLINE`；`DO_ICALL` 是内部函数）都会走 `i_init_func_execute_data(&fbc->op_array, ret, 0)`。在这个函数里加 `vld_dump_oparray(op_array)`，就能**按执行顺序**导出被调用的所有函数 OPCode。
- **方案三（非运行时）**：回到 `zend_compile_file` 之后、`zend_execute` 之前，把 `EG(function_table)` 里所有函数的 `op_array` 全部打印，再还原各方法/类的函数即可（不实际执行加密代码）。
- **还原边界**：从 VLD 输出转回 PHP 代码需人工（或改 Zend Guard 破解工具）；临时变量名可能缺失但顺序可预测；作者认为变量名完全不需要保留，只有 `$$a` 这类动态语法（对应 `ASSIGN_DIM` 等指令）才有必要。

## 触发条件

- 目标 PHP 代码受 SourceGuardian 一类「非 compile_file/compile_string/eval 式」加密扩展保护；磁盘文件肉眼可见 `sg_load` 等加载入口，VLD 常规 dump 看不到真实函数体。
- 能运行目标 PHP（CLI 或 SAPI）并加载/编译自己的 PHP 扩展（可改 VLD 源码重新编译，或自行写扩展在相同钩子点插桩）。
- 加密函数会被实际调用（方案一/二依赖执行到 `DO_FCALL`/`DO_UCALL`/`DO_FCALL_BY_NAME`）；若必须完全静态（方案三），需能加载目标文件到「已编译未执行」阶段并遍历 `EG(function_table)`。
- 需要知道 PHP 版本对应的 `zend_execute_ex` / `i_init_func_execute_data` / `EG(function_table)` 布局（本文基于 PHP 7.3.5 源码）。

## 利用步骤

1. 确认加密类型：磁盘 PHP 文件只有很小的 loader（如 `sg_load(...)`），且 hook `zend_compile_file`/`zend_compile_string` 拿不到明文 → 走 OPCode 内存 dump 方案。
2. 准备可修改的 VLD（或自行写简单扩展），在 `vld_execute_ex(execute_data)` 入口处加：`vld_dump_oparray(&execute_data->func->op_array);`。
3. 运行一次目标脚本，触发加密函数的 `DO_FCALL`：其 `op_array` 会随 `zend_execute_ex(execute_data)` 进入钩子，被 VLD 完整打印（opcode 名、操作数、CV/临时变量、行号）。
4. 若还有函数未被导出（例如通过 `DO_UCALL`/`DO_FCALL_BY_NAME` 调用的），在 `i_init_func_execute_data(op_array, ...)` 里加 `vld_dump_oparray(op_array);`，按执行顺序把每个被调函数的 OPCode 导出；`DO_ICALL`（内部函数）忽略。
5. （可选，非运行时）在 `zend_compile_file` 返回之后、`zend_execute` 之前插桩，遍历 `EG(function_table)` 打印所有函数/类的 `op_array`，覆盖未被运行到的分支。
6. 把 VLD 输出转为 PHP 代码：临时变量按出现顺序补齐、按 opcode 语义还原控制流/函数调用/数组操作；`ASSIGN_DIM` 等对应动态变量语法处保留变量名。
7. 必要时用还原结果再造一份可运行的明文 PHP，或与运行时行为交叉验证。

## PoC

无完整 PoC（原文为思路 + 魔改 VLD 的说明）。关键插桩点：

```c
/* 方案一：VLD 的 vld_execute_ex 中（PHP 7.x VLD） */
void vld_execute_ex(zend_execute_data *execute_data) {
    vld_dump_oparray(&execute_data->func->op_array);   // 新增：DO_FCALL 调进来的函数 op_array
    ...
}

/* 方案二：Zend/zend_execute.c 的 i_init_func_execute_data 中
   （DO_UCALL / DO_FCALL_BY_NAME 都会走到这里） */
static zend_always_inline void i_init_func_execute_data(zend_op_array *op_array, ...) {
    vld_dump_oparray(op_array);                        // 新增：按执行顺序导出所有被调函数
    ...
}

/* 方案三：main 层 zend_execute_scripts 里 zend_compile_file 之后、zend_execute 之前 */
// 遍历 EG(function_table) 中的 zend_function，对其 op_array 调 vld_dump_oparray
```

最小的触发形态（未加密的外层调用加密函数）：

```php
<?php
$enc = sg_load("....");   // 读文件只能看到这一层；加密函数体不在磁盘明文里
$enc->do_file2();          // 编译为 DO_FCALL / DO_UCALL / DO_FCALL_BY_NAME → 被钩子 dump op_array
```

## 变体与关联

- **同族 PHP 源码加密破解**：[[code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump]]（hook `zend_compile_string` 抓 eval 明文）、[[code-analysis-reverse-unpacking-php-beast-extension-header-aes-key]]（php-beast 逆向 `.so` 硬编码 AES key 解密）、[[web-php-rce-zend-extension-rc4-compile-file-encrypted-webshell]]（自定义 Zend 扩展 compile_file 阶段 RC4 解密）；本卡处理的是「不走 compile_file/compile_string/eval」的 SourceGuardian 一类。
- **OPCode 反编译**：[[code-analysis-reverse-php-vld-opcode-llm-decompile]]（VLD 输出交 LLM 还原源码）——本卡负责先拿到 VLD dump，可串接该卡的反编译步骤。
- **同类「执行期把明文/OPCode 送上门」思路**：`DO_FCALL` 触发 `zend_execute_ex`、`zend_vm_stack_push_call_frame` 可监控调用轨迹（可作为函数调用跟踪的插桩点）。
- **不能照搬的对象**：Swoole Compiler 修改了 Zend VM（INIT_FCALL 函数名被改、opcode 被伪装），VLD 无法识别其指令；ionCube 10 原理不同（作者称会 segfault，未深入）。
- **非运行时 dump 的边界**：`EG(function_table)` 快照必须建立在「加密扩展已完成 op_array 注册、尚未执行」的时机；若扩展延迟到运行时才逐个注册函数，仍需方案一/二或先执行注册入口。

## 检测与防御

- **分析侧**：PHP 加密扩展的破解点有三个层次——编译入口（`zend_compile_file`/`zend_compile_string`，对 php-beast/php_screw 有效）、执行入口（`zend_execute_ex`/`i_init_func_execute_data`/`EG(function_table)`，对 SourceGuardian 有效）、VM 层（对改 Zend VM 的 Swoole Compiler 需另建 handler 表）。
- **防御（PHP 应用保护）**：源码加密/商业扩展只能提高逆向成本，运行期 OPCode 必然在内存中可 dump；不要把加密当安全边界（密钥应放服务端、敏感逻辑放后端，别在客户端 PHP 代码中硬编码）；生产环境禁止加载 VLD/Xdebug 等调试扩展，禁用 `zend_extension` 用户可控加载。
- **检测信号**：生产 PHP 进程加载 VLD（`vld.active`）、调试扩展或非官方 Zend 扩展；`zend_execute_ex`/`i_init_func_execute_data` 被非内核模块改写；进程内存中出现完整 OPCode 转储文件/异常 `argv` 的 php 进程。
