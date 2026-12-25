---
id: code-analysis-sast-php-extension-opcode-hook-taint-propagation
title: PHP 5 扩展层污点传播与 sink 检测：ZEND_USER_OPCODE 钩 include/eval 查 op1 标记，覆写 CG(function_table) 内置函数 handler 在返回时重打标记
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: php-extension-opcode-handler-internal-func-override-taint
tags:
- php
- extension
- taint-analysis
- opcode
- zend
- iast
- source-sink
- code-audit
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:49:36+08:00'
  notes: 已对照原文全文与3张图片核对：IS_CONST/IS_TMP_VAR/IS_VAR/IS_CV 分支取值与 ptaint_get_zval_ptr_tmp/var/cv 复刻代码、hook_include_or_eval 的 ZEND_USER_OPCODE_DISPATCH 及 ZEND_EVAL 区分告警、ptaint_override_func 经 CG(function_table) 保存原 handler 再替换、ptaint_strtoupper 调原 handler 后 erealloc 追加 PHP_TAINT_MAGIC_LENGTH 并 PHP_TAINT_MARK，均与原文一致；图01 gdb p *op1 显示 system(whoami); len=17 且 extended_value=1，图02 handler 由 zif_strtoupper 变为 zif_ptaint_strtoupper，图03 *stash 由 0x0 变为 0x6d4363，均与原文一致。属检测/分析工具实现类卡，与库中 RIPS/CodeQL/Tai-e 污点分析卡同类；无 CVE，原文未给版本，未设 affected_versions。
url: /docs/code-analysis/static/sast/code-analysis-sast-php-extension-opcode-hook-taint-propagation/
draft: false
kb_aliases:
- PHP 扩展污点分析
- ZEND_USER_OPCODE_DISPATCH
- hook include_or_eval
- internal_function.handler 覆写
- PHP taint 扩展
- opcode handler 污点传播
---

## 一句话结论

在 PHP 5.x 扩展里做运行时污点分析：请求变量全部打标记，净化函数（`addslashes`/`mysql_real_escape_string`/`htmlentities`）清标记、传递函数（`base64_decode`/`strtolower`/字符串拼接）保留标记；检测点分两类——用用户 opcode handler（返回 `ZEND_USER_OPCODE_DISPATCH`）钩住 `include_or_eval`，按 `op1_type` 取到 op1 的 zval 判断是否带污点并 `zend_error(E_WARNING, ...)` 告警；对字符串变换等内置函数则从 `CG(function_table)` 拿 `zend_internal_function`，stash 原 `handler` 后替换为自定义 handler，调完原函数后给返回值重新打污点标记完成传播。

## 原理

- **污点策略**：入口（请求变量）全部打标记；`mysql_real_escape_string`、`addslashes`、`htmlentities` 等净化函数清标记；`base64_decode`、`strtolower`、字符串拼接等传递函数保留标记。对“全局转义后又被 `stripslashes` 恢复引号”的情况，可把标记置为中间态，过 `stripslashes` 再恢复，减少漏报。在 `eval`、`include`、`file_put_contents`、`unlink` 等危险函数处检查标记，仍带标记即告警。
- **从 opline 按 op_type 取操作数 zval**（PHP 5）：操作数类型 `IS_CONST`(1，字面量)、`IS_TMP_VAR`(2，临时变量)、`IS_VAR`(4，变量/函数返回值)、`IS_UNUSED`(8)、`IS_CV`(16，编译期确定的脚本变量)。参照 `zend_execute.c` 的 `ZEND_ECHO_SPEC_*_HANDLER` 分支：
  - `IS_CONST`：直接 `opline->op1.zv`；
  - `IS_TMP_VAR`：`_get_zval_ptr_tmp` 返回 `&EX_T(var).tmp_var`；扩展不能直接调内部 inline，自定义 `#define PTAINT_T(offset) (*EX_TMP_VAR(execute_data, offset))` 重写为 `ptaint_get_zval_ptr_tmp`；
  - `IS_VAR`：取 `PTAINT_T(var).var.ptr`（原文指出直接 `opline->var.ptr` 可能拿不到，参考 tmp 的实现）；
  - `IS_CV`：`EX_CV_NUM(EG(current_execute_data), var)` 取槽，槽为空时按 `CV_DEF_OF(var)` 在 `EG(active_symbol_table)` 做 `zend_hash_quick_find`（`ptaint_get_zval_ptr_cv` / `ptaint_get_zval_cv_lookup` 复刻 `_get_zval_ptr_cv`）。
- **钩 include/eval**：`hook_include_or_eval(ZEND_OPCODE_HANDLER_ARGS)` 取 `execute_data->opline`，按 `PTAINT_OP1_TYPE(opline)` 分支拿到 `op1`；若 `op1 && Z_TYPE_P(op1) == IS_STRING && PHP_TAINT_POSSIBLE(op1)`，用 `opline->extended_value == ZEND_EVAL` 区分 eval 与 include/require 并 `zend_error(E_WARNING, ...)`；返回 `ZEND_USER_OPCODE_DISPATCH` 让原 handler 继续执行。
- **覆写内置函数 handler**：`zend_hash_find(CG(function_table), name, len, (void**)&func)` 找到 `zend_function`，把 `func->internal_function.handler` 原值存入全局结构体 `ptaint_origin_funcs`（保存 `strval`/`sprintf`/`vsprintf`/`explode`/`implode`/`trim`/`rtrim`/`ltrim`/`strstr`/`str_pad`/`str_replace`/`substr`/`strtolower`/`strtoupper` 等原 handler），再替换成自定义包装（`ptaint_override_func`）。gdb 可见 `handler` 从 `zif_strtoupper` 变为 `zif_ptaint_strtoupper`。
- **包装函数做传播**：如 `ptaint_strtoupper` 用 `zend_parse_parameters(ZEND_NUM_ARGS(), "z", &str)` 取参数并记录参数是否带标记；用保存的原 handler `PTAINT_O_FUNC(strtoupper)(INTERNAL_FUNCTION_PARAM_PASSTHRU)` 真正执行原函数；若原参数带标记且 `return_value` 是非空字符串，则 `erealloc` 追加 `PHP_TAINT_MAGIC_LENGTH` 字节并用 `PHP_TAINT_MARK(return_value, ...)` 重新打标记。
- **为什么成立**：PHP 5 把 opcode 分发给 handler，用户 opcode handler 可在前后介入（`ZEND_USER_OPCODE_DISPATCH` 继续原流程）；内置函数统一经 `CG(function_table)` 的 `zend_internal_function.handler` 指针调用，改指针即可透明替换、保存原指针即可链式回调。

## 触发条件

- PHP 5.x 环境（文章用 PHP 5 Zend API：`TSRMLS_*`、`zend_uint`、`zend_op` 字段布局；PHP 7+ 的 `zend_execute_data`/`zval`/`zend_string` 已变化，需重写）。
- 可编译安装自定义 PHP 扩展（`phpize`/`ext_skel` 流程）。
- 需求：对 `eval`/`include` 等 sink 与 `base64_decode`/`strtolower` 等传播函数做运行时污点检测/告警。

## 利用步骤

1. 在扩展里注册用户 opcode handler（ZEND_USER_OPCODE 机制），把 include/eval 的 opcode 指向 `hook_include_or_eval`；返回 `ZEND_USER_OPCODE_DISPATCH` 保持原执行。
2. 实现按 op1_type 取 zval 的 4 个辅助函数（tmp/var/cv/const）。
3. 在 MINIT/RINIT 遍历要 hook 的内置函数：`zend_hash_find(CG(function_table), ...)` 找到 `zend_internal_function.handler`，stash 原指针到 `ptaint_origin_funcs`，替换为新 handler。
4. 包装 handler：`zend_parse_parameters` → 判断/记录入参污点 → 调 stashed 原 handler（`INTERNAL_FUNCTION_PARAM_PASSTHRU`）→ 按需给返回值扩内存并重新打标记。
5. 验证：gdb 断在 `hook_include_or_eval`，`p *op1` 可见 `str.val="system('whoami');"`、`len=17`，`p opline->extended_value` 为 1（`ZEND_EVAL`）；`print func->internal_function` 可见 handler 已被换成 `zif_ptaint_strtoupper`。

## PoC

无攻击 PoC；关键代码形态（原文 PHP 5 扩展 `ptaint.c`）：

```c
#define PTAINT_T(offset) (*EX_TMP_VAR(execute_data, offset))

static zval *ptaint_get_zval_ptr_tmp(zend_uint var, const zend_execute_data *execute_data,
                                     zend_free_op *should_free TSRMLS_DC)
{ return should_free->var = &PTAINT_T(var).tmp_var; }

static int hook_include_or_eval(ZEND_OPCODE_HANDLER_ARGS)
{
    zend_op *opline = execute_data->opline;
    zval *op1 = NULL; zend_free_op free_op1;
    switch (PTAINT_OP1_TYPE(opline)) {
    case IS_TMP_VAR:
        op1 = ptaint_get_zval_ptr_tmp(PTAINT_OP1_GET_VAR(opline), execute_data, &free_op1 TSRMLS_CC);
        break;
    case IS_VAR:
        op1 = ptaint_get_zval_ptr_var(PTAINT_OP1_GET_VAR(opline), execute_data, &free_op1 TSRMLS_CC);
        break;
    case IS_CONST:
        op1 = PTAINT_OP1_GET_ZV(opline);
        break;
    case IS_CV:
        op1 = ptaint_get_zval_ptr_cv(PTAINT_OP1_GET_VAR(opline), 0);
        break;
    }
    if (op1 && Z_TYPE_P(op1) == IS_STRING && PHP_TAINT_POSSIBLE(op1)) {
        if (opline->extended_value == ZEND_EVAL)
            zend_error(E_WARNING, "(eval): Variables are not safely processed into the function");
        else
            zend_error(E_WARNING, "(include or require): Variables are not safely processed into the function");
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static void ptaint_override_func(char *name, uint len, php_func handler, php_func *stash TSRMLS_DC)
{
    zend_function *func;
    if (zend_hash_find(CG(function_table), name, len, (void **)&func) == SUCCESS) {
        if (stash) *stash = func->internal_function.handler;
        func->internal_function.handler = handler;
    }
}

PHP_FUNCTION(ptaint_strtoupper)
{
    zval *str; int tainted = 0;
    if (zend_parse_parameters(ZEND_NUM_ARGS() TSRMLS_CC, "z", &str) == FAILURE) return;
    if (IS_STRING == Z_TYPE_P(str) && PHP_TAINT_POSSIBLE(str)) tainted = 1;
    PTAINT_O_FUNC(strtoupper)(INTERNAL_FUNCTION_PARAM_PASSTHRU);
    if (tainted && IS_STRING == Z_TYPE_P(return_value) && Z_STRLEN_P(return_value)) {
        Z_STRVAL_P(return_value) = erealloc(Z_STRVAL_P(return_value),
            Z_STRLEN_P(return_value) + 1 + PHP_TAINT_MAGIC_LENGTH);
        PHP_TAINT_MARK(return_value, PHP_TAINT_MAGIC_POSSIBLE);
    }
}
```

## 变体与关联

- 同类污点分析工具卡：[[code-analysis-sast-rips-source-sink-taint-scan]]（PHP 静态 source/sink 规则）、[[code-analysis-sast-php-ast-magic-method-callgraph-taint-ctf]]、[[code-analysis-dynamic-tracing-iast-taint-hash-collision-false-positive-triage]]（IAST 误报）。
- 变体：同类 hook 思路源自 PHP `taint` 扩展；PHP 7+ 需适配新 `zend_execute_data`/`zend_string` 结构（或改用 Zend extension/observer）；也可只做 sink 告警（RASP）不做传播。
- 边界：粗粒度“有标记即告警”会有误报/漏报；结构化传播（多参数函数如 str_replace、sprintf）需单独处理参数污点合并。

## 检测与防御

- 本卡是检测技术（IAST/RASP 类）实现，不是攻击手法：可用作运行时告警 `eval`/`include`/`system` 等 sink 收到未净化用户输入的监控器。
- 工程注意：hook 在每次 opcode/函数调用做判断，注意性能开销；stash 原 handler 必须按原签名回调并保持返回值类型；升级 PHP 版本需重写 Zend 结构适配。
