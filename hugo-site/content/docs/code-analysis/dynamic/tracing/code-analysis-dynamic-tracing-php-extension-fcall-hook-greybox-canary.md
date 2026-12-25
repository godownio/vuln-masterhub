---
id: code-analysis-dynamic-tracing-php-extension-fcall-hook-greybox-canary
title: PHP 灰盒扫描 FCALL Hook：扩展用 zend_set_user_opcode_handler 挂 ZEND_DO_FCALL/DO_FCALL_BY_NAME，从 EG(argument_stack) 按 extended_value 取全部实参，Fuzz 注入的特殊字符/内网 URL canary 原样抵达危险函数即判 SQLi/SSRF
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: php-extension-fcall-hook-argument-stack-greybox-canary
tags:
- php
- extension
- hook
- zend
- opcode
- greybox
- iast
- dynamic-analysis
- tracing
- canary
- sqli
- ssrf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:06:34+08:00'
  notes: 已对照原文核对：zend_set_user_opcode_handler 挂 ZEND_DO_FCALL/DO_FCALL_BY_NAME、EG(current_execute_data)->function_state.function 取函数、EG(argument_stack)->top 与 opline->extended_value 取参（arg1/2/3 偏移）、ZEND_ECHO/PRINT/EXIT/INCLUDE_OR_EVAL 单独 hook 与 IS_TMP_VAR/VAR/CV/CONST 取值、三类 Fuzz 判定规则、Agent+.so IPC 与 opcode/定向 hook 两档开销（<10%、3%以内、1%以内）均与原文一致；PHP 5.4 仅为举例非受影响版本，未设 versions。
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-php-extension-fcall-hook-greybox-canary/
draft: false
kb_aliases:
- PHP 灰盒扫描
- zend_set_user_opcode_handler DO_FCALL
- ZEND_DO_FCALL_BY_NAME 取参
- argument_stack 取函数参数
- 运行时 HOOK 危险函数入参
- canary 特殊字符 判定 SQL 注入
- 内网 URL 特征串 判定 SSRF
- Hook 加 Fuzz 漏洞判定
- 灰盒扫描 Agent + so 上报
---

## 一句话结论

灰盒扫描器在 PHP 扩展里用 `zend_set_user_opcode_handler` 把 `ZEND_DO_FCALL` / `ZEND_DO_FCALL_BY_NAME` 换成自定义 handler，在每次内置函数调用时从 `EG(argument_stack)` 栈顶按 `opline->extended_value`（实参个数）取出全部 `zval*` 实参；Fuzz 层先经 HTTP 把 canary 注入各输入点（SQL 闭合特殊字符、内网 URL 等），HOOK 层发现 canary 原样出现在危险函数参数中（未转义/未变形）即判定 SQLi / SSRF，复杂场景（如上传 webshell）用插件规则补充。

## 原理

- **灰盒 = 运行时 HOOK + 黑盒 Fuzz 脏数据**：传统黑盒要构造 payload 再从响应反推，布尔盲注一条 URL 可能要发上千个请求、还受网络延迟影响；灰盒只把 Fuzz 数据当「标记」——在 Web 应用运行时直接看危险函数实际收到的参数里有没有原样带着这个标记，标记原样抵达 sink 就说明路上没有任何有效净化，直接判洞。
- **为什么 HOOK DO_FCALL**：PHP 内置函数（mysql_query、system、curl 等）的调用在 Zend 内核里走 `ZEND_DO_FCALL`（函数名编译期确定）和 `ZEND_DO_FCALL_BY_NAME`（`$fn()` 动态函数名调用）两个 opcode；只 HOOK 这两个 opcode 就能在全部内置函数调用处拿到函数名和实参。
  - 注册：`zend_set_user_opcode_handler(ZEND_DO_FCALL, hook_fcall_handler);`，`ZEND_DO_FCALL_BY_NAME` 同样注册；自定义 handler 完成操作后把 opcode 处理交回默认 handler。
  - 取函数名：PHP 5.4 下从 `EG(current_execute_data)->function_state.function` 取原有函数，函数调用与类方法调用分别执行 HOOK 操作，完成后恢复 `function_state.function`。
  - 取实参：实参放在 Zend 虚拟机栈里，栈顶 `void** p = EG(argument_stack)->top;`，参数个数 `int arg_count = opline->extended_value;`，然后 `zval *arg1 = *((zval**)(p - arg_count));`、`zval *arg2 = *((zval**)(p - (arg_count - 1)));`、`zval *arg3 = *((zval**)(p - (arg_count - 2)));`（原文配图：vm_stack 自上而下 Zval\* arg3 / Zval\* arg2 / Zval\* arg1，`void** p` 指针指向栈顶）。
- **非函数式结构单独 hook opcode**：echo、print、exit、include/eval 不走 FCALL，而是 `ZEND_ECHO` / `ZEND_PRINT` / `ZEND_EXIT` / `ZEND_INCLUDE_OR_EVAL` opcode，要逐个 `zend_set_user_opcode_handler`。这些 opcode 的 handler 按操作数类型分派（如 `ZEND_ECHO_SPEC_CONST_HANDLER` / `_SPEC_TMP_HANDLER` / `_SPEC_VAR_HANDLER` / `_SPEC_CV_HANDLER`），取值方式：IS_TMP_VAR 用 `_get_zval_ptr_tmp`；IS_VAR 从 `opline->var.ptr` 取；IS_CV 参考 handler 从 `EG(active_symbol_table)` 找；IS_CONST 直接 `opline->op1.zv`。
- **Fuzz 规则（判定层）三种设计**：
  - 特殊字符 canary：SQL 注入需要引号/括号/分号等闭合，过滤程序会净化或转义这些字符；扫描时把这类串（原文例子 `;).,\"(\"(;'`）发进各参数，HOOK 层在 `mysql_query` 等函数参数里看到它原样存在就初步判 SQL 注入。
  - 特征字符串 canary：SSRF 检测发一个内网 URL，网络请求类函数（curl 等）的参数里原封不动出现该 URL，说明没有有效校验，判 SSRF。
  - 复杂逻辑插件：文件上传 webshell 等单靠特征串判不了，需要额外的程序执行信息 → 做成类似「扫描插件 PoC」的形式。
- **部署形态**：HOOK 层（变更要重启 fastcgi/PHP-FPM）与判定逻辑分离，用常驻 Agent + 注入的 .so 经 IPC 传数据（不建议有锁通讯）。测试环境用 HOOK opcode 方式，放行不感兴趣的流量/函数后性能损耗可压到 10% 以下；线上用定制 HOOK 特定函数的方式（原文在 WordPress 上实测：每页请求 20 次函数拦截推送时 PHP 端耗时影响 3% 以内，无推送时 1% 以内）。
- **边界**：Fuzz 依赖 URL 输入源质量，覆盖不到的代码片段会漏（动态分析不如静态全面）；每次危险函数调用都要判一次，性能损耗大。

## 触发条件

- PHP 5.x（原文以 5.4 为例：`struct _zend_op`、`EG(argument_stack)`、`function_state` 字段布局；PHP 7+ 结构变化需重写）。
- 能编译安装自定义 PHP 扩展（phpize），并装到待测 Web 应用的 PHP-FPM 里。
- 扫描器能向目标发 HTTP 请求注入 canary（黑盒 Fuzz 层）。

## 利用步骤

1. 写 PHP 扩展，MINIT 里对 `ZEND_DO_FCALL`、`ZEND_DO_FCALL_BY_NAME` 注册自定义 handler，另对 `ZEND_ECHO`/`ZEND_PRINT`/`ZEND_EXIT`/`ZEND_INCLUDE_OR_EVAL` 注册对应 handler。
2. handler 里从 `EG(current_execute_data)->function_state.function` 取函数名/类方法，按函数白名单决定是否判定；从 `EG(argument_stack)->top` 和 `opline->extended_value` 取出全部实参 zval；判定完恢复 `function_state.function`，交回原 handler。
3. 判定：检查实参字符串里是否含本轮 Fuzz 注入的 canary（特殊字符串 / 内网 URL），命中就记录函数名、参数、文件路径、行号和调用过程（原文效果图字段：请求方式、漏洞函数 mysqli->query、参数、文件路径/行号、函数调用过程）。
4. Fuzz 层往 URL 参数、POST 体等输入点注入 canary 后发包；测试环境用 opcode 级 hook，线上按业务换只 hook 关键函数的低开销版本。
5. 命中的场景经 Agent + .so IPC 汇总到报警平台。

## PoC

原文给出的代码形态（PHP 5.4 扩展）：

```c
zend_set_user_opcode_handler(ZEND_ECHO, hook_echo_handler);

void** p = EG(argument_stack)->top;
int arg_count = opline->extended_value;
zval *arg1 = *((zval**)(p - arg_count));          // 参数1
zval *arg2 = *((zval**)(p - (arg_count - 1)));    // 参数2
zval *arg3 = *((zval**)(p - (arg_count - 2)));    // 参数3
```

Zend 内核源码里按类型取操作数的参考写法（`IS_TMP_VAR` 对应 handler，原文用来对照如何拿到 TMP 类型操作数）：

```c
static int ZEND_FASTCALL ZEND_ECHO_SPEC_TMP_HANDLER(ZEND_OPCODE_HANDLER_ARGS)
{
    USE_OPLINE
    zend_free_op free_op1;
    zval *z;
    SAVE_OPLINE();
    z = _get_zval_ptr_tmp(opline->op1.var, EX_Ts(), &free_op1 TSRMLS_CC);
    if (IS_TMP_VAR == IS_TMP_VAR && Z_TYPE_P(z) == IS_OBJECT) {
        INIT_PZVAL(z);
    }
    zend_print_variable(z);
    zval_dtor(free_op1.var);
    CHECK_EXCEPTION();
    ZEND_VM_NEXT_OPCODE();
}
```

（原文给的是 hook 代码片段与架构/流程配图，未给出完整扫描器源码；上面第二段是 Zend 内核 handler 原文，不是 hook 实现。）

## 变体与关联

- 同文的另一种 HOOK 方式（function_table 改名替换 PHP_FUNCTION，逐个函数低开销 hook）见 [[code-analysis-dynamic-tracing-php-extension-function-table-rename-hook]]。
- 只钩 include/eval 并做污点传播的同族扩展实现见 [[code-analysis-sast-php-extension-opcode-hook-taint-propagation]]；Python 版函数入参 hook 日志见 [[code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log]]；IAST 误报分析见 [[code-analysis-dynamic-tracing-iast-taint-hash-collision-false-positive-triage]]。
- 变体：PHP 7+ 需改用新 `zend_execute_data`/zend_observer 适配；canary 规则也可换成时间/回显等其他判定。原文自述上线后准确率 99% 以上、基本零误报（原文自述数据，未独立复现）。

## 检测与防御

- 本卡是检测/分析工具实现（灰盒 IAST 思路），不是攻击手法。
- 从防御视角看，问题实质仍是「请求参数未经净化原样进入危险 sink」：SQL 用参数化查询、SSRF 做目标地址白名单/禁内网、命令执行避免拼接。
- 工程注意：opcode 级 hook 开销大要过滤无关流量/函数；判定逻辑变化不要连带重启 HOOK 层；线上用定向函数 hook 控制开销。
