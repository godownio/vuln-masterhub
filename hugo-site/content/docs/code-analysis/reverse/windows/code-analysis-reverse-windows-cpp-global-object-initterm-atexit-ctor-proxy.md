---
id: code-analysis-reverse-windows-cpp-global-object-initterm-atexit-ctor-proxy
title: C++ 全局/静态对象构造定位（MSVC）：main 前 _initterm_0 调 dynamic initializer，构造代理内 eh_vector_constructor_iterator_ 并在 atexit 注册析构代理
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cpp-global-object-initterm-atexit-ctor-dtor-proxy
tags:
- reverse
- cpp
- msvc
- initterm
- atexit
- global-object
- constructor
- destructor
- ida
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:27:44+08:00'
  notes: 已对照原文核对：图06 的 _initterm_e_0(&__xi_a,&__xi_z)/_initterm_0(&__xc_a,&__xc_z) 状态机、图07 dynamic_initializer_for__ts__ 中 eh_vector_constructor_iterator_(&ts,8,10,t::t) 与 return atexit(dynamic_atexit_destructor_for__ts__)、图08 eh_vector_destructor_iterator_(...,t::_t) 均一致；VS2019 x64 release 为原文示例环境，未 set-versions。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cpp-global-object-initterm-atexit-ctor-proxy/
draft: false
kb_aliases:
- 全局对象构造函数定位
- MSVC 全局对象构造代理
- initterm_0 全局初始化
- atexit 找构造函数
- eh_vector_constructor_iterator_
- dynamic_initializer_for
---

## 一句话结论

MSVC 编译的程序里，C++ 全局/静态对象在 `main` 之前由 CRT 的 `_initterm_0` 遍历初始化表（`__xc_a`~`__xc_z`）调用各 `dynamic_initializer_for_*` 构造代理函数完成；代理函数用 `eh_vector_constructor_iterator_(&对象数组, 元素大小, 数量, 构造函数)` 逐个构造对象并 `atexit(dynamic_atexit_destructor_for_* )` 注册析构代理。逆向时只要在 `atexit`（或 `_initterm_0`）下断点，断在注册/调用处就能在附近拿到全局对象的构造函数指针、析构函数指针（如 `t::t()`/`t::~t()`）及对象数组数量。

## 原理

- **启动顺序**：CRT 启动代码（`__scrt_current_native_startup_state` 状态机）先 `_initterm_e_0(&__xi_a, &__xi_z)`，再 `_initterm_0(&__xc_a, &__xc_z)` 遍历函数指针表；`_initterm` 的实现是 `while (pfbegin < pfend) { if (*pfbegin != NULL) { (**pfbegin)(); ++pfbegin; } }`，对每个非空表项调用其函数。
- **构造代理函数**：编译器为全局/静态对象数组生成 `dynamic_initializer_for__ts__()` 之类的代理，由 `_initterm` 表项指向它；代理调用 `eh_vector_constructor_iterator_((__int64)&ts, 8i64, 10i64, (void (__cdecl *)(...))t::t)`——参数依次为对象数组地址、元素大小（8）、元素数量（10）、元素构造函数指针；随后 `return atexit(dynamic_atexit_destructor_for__ts__)` 把析构代理登记到 `atexit`。
- **析构代理**：`dynamic_atexit_destructor_for__ts__()` 内调用 `eh_vector_destructor_iterator_((__int64)&ts, 8i64, 10i64, ... t::~t )`，最后一个参数即析构函数 `t::_t`。
- **为什么 `atexit` 是好断点**：全局对象构造代理一定要注册析构（否则退出时无法析构），因此 `atexit` 调用点的调用者就是该对象的构造代理；看调用者（`dynamic_initializer_for_xxx`）或单步回调用处即可看到 `eh_vector_constructor_iterator_` 的构造函数指针与数组大小，也不必先翻 CRT 初始化表。
- **与 initterm 静态初始化表的区别**：`__xc_a..__xc_z` 表项是 C++ dynamic initializer（带构造代理），`__xi_a..__xi_z` 是 C 风格初始化器（`_initterm_e` 返回错误码中止启动）。

## 触发条件

- MSVC 编译（示例为 VS2019 x64 release），程序含全局或静态类对象（有构造函数/析构函数），CRT 走 `initterm` 启动流程。
- 需要定位这些对象的构造/析构函数（如分析 main 前执行的逻辑、注册行为、或加壳/恶意代码藏在全局对象构造里的情况）。
- 有调试器/IDA，可对 `atexit`、`_initterm_0` 等下断点（符号可能存在或需按特征识别）。

## 利用步骤

1. 在 IDA 中定位 CRT 启动代码里的 `_initterm_0(&__xc_a, &__xc_z)`（或字符串/特征搜索 `initterm`）；表内每项都是一个 dynamic initializer 指针。
2. 或更直接：对 `atexit` 下断点并运行到 main 前；命中的调用栈上一层即 `dynamic_initializer_for_xxx` 构造代理。
3. 在该代理中看 `eh_vector_constructor_iterator_(&arr, elem_size, count, ctor)` 参数：`count` 是对象数组个数（示例 10）、最后参数是构造函数 `t::t()`。
4. 看代理随后 `atexit(...)` 注册的函数 `dynamic_atexit_destructor_for_xxx`；进入它可见 `eh_vector_destructor_iterator_(..., t::~t)`，即析构函数。
5. 之后即可从构造函数出发分析全局对象初始化时做了什么（例如是否在 main 前建立网络/注册回调/初始化全局状态）。

## PoC

```c
// 原文示例：全局对象数组 t ts[10];（VS2019 x64 release）
// 启动代码：_initterm_e_0(&__xi_a,&__xi_z);  _initterm_0(&__xc_a,&__xc_z);

int dynamic_initializer_for__ts__() {
  eh_vector_constructor_iterator_(
      (__int64)&ts, 8i64, 10i64,
      (void (__cdecl *)(__int64, void (__fastcall __noreturn *)(...)))t::t);
  return atexit(dynamic_atexit_destructor_for__ts__);
}

void __cdecl dynamic_atexit_destructor_for__ts__() {
  eh_vector_destructor_iterator_(
      (__int64)&ts, 8i64, 10i64,
      (void (__cdecl *)(__int64, void (__fastcall __noreturn *)(...)))t::~t);
}
```

```text
# 调试定位
b atexit            # 命中后看调用者 dynamic_initializer_for_xxx
# 调用者内参数: &ts, 8, 10, t::t   -> 构造函数 t::t() 与数组大小 10
# 再 x  registered fn: dynamic_atexit_destructor_for_xxx -> eh_vector_destructor_iterator_(..., t::~t)
```

## 变体与关联

- 既有的 `_initterm` 静态初始化表被恶意代码利用（main 前 TCP 拉 shellcode）的案例：[[code-analysis-reverse-windows-initterm-static-initializer-tcp-shellcode-loader]]。
- GCC/Clang/Itanium ABI 对应机制不是 `initterm` 而是 `.init_array` 与 `__static_initialization_and_destruction_0`/`_GLOBAL__sub_I_*`；同样可用构造/析构里的 vptr 赋值定位（见 C++ 类识别卡）。
- 关联：C++ 类 this/vptr/构造析构识别卡；虚继承布局卡（同文所述）。
- 边界：对象经 `new` 在运行期动态创建的没有全局构造代理；被优化/内联或 CRT 静态链接变体符号名不同，需要按调用模式识别。

## 检测与防御

- 分析侧：把 `initterm` 表与 `atexit` 注册项全部枚举，可快速发现 main 之前隐藏的初始化逻辑（安全评估/恶意样本分析）。
- 防御/对抗（针对恶意利用）：审查 main 前执行路径、监控 `_initterm`/`atexit` 阶段的异常网络/文件行为；加固时避免把敏感初始化放进全局对象构造；开启 CFG 等。
