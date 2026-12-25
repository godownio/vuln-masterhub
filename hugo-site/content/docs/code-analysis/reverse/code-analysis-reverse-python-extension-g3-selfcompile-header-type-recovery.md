---
id: code-analysis-reverse-python-extension-g3-selfcompile-header-type-recovery
title: 逆向 Python C 扩展的类型恢复：CFLAGS=-g3 自编译 CPython 源码，IDA 导出 C header 后导入目标 so 还原 PyObject 结构体
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: python-extension-g3-selfcompile-ida-header-type-recovery
tags:
- reverse
- python
- cpython
- ida
- type-recovery
- python-extension
- header
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1379
  verified_at: '2026-12-18T20:46:14+08:00'
  notes: 已对照原文全文核对（原文无图，未在本机复跑）：CFLAGS=-g3 自编译 CPython 源码、IDA Produce file -> Create C header 导出头文件并在目标 so 导入以恢复 PyObject/PyTypeObject 类型、从 PyInit_* 定位入口均与原文一致；属逆向通用手法卡，severity=info。
url: /docs/code-analysis/reverse/code-analysis-reverse-python-extension-g3-selfcompile-header-type-recovery/
draft: false
kb_aliases:
- CPython -g3 编译
- IDA create C header
- Python 扩展类型恢复
- PyTypeObject 结构体导入
- Python C 扩展逆向
- 自编译带调试信息 python
---

## 一句话结论

逆向 Python C 扩展（`*.cpython-36m-*.so` 之类）时大量参数是 `PyObject*`/`PyTypeObject` 等结构体；直接用 `./configure CFLAGS=-g3 && make` 自编译同版本 CPython 源码（-g3 才会带类型信息），用 IDA 打开那个带 DWARF 的二进制 `File → Produce file → Create C header` 导出头文件，再在分析目标 so 的 IDA 里导入该 header，就能恢复 `PyObject` 系列结构体类型，让反汇编/反编译可读。

## 原理

- **为什么需要类型**：CPython C 扩展的函数原型以 `PyObject*`、`PyTypeObject*`、`PyModuleDef` 等为主；IDA 默认把它们当 `__int64`，看不到 `ob_refcnt`/`ob_type`/`tp_methods` 等字段，无法判断某个指针是不是 PyTypeObject 或某个槽位是什么。
- **为什么自编译能拿到类型**：正常 release 编译没有 DWARF 类型信息；`./configure CFLAGS=-g3`（-g3 含宏与类型）编译出的 `python` 可执行/共享库带完整 DWARF，IDA 加载后 `Produce file → Create C header` 会把带类型的结构体定义导出为 C header。
- **怎么用**：在目标扩展 so 的 IDA 数据库里导入该 header（Local Types 或 `File → Load file → Parse C header file`），再把函数的参数/局部变量类型按签名改成 `PyObject*` 等即可。
- **入口定位**：扩展模块保留符号（`PyInit_<模块名>`、`PyModule_Create2`、`PyType_Ready`、`tp_methods` 表等），从 `PyInit_*` 入手找到模块定义与类型对象、方法表。
- **为什么有效**：Python 官方源码版本与目标扩展编译时用的 CPython 头文件一致（如 python3.6），结构体布局相同，导入 header 后所有偏移自动正确。

## 触发条件

- 有目标扩展 so；知道（或能推断）其编译所用的 CPython 版本/架构。
- 有对应版本 CPython 源码与构建环境，能编译带 `-g3` 调试信息的同架构 python。
- 使用 IDA（带 DWARF/头文件解析能力）。

## 利用步骤

1. 确认目标扩展的文件名/版本（如 `ext.cpython-36m-x86_64-linux-gnu.so` → CPython 3.6 x86_64）。
2. 下载对应 CPython 源码：`./configure CFLAGS=-g3 && make -j4`（或 `--with-pydebug` 视情况）。
3. IDA 打开编译出的 python，执行 `File → Produce file → Create C header`，导出包含 `PyObject`/`PyTypeObject`/`PyModuleDef` 等定义的 `.h`。
4. 用 IDA 打开目标 so，导入该 header（Local Types 或 Parse C header file）。
5. 从导出符号 `PyInit_*` 找到模块定义 `PyModuleDef`、`PyTypeObject` 与方法表，把 `PyType_Ready`/`PyModule_Create2`/`PyObject_*` 等调用参数的类型改对，再按 python 源码核对语义。
6. 对用到自定义结构体（如对象包装、slots 数组）的字段按布局展开阅读。

## PoC

无漏洞 PoC（逆向流程）：

```text
# 1) 自编译带类型信息的 CPython
./configure CFLAGS=-g3
make -j4

# 2) IDA 打开 python 可执行文件
File -> Produce file -> Create C header...   # 导出 PyObject/PyTypeObject 等定义

# 3) IDA 打开目标扩展 so，导入该 header（Local Types / Parse C header file）
# 4) 从 PyInit_xxx 入口开始，把参数类型改成 PyObject* / PyTypeObject*
```

## 变体与关联

- 同思路：编译任何开源库（如 OpenSSL、内核）带 `-g3` 取头文件类型，用于逆向导出的静态库/驱动；参见 [[tools-ida-kernel-source-struct-import-decompiler-cleanup]]（内核源码结构体导入 Local Types）。
- 与其他 Python 扩展逆向卡配合：[[code-analysis-reverse-cython-pyd-pyobject-layout-dq]]（按 dq 展开 PyObject 布局）、[[code-analysis-reverse-cython-pyd-bindiff-symbol-transfer]]（自编译同版本带符号对照模块）。
- 变体：也可用 gdb `ptype`、`pahole` 对带 debug info 的 python 读结构体定义。

## 检测与防御

- 该卡为逆向分析手法，防御视角：发布扩展前 strip 符号/去掉 `PyInit_` 以外的信息只能提高门槛；真正防护是把逻辑放到服务端并限制访问。
