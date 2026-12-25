---
id: code-analysis-reverse-cython-pyd-literal-type-container-construction
title: Cython pyd 字面量与容器构造识别：int/float/大整数/字符串/bool 的装箱 API 与 PyList_New/PyTuple_Pack/PyDict_SetItem 还原
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: cython-pyd-literal-container-identification
tags:
- reverse
- python
- cython
- pyd
- ida
- literals
- containers
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:09:57+08:00'
  notes: 已对照原文全文及截图核对，装箱API/xmm0浮点/大整数字符串/PyList_New/PyTuple_Pack/PyDict_SetItem与截图一致，无比赛名
url: /docs/code-analysis/reverse/code-analysis-reverse-cython-pyd-literal-type-container-construction/
draft: false
kb_aliases:
- Cython 变量类型识别
- PyFloat_FromDouble xmm0 还原
- PyLong_FromString 长整数
- __pyx_n_s_ 字符串表
- PyList_New 列表初始化
---

## 一句话结论

Cython 按 Python 字面量的动态类型选择不同装箱方式，同一函数内不同类型的变量在 C 层声明也不同：小整数走 `PyLong_FromLong`、浮点走 `PyFloat_FromDouble`（值在 `xmm0`，IDA 常显示无参，需从 `movsd` 源地址读 IEEE-754 位型）、超长整数走 `PyLong_FromString("0x..."/"-...")`、字符串走 `__pyx_n_s_*` 字符串表槽、布尔走 `Py_TrueStruct`/`Py_FalseStruct` 或 1/0，列表 `PyList_New(n)` + 逐项赋值、元组 `PyTuple_Pack(n, ...)`、字典 `PyDict_New`/`__Pyx_PyDict_NewPresized(n)` + `PyDict_SetItem`；识别这套映射即可还原函数里的全部字面量与容器结构。

## 原理

- **类型决定声明与装箱 API**：`tmp=19` 生成 `long __pyx_v_tmp` 与 `PyLong_FromLong(19)`；`tmp1=21.3` 生成 `double __pyx_v_tmp1` 与 `PyFloat_FromDouble`；超过 long long 的整数与字符串、列表、元组、字典都声明为 `PyObject*`；布尔声明为 `int`。这是 Cython 对"常量能内联到什么 C 类型"的静态推断。
- **浮点参数藏在 xmm0**：`PyFloat_FromDouble` 的实参通过浮点调用约定寄存器 `xmm0` 传入，IDA 的 x64 参数识别只认通用寄存器，故反编译里显示 `PyFloat_FromDouble()` 无参；看汇编 `movsd xmm0, cs:qword_XXX` 后跟 `call PyFloat_FromDouble`，再到 `qword_XXX` 读 8 字节位型（如 `40 35 4C CC CC CC CC CD` = `0x40354CCCCCCCCCCD` = 21.3），用 IEEE-754 双精度换算还原。
- **超长整数以字符串形式驻留**：`tmp2 = 437593...895` 这类大数在 C 里是 `__pyx_int_0x1493...` 全局对象，初始化时 `PyLong_FromString("0x149357046d142e1e6e1948884dc976fdf", 0, 0)`（十六进制）或 `PyLong_FromString("-43759...895", 0, 0)`（十进制负数），即数值以字符串常量保存在二进制中，IDA 可直接读出。
- **字符串是模块级槽**：C 源码里 `static const char __pyx_k_tmp1[] = "tmp1"` 与 `__pyx_string_tab` 表（`{&__pyx_n_s_tmp1, __pyx_k_tmp1, sizeof(...), ...}`），初始化函数把每个字符串 interning 后写入模块状态槽数组；IDA 中赋值表现为 `__pyx_n_s_*`/`off_XXX + k` 的槽引用，字符串还原直接读 `__pyx_k_*` 数据或槽初始化处。
- **bool**：`True`/`False` 在容器初始化里表现为 `Py_TrueStruct`/`Py_FalseStruct` 地址；单独赋值时可能简化为 `1`/`0` 写进 `int` 变量。
- **容器构造**：列表 `PyList_New(n)` 后按索引逐项写入（`__Pyx_PyList_SET_ITEM` 或 `v[i] = slot`），元素多来自 `__Pyx_InitConstants` 预初始化并存入模块状态槽数组的 `off_XXX` 块；元组用 `PyTuple_Pack(n, item...)` 一次性构造；字典 `PyDict_New`/`__Pyx_PyDict_NewPresized(n)` 后对每个键值调 `PyDict_SetItem(d, key, value)`（原文示例键值同槽 `{"key":"key","value":"value"}`）。
- **初始化与使用分离**：常量对象在 `__Pyx_InitConstants` 中集中创建并写入模块状态数组（`off_1800095B8[k]`），业务函数只按槽下标取用；因此"字面量真实值"要到初始化函数里读（与常量槽回溯卡一致）。

## 触发条件

- 已定位 pyd 实现体或初始化函数，出现 `PyLong_FromLong`、`PyFloat_FromDouble`、`PyLong_FromString`、`PyList_New`、`PyTuple_Pack`、`PyDict_SetItem` 等构造调用。
- 需要还原函数中的字面量值或容器内容（校验表、字典配置、列表常量等）。
- 目标保留可读的字符串表/外部 API 名；未对常量做加密。

## 利用步骤

1. 先看变量声明（C 源码）或装箱调用（IDA）确定类型：`long/double/int` 是内联 C 类型，`PyObject*` 走对象装箱。
2. 小整数：`PyLong_FromLong(N)` 读实参即可，注意负数常以补码形式出现（如 `PyLong_FromLong(0xFFFFFFBD)` = -67）。
3. 浮点：找 `movsd xmm0, qword_XXX` 的源地址，读 8 字节按 IEEE-754 double 换算；遇到 `PyFloat_FromDouble()` 无参不要当作无值。
4. 大整数：读 `PyLong_FromString` 的字符串实参与进制（`0x` 前缀或第二参非 0），负数同理。
5. 字符串：读 `__pyx_k_*` 数据或字符串表条目（`__pyx_string_tab`），按槽号对应到使用点。
6. 容器：`PyList_New(n)` 确认长度，再按元素写入顺序/下标还原列表；`PyTuple_Pack(n, ...)` 按实参顺序还原元组；`PyDict_SetItem` 成对读键值还原字典；元素为槽引用时回到初始化函数取值。
7. 用还原出的字面量重写等价 Python，与函数逻辑对照（必要时差分验证）。

## PoC

浮点位型还原（原文 qword_180006E28 处 `DQ 40354CCCCCCCCCCDh` 对应 21.3）：

```python
import struct
print(struct.unpack('<d', bytes.fromhex('cdcccccccc4c3540')))  # (21.3,)
# 小端存储：DQ 40354CCCCCCCCCCD 的字节序列为 cd cc cc cc cc 4c 35 40
```

其它形态对照（示意）：

```text
PyLong_FromLong(19)                          -> 19
PyLong_FromLong(0xFFFFFFBD)                  -> -67
PyLong_FromString("0x149357046d142e1e6e1948884dc976fdf",0,0) -> 大整数常量
PyTuple_Pack(3, off[32], off[33], off[36])   -> (v32, v33, v36)
PyDict_SetItem(d, slot_key, slot_key)        -> {"key": "key"}（键值同槽）
```

## 变体与关联

- 变体：浮点也可能出现在容器初始化里（列表元素），同样经 `PyFloat_FromDouble(xmm0)` 构造，需回到初始化函数逐个核对 xmm 源。
- 变体：`__Pyx_PyDict_NewPresized(n)` 只是带容量提示的字典构造，语义等同 `PyDict_New()` + n 提示；`PyInt_FromString` 是旧名，新版统一为 `PyLong_FromString`。
- 关联 [[code-analysis-reverse-cython-pyd-constant-slot-xref]]：本卡用到的槽值回溯即该卡方法；该卡聚焦算术常量，本卡聚焦字面量类型与容器构造。
- 关联 [[code-analysis-reverse-cython-pyd-pyobject-layout-dq]]：容器元素/对象值的内联与指针判别依赖对象布局知识。
- 边界：不同 Cython 版本/优化等级下声明类型与构造调用可能变化（如小整数直接内联为 `PyLongObject` 静态对象），但"类型→API"映射关系可复用。

## 检测与防御

- 对分析方：`PyFloat_FromDouble` 无参 + `movsd xmm0`、`PyLong_FromString` 的字符串实参、`PyList_New`/`PyTuple_Pack`/`PyDict_SetItem` 的组合是字面量与容器还原的稳定入口。
- 对开发者：编译进客户端的期望常量/容器表都可被静态读出，敏感数据不应以字面量形式下发；改用服务端校验或运行时下发。
- 检测：pyd 初始化函数中大量 `PyLong_FromString`/容器构造，通常意味着内置常量表，可作为分析优先目标。
