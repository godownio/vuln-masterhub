---
id: code-analysis-reverse-cython-pyd-condition-richcompare-logic-forms
title: Cython pyd 条件表达式识别：PyObject_RichCompare 比较枚举、PySequence_Contains 的 in/not in 分支与 and/or/not/is 的 IDA 形态
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: cython-pyd-condition-expression-recognition
tags:
- reverse
- python
- cython
- pyd
- ida
- conditional
- richcompare
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:09:54+08:00'
  notes: 已对照原文全文及38张截图核对，RichCompare枚举与in/not in/and/or/not/is形态一致，已修正and/or短路描述并同步staging
url: /docs/code-analysis/reverse/code-analysis-reverse-cython-pyd-condition-richcompare-logic-forms/
draft: false
kb_aliases:
- Cython 比较运算逆向
- PyObject_RichCompare 枚举
- PySequence_Contains 逆向
- pyd and or not is 识别
- Cython 条件语句还原
---

## 一句话结论

Cython 把 Python 的条件表达式编译成固定几个 C-API 调用：六种比较统一走 `PyObject_RichCompare(left, right, op)`，第三参在 IDA 里是数字枚举（`Py_LT=0`、`Py_LE=1`、`Py_EQ=2`、`Py_NE=3`、`Py_GT=4`、`Py_GE=5`）；`in`/`not in` 都编译成 `PySequence_Contains`（比较类别被 `ContainsTF` 模板吃掉，只剩两参），靠返回值分支方向区分；`and`/`or` 是短路 `if`+`goto` 结构，`not` 与真值判断走 `PyObject_IsTrue` 辅助函数，`is`/`is not None` 退化为指针比较；按这些形态可逐分支还原原始条件。

## 原理

- **比较运算统一入口**：`if flag == enc` 等被翻译为 `__Pyx_PyInt_From_long` 装箱常量（若是整数）后调用 `PyObject_RichCompare(__pyx_v_flag, __pyx_t_1, Py_EQ)`，再经 `PyObject_IsTrue` 转成 C 的布尔分支。IDA 里外部函数名保留，第三参显示为数字，按 CPython 枚举顺序读：`==`=2、`>=`=5、`<=`=1、`!=`=3、`>`=4、`<`=0。
- **真值转换有辅助函数**：反编译中常见 `sub_XXX(obj)` 再与 0 比较的形态（如 `if ((int)sub_180004470(v4) < 0)`）。其中一个辅助函数内部是完整真值判定：先 `a1 == a2`、`PyLong_Type` 判 `ob_digit==0`、`PyFloat_Type` 判 `0.0` 的快速路径，否则 `PyObject_RichCompare(a1, a2, Py_EQ)` 再处理 `Py_TrueStruct`/`Py_FalseStruct`/`Py_NoneStruct` 并回落 `PyObject_IsTrue`——即 Python 布尔化语义。
- **in / not in**：C 源码为 `__Pyx_PySequence_ContainsTF(x, y, Py_EQ)` / `Py_NE`，模板展开后 IDA 只显示 `PySequence_Contains(a3, a2)` 两个实参。区分方向看结果分支：`if (v5 == 1)` 走 in 的执行体；not in 则出现在 else 分支或对同一返回值取反（`if (!v8)`）；`< 0` 分支是异常路径。在 if-elif-else 链中，elif 被编译成外层 if 的 else 内再套一层 if，两个 Contains 调用分别对应 in 与 not in。
- **and 短路**：`x == 0 and y == 0` 编译成两次布尔化调用并嵌套：第一次为真才继续求值第二次，两者均真才进入执行体；第一次为假则跳过第二次与执行体（原文示例：`v11 = helper(x); if (v11) { v14 = helper(y); if (v14) { ... } }`）。
- **or 短路**：第一次布尔化为真则直接跳到执行体、跳过第二次求值；为假才求值第二次（原文示例：`v17 = helper(y); if (v17) goto LABEL_24;` 随后再判第二个条件）。
- **not**：编译为调用真值辅助函数后取反（`v21 = sub_180004610(v4); if (!v21) {...}`），该 helper 对 Py_True/Py_False/None 走快速路径，其余回落 `PyObject_IsTrue`。
- **is / is not None**：`is` 判断引用同一对象，IDA 中是直接指针比较 `if (v4 == v3)`；`is not None` 是 `v != Py_NoneStruct`（IDA 显示 `Py_NoneStruct` 外部结构体）。
- **if/elif/else**：elif 表现为 else 块内嵌套 if；else 与 C 的 else 结构无异；无 else 的 if 结果是 `if (!v8)` 形式的反向判断。

## 触发条件

- 已定位 Cython pyd 的实现体，函数体内出现 `PyObject_RichCompare`、`PySequence_Contains`、布尔化 helper（`sub_*` 单参调用后接分支）或直接的指针比较。
- 需要还原的是条件分支（比较/成员/逻辑组合），常量通过槽表或装箱调用取得。
- 目标未把关键条件改成查表/混淆；Cython 版本不过旧（旧版可能直接暴露 `Py_EQ` 常量名）。

## 利用步骤

1. 列出函数内所有 `PyObject_RichCompare` 调用，把第三参按枚举表翻译成比较符号，第一/第二参按数据流对应左右操作数（常量可能来自 `off_XXX[k]` 槽或 `PyLong_FromLong` 装箱）。
2. 看到两实参 `PySequence_Contains`：先标出异常分支（`< 0`），再看真值分支方向——为真走执行体的是 `in`，为假走执行体/去取反的是 `not in`；elif 链里两个调用按嵌套位置分别归属。
3. 对 `and`：找连续两次布尔化调用与中间的条件跳转（真→跳过第二次），组合为 `A and B`；对 `or`：找第一次为假才进入第二次调用的结构，组合为 `A or B`。
4. 对 `not`：确认单参 helper 内部是否含 `PyObject_IsTrue` 语义，外层取反即 `not X`。
5. 对 `is`：直接指针相等/不等比较分别对应 `is`、`is not`；与 `Py_NoneStruct` 比较即 `is None`/`is not None`。
6. 按 if/elif/else 的嵌套结构还原控制流；用原文给出的 Python 源码形态（in/not in、and/or、not、is）做对照自检。

## PoC

无独立 PoC（静态识别流程）。形态对照：

```text
PyObject_RichCompare(flag, enc, 2)      -> flag == enc   (2=Py_EQ; 0=LT 1=LE 3=NE 4=GT 5=GE)
PySequence_Contains(x, y) + 真分支       -> x in y
PySequence_Contains(x, y) + 假分支/取反  -> x not in y
v11 = bool_helper(a); if (v11) { v14 = bool_helper(b); ... }  -> a and b（a 真才求 b，均真才执行）
v17 = bool_helper(a); if (v17) goto Body; 否则再判 b         -> a or b（a 真直接短路为真）
v21 = bool_helper(a); if (!v21) {...}    -> not a
if (v4 == v3)                            -> x is y
if (v3 != Py_NoneStruct)                 -> y is not None
```

原文在 test.pyx 中同时写了 `in/not in/and/or/not/is/is not None`，编译后与上述形态一一对应，截图可核对。

## 变体与关联

- 变体：整数与常量比较可能被优化为 `__Pyx_PyInt_BoolEqObjC` 之类的专用布尔比较 helper（原文 and 场景即出现），语义仍是对 `==` 的布尔化，只是省去通用 RichCompare。
- 变体：`elif` 链较深时注意 goto 标签（`__pyx_L*`）的汇聚点，误把 goto 目标当独立分支会破坏条件组合。
- 关联 [[code-analysis-reverse-cython-pyd-py-number-api-translation]]：该卡翻译算术调用；本卡处理分支条件，二者在同一个实现体内常交替出现。
- 关联 [[code-analysis-reverse-cython-pyd-constant-slot-xref]]：比较用的常量若来自 `off_XXX[k]`，需按该卡回溯取值。
- 边界：若 Cython 使用 `CYTHON_LIMITED_API` 或开启更高优化，快速路径/专用 helper 形态会变化，但 RichCompare 的 op 枚举与 Contains 两参形态相对稳定。

## 检测与防御

- 对分析方：`PyObject_RichCompare` 数字第三参、`PySequence_Contains` 两参调用、布尔化 helper 的单参调用后接 `!`/`goto` 是识别条件逻辑的高置信特征。
- 对开发者：客户端条件判断的期望值/逻辑同样可被静态还原，判定逻辑应放服务端；混淆无法改变 C-API 调用语义。
- 检测：pyd 中密集出现 RichCompare/Contains 与真值 helper，通常意味着校验分支；可据此定位关键比较点。
