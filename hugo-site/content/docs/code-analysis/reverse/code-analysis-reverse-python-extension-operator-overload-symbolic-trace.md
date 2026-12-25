---
id: code-analysis-reverse-python-extension-operator-overload-symbolic-trace
title: 逆向 Python 扩展（Cython pyd）校验函数：把运算符重载的 Symbol/AList 注入函数调用，动态记录 PyNumber 运算序列还原算法
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: python-extension-operator-overload-symbolic-trace
tags:
- reverse
- python
- cython
- pyd
- dynamic-tracing
- operator-overloading
- symbolic
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:56:24+08:00'
  notes: 已通读原文并核对7张图：图01 pyc反编译import cy+cy.sub14514、图03 pyd符号表(sub14514/sub50520/sub50804)、图07 PyNumber_Xor等调用与卡片描述一致；原文Symbol/AList代码(重载rshift/lshift/rxor/xor/add/and与getitem/setitem/eq/len/copy,range(32)输入)与卡内PoC逐行对应；机制推导(Cython未类型化对象走PyNumber_*分派魔法方法)正确；未本机运行该pyd,已按原理核对；无比赛名/source/版本声明；dedup与静态Cython pyd还原链为互补路线,非重复
url: /docs/code-analysis/reverse/code-analysis-reverse-python-extension-operator-overload-symbolic-trace/
draft: false
kb_aliases:
- 运算符重载追踪
- Symbol 注入 pyd
- AList 记录运算过程
- Cython 函数代数追踪
- 黑盒函数表达式还原
- pyd 动态追踪
---

## 一句话结论

Cython 编译的 pyd 在没有类型标注的 Python 对象上做算术时，会退化为 `PyNumber_Xor/Lshift/Rshift/Add/...` 这类 C-API 调用，从而调用操作数对象自己的魔法方法；因此定义一个"运算即记录"的 `Symbol` 类（实现 `__rshift__/__lshift__/__xor__/__add__/__and__/__getitem__/__setitem__/__eq__` 等）和一个包装 Symbol 的列表类 `AList`，把其实例直接传给 pyd 里的校验函数，函数每做一步运算/下标赋值都会回显成表达式，一次性把（例如魔改 XXTEA 的）完整算法从黑盒里"打印"出来。

## 原理

- **Cython 保持 Python 语义**：对未标注类型的对象执行 `a ^ b`、`a << 3`、`a + b` 时，生成的代码调用 `PyNumber_Xor/PyNumber_Lshift/PyNumber_Add` 等抽象 API，最终分派到对象的 `__xor__/__lshift__/__add__`（右侧常量时走 `__rxor__` 等反射方法）。这与静态 IDA 里看到的 `PyNumber_*` 调用序列是同一件事。
- **用对象协议当探针**：`Symbol` 保存一个表达式字符串，每个魔法方法返回新的 `Symbol("(左 op 右)")`，于是对被调函数而言"运算"照常发生，对攻击者而言得到了完整的表达式树。`__setitem__` 记录 `new_x = 表达式`（数组写入），`__eq__` 记录比较，`__len__/__getitem__/copy` 支撑列表语义。
- **列表包装 `AList`**：pyd 函数通常接受/修改列表或数组；`AList` 用 `Symbol` 填充每个元素，`__getitem__` 返回 Symbol、`__setitem__` 打印赋值、`copy()` 返回新的 AList，使函数的读写都落在可记录的代理上。
- **为什么类型检查会走通用路径**：Cython 生成的代码常先判断 `PyLong_Check`（对象是否整数）——Symbol 不是 PyLong，于是走通用 `PyNumber_*` 分支而非快速裸算术分支；这恰好是我们要的路径（两条路径语义等价，快速路径反而不触发魔法方法）。
- **边界**：函数参数若被标注为 C 类型（`int[::1]` 内存视图、`long` 等），传 Symbol 会类型错误或直接按机器整数运算，无法追踪；分支条件若依赖元素的**取值**（比较结果决定控制流），Symbol 返回的是记录对象而非布尔值，可能走错分支——此时需要对分支变量保持具体整数、只对数据元素用 Symbol，或改用静态分析。
- **与静态路线互补**：静态 IDA 分析能还原常量与运算序列但费时且易读错；动态符号追踪直接给出语义表达式，但仍需静态分析确认常量表/密钥。两者对同一 pyd 可交叉验证。

## 触发条件

- 目标为 Cython/C 扩展（.pyd/.so），校验函数接受 Python 原生对象（list/bytes/任意对象）并在其上做算术、位移、异或、下标读写。
- 函数参数与内部数据容器没有 C 类型标注（或标注为 `object`），使算术走 `PyNumber_*` 通用路径。
- 控制流（循环次数、分支）不依赖被追踪元素的具体数值，或可把控制变量保持为具体整数。
- 能导入该扩展并调用（本地复现环境、相同 Python 版本与 ABI）。

## 利用步骤

1. 解包/反编译外层 pyc（或读驱动脚本），找到 `import <pyd>` 与校验调用（如 `cy.sub14514(guess_list)`），确认入参形态（整数列表/字节）。
2. 用 pefile 等列出 pyd 导入的 `PyNumber_*`/`PyObject_*` API，粗判运算类型（xor/shift 密集 → TEA 家族等）。
3. 编写 `Symbol` 类：为重载函数用到的每个运算符实现 `__op__`/`__rop__`，返回携带表达式字符串的新 Symbol；实现 `__getitem__/__setitem__/__eq__/__len__/copy` 支撑容器语义。
4. 编写 `AList`：`__getitem__` 返回元素 Symbol，`__setitem__` 打印赋值，`copy()` 复制；用 `[f"a[{i}]" for i in range(N)]` 构造输入。
5. 调用 `<pyd>.<check>(AList(...))`，收集回显：运算表达式、数组赋值序列、最终 `== 常量数组` 比较；据此写出等价 Python 算法。
6. 用静态分析补齐常量表与密钥，按还原出的算法逆运算解密；用同一输入同时跑原 pyd 与自写实现做差分验证。

## PoC

```python
import cy  # 目标 Cython 扩展

class Symbol:
    def __init__(self, name): self.name = name
    def __repr__(self): return self.name
    def __rshift__(self, o): return Symbol(f"({self.name} >> {o})")
    def __lshift__(self, o): return Symbol(f"({self.name} << {o})")
    def __xor__(self, o): return Symbol(f"({self.name} ^ {o})")
    def __rxor__(self, o): return Symbol(f"({o} ^ {self.name})")
    def __add__(self, o): return Symbol(f"({self.name} + {o})")
    def __and__(self, o): return Symbol(f"({self.name} & {o})")

class AList:
    def __init__(self, nums): self.nums = [Symbol(str(n)) for n in nums]
    def __getitem__(self, k): return self.nums[k]
    def __setitem__(self, k, v):
        print(f"new_{self.nums[k]} = {v}")          # 记录数组写入
        self.nums[k] = Symbol(f"new_{self.nums[k].name}")
    def __eq__(self, other):
        print(f"{self.nums} == {other}")            # 记录最终比较
        return self.nums == other
    def __len__(self): return len(self.nums)
    def copy(self): return AList(self.nums)

inp = AList([f"a[{i}]" for i in range(32)])
cy.sub14514(inp)   # pyd 内部每步 PyNumber_* 运算被打印成表达式
```

输出会给出类似 `((a[3] >> 3) ^ (a[4] << 3)) + ...` 的表达式与 `new_a[i] = ...` 赋值序列，即校验/加密算法的完整数据流。

## 变体与关联

- 静态还原同一条 Cython pyd 校验函数：实现体定位 → PyObject 布局 → 常量槽回溯 → PyNumber 翻译 → 差分验证，见 [[code-analysis-reverse-cython-pyd-check-function-recovery-chain]] 及其原子卡 [[code-analysis-reverse-cython-pyd-py-number-api-translation]]、[[code-analysis-reverse-cython-pyd-constant-slot-xref]]、[[code-analysis-reverse-cython-pyd-wrapper-vs-impl-xref]]。
- 动态追踪适合"算法结构可见、常量需另取"的场景；静态分析适合"参数被 C 类型化、无法注入对象"的场景，两者结合最稳。
- 变体：把 Symbol 换成记录 AST 的节点并用 z3 约束求解，可对校验函数做符号执行求逆；对分支依赖取值的函数，可先静态恢复分支条件再分段追踪。
- 关联：Python 层的 hook/追踪（sys.settrace、审计钩子）对 C 扩展内部无效，本卡的 Python 对象协议注入是少数能进入 Cython 内部运算的轻量手段。

## 检测与防御

- 对出题/防逆向：校验函数参数使用 C 类型（memoryview/数组）并在 C 层面做算术，避免在未类型化对象上调用 `PyNumber_*`；不要把 `get_key` 之类的调试方法留在发布模块；剥离符号并去除常量槽可读性。
- 对分析者：先用导入表判断运算族，再决定是否值得动态注入；动态结果要与静态常量表交叉验证。
- 通用：Python 扩展的"强混淆"只是提高静态成本，对象协议注入可以低成本恢复运算结构；核心算法与密钥应放在可信边界内（服务端）而非客户端扩展中。
