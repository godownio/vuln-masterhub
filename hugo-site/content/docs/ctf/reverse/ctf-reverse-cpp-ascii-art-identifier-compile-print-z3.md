---
id: ctf-reverse-cpp-ascii-art-identifier-compile-print-z3
title: C++ 源码字符画标识符混淆：新建翻译单元编译打印常量表达式，再用 z3 解等式还原输入
type: scenario
domain: ctf
path: ctf/reverse
technique: cpp-ascii-art-identifier-compile-print-const-z3
tags:
- ctf
- reverse
- cpp
- obfuscation
- identifier
- z3
- constraint-solving
- source-level
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:32:49+08:00'
  notes: 已对照原文与图片核对；z3等式与解50_pr3TtY_n0w一致，已修正等式条数为13
url: /docs/ctf/reverse/ctf-reverse-cpp-ascii-art-identifier-compile-print-z3/
draft: false
kb_aliases:
- 字符画标识符
- 宏常量伪装
- I-----I 混淆
- 编译打印法
- 源码级标识符混淆
---

## 一句话结论

当 C/C++ 题给出 hxx/cxx 源码、校验表达式右侧的数值常量被伪装成 `I-----I`、`o-------o.A`、`o-----------o.V` 这类字符画标识符（宏、结构体成员、模板技巧）时，不要手工展开混淆：新建一个 .cxx 包含题目头文件，把每条校验右侧表达式原样 `printf` 出来，编译运行即由编译器算出数值常量（101、143、5035……），再把左侧“输入的加减乘幂组合”逐条抄成 z3 等式一次求解。

## 原理

- **混淆方式**：头文件用预处理/结构体/模板把常量定义成形状奇特的标识符——`I-----I` 是一个整型常量，`o-------o` 一类是带 `.A`/`.V` 成员的聚合/模板实例，成员取值同样是常量。人眼不可读，但编译器语义完全正常。
- **编译打印为什么成立**：宏展开与常量求值都发生在编译期；把带混淆标识符的表达式抄进 `printf("%d", ...)`，编译器会按真实定义展开并计算出数值，无需理解混淆细节，也绕过了“看不懂宏定义”的障碍。
- **校验结构**：主程序读入固定长度的字节数组 p，对 p 的两两/三三组合（和、积、幂）与这些常量比较，任一不等即 `error()`；整体构成多变量多项式约束系统。
- **z3 建模**：把 p 的每个元素建成 Int（或 8 位 BitVec），加字节范围约束，逐条写等式；本题 13 个变量、13 条等式恰好解出唯一 ASCII 串。
- **分工原则**：编译器负责“解混淆取常量”，SMT 求解器负责“解方程”，手工化简 13 条多项式既慢又易错。

## 触发条件

- 题目提供可编译的源码工程（.hxx/.cxx），校验逻辑在源码层可见。
- 常量表达式包含不可读标识符：字符画 ASCII 组合、Unicode 形近字、宏拼接、模板元编程。
- 校验是对输入字节的算术组合（加、乘、幂、位运算）与常量比较，可转成方程/约束。

## 利用步骤

1. 编译运行原程序，确认输入长度/格式与错误路径，确认校验是逐条比较。
2. 阅读 cxx，把每条校验拆成“左式（p 的组合）”“右式（混淆常量表达式）”。
3. 新建一个 .cxx：`#include` 题目头文件；若工程里有自定义 `pow`/`error` 等符号，一并在新文件里实现（或链接原工程）；在 `main` 中对每条右式 `printf("%d\n", expr)`。
4. 编译运行得到全部数值常量；必要时把左式的组合关系也打印核对。
5. 用 z3 建变量、范围约束与等式，求解并转字符串；或对小规模系统手算验证。
6. 把解代回原程序确认通过（或正向计算全部等式成立）。

## PoC

```cpp
// dump.cpp：包含题目头文件后，让编译器打印混淆表达式的真实数值
#include "challenge.hxx"
#include <cstdio>

int pow(int x, int n) { int r = 1; for (int i = 0; i < n; ++i) r *= x; return r; }

int main() {
    printf("%d\n", pow(I-----I,2) * pow(I-----------I,2) + (I---I));
    printf("%d\n", pow(I-------I,2) * pow(I-----I,4) - (I---I));
    // ... 其余各条校验的右式照抄
    return 0;
}
```

```python
from z3 import Int, Solver, sat

p = [Int(f'p{i}') for i in range(13)]
s = Solver()
for v in p:
    s.add(v >= 0, v <= 128)
s.add(p[0] + p[1] == 101)
s.add(p[1] + p[2] == 143)
s.add(p[0] * p[2] == 5035)
s.add(p[3] + p[5] == 163, p[3] + p[4] == 226, p[4] * p[5] == 5814)
s.add(p[7] + p[8] == 205, p[6] + p[8] == 173, p[6] * p[7] == 9744)
s.add(p[9] + p[10] * p[11] == 5375, p[10] + p[9] * p[11] == 4670, p[9] + p[10] == 205)
s.add(p[12] == 119)
if s.check() == sat:
    m = s.model()
    print(bytes(m.eval(v).as_long() for v in p))   # b'50_pr3TtY_n0w'
```

说明：数值与等式按题目样本整理，z3 解已本地复算验证；dump.cpp 只保留前两条右式作示意，实际需覆盖全部校验。

## 变体与关联

- **常量载体变体**：宏 `#define`、`constexpr`、模板特化、带成员的结构体、`volatile` 全局、字符串下标表达式；处理方式相同——让编译器计算。
- **表达式变体**：含位运算时 z3 改用对应位宽的 BitVec；含取模/除法时改用模约束或枚举；含浮点时改用 Real 并加容差。
- **提取变体**：表达式太多时可写脚本反射式生成打印代码；或直接 patch 原程序把比较结果打印出来。
- **关联卡片**：[[ctf-reverse-z3-constraint-equation-solve]]（等式到 z3 的基础方法）、[[ctf-reverse-batch-funcn-linear-equations-idapython-z3]]（二进制场景下的批量等式提取）。
- **边界**：若右式依赖运行期输入/随机数/环境，编译打印法失效，需动态调试；头文件若自含 `main` 或全局对象有副作用，需拆分包含或屏蔽。

## 检测与防御

- **解题特征**：校验常量写成字符画标识符/结构体成员、多个等式对应输入字节的和积幂；源码可编译但可读性被人为降低。
- **出题视角**：源码级标识符混淆只防手读，不防编译器与 SMT；要提高门槛需运行时派生常量、非线性/密码学变换或反调试。
- **防御视角**：校验逻辑与判定材料不应硬编码在可编译分发的源码里；关键判断放服务端，客户端仅做展示。
