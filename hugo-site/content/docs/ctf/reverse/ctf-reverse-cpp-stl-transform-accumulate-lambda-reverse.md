---
id: ctf-reverse-cpp-stl-transform-accumulate-lambda-reverse
title: C++ STL 高阶函数混淆逆向：std::transform 一元 lambda 加首项、std::accumulate 二元 lambda 折叠反转向量后比对 fib 数列
type: scenario
domain: ctf
path: ctf/reverse
technique: cpp-stl-transform-accumulate-lambda-inversion
tags:
- ctf
- reverse
- cpp
- stl
- lambda
- ida
- obfuscation
- vector
- fibonacci
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T21:13:03+08:00'
  notes: 已对照原文全文与 8 张图核对：图01 16 次 scanf("%d",&v25[4*i])+push_back、图02 fib_vector 循环 fib(0..15)、图03 begin+1 迭代器与 std::transform(back_inserter(v25), lambda)、图04 transform 内循环调 main::{lambda(int)#1}::operator()、图05 lambda 体 return (unsigned int)(**a1 + a2)、图06 end/begin(v25_after_transform) 与 std::accumulate 初值 &v28、图07 二元 lambda（push_back(num)+std::copy(acc)→result）、图08 copy_if 与 puts("You win!") 均与卡片一致；输入约束“后15个各加第1个→倒序等于 fib 前16项”及原文 fib(i)-fib(15) 解题脚本一致。题目无组件版本声明，affected_versions 留空正确。dedup 除自身外 top 候选为 STL 容器布局等其他 C++ 逆向卡（new/related），非同链。卡片未写赛事名/题名、无 URL/来源。未在本机复跑。
url: /docs/ctf/reverse/ctf-reverse-cpp-stl-transform-accumulate-lambda-reverse/
draft: false
kb_aliases:
- STL transform accumulate 逆向
- C++ lambda 折叠反转向量
- accumulate 反转 vector
- std::back_insert_iterator 逆向
- main::{lambda(int)#1}::operator()
- __gnu_cxx::__normal_iterator
- STL 算法藏校验
---

## 一句话结论

C++ 逆向题可以把简单算术藏进 STL 高阶函数的模板展开里：`std::transform(begin+1, end, back_inserter(v25), lambda)` 让后 15 个数各加上第 1 个数，`std::accumulate(begin, end, init, lambda)` 用 `push_back(num)+std::copy(acc)` 在折叠过程中把向量反转，再与 fib 数列比对；逆向时不必逐行啃 `__gnu_cxx::__normal_iterator` 样板，直接看 `std::transform/std::accumulate` 的调用参数与 `main::{lambda(...)}::operator()` 的 lambda 体，就能还原“加首项 + 反转”的线性变换并反解输入。

## 原理

- **输入 16 个整数**：`for (i = 0; i <= 15; ++i) { scanf("%d", &v25[4*i]); std::vector<int>::push_back(&input, &v25[4*i]); }`。`scanf` 的格式与循环上界给出输入个数与容器类型 `std::vector<int>`。
- **常数数列 vector**：程序另建一个 `fib_vector`，循环 `for (j = 0; j <= 15; ++j) { v24 = fib(j); push_back(&fib_vector, &v24); }`，`fib(0)=fib(1)=1`，之后 `fib(n)=fib(n-1)+fib(n-2)`。这就是最终比对的目标数列。
- **transform 藏“加首项”**：反编译中可见 `begin_plus_1 = std::vector<int>::begin(&input).operator+(1LL)`，随后 `std::transform(begin_plus_1, input_end, back_inserter(v25), main::{lambda(int)#1})`。关键 lambda 的符号为 `main::{lambda(int)#1}::operator() const(_DWORD **a1, int a2)`，函数体是 `return (unsigned int)(**a1 + a2);`：`a1` 是 lambda 对象（内含捕获的指针），`**a1` 取出被捕获的首元素，`a2` 是当前遍历到的元素。因此 v25 = `[x1+x0, x2+x0, ..., x15+x0]`；第一个输入 x0 不在遍历区间内，只作为被捕获的加数。
- **accumulate 藏“反转”**：`std::accumulate(v25.begin(), v25.end(), &v28, main::{lambda(int, std::vector<int>)#2})`，初值为空 vector，二元 lambda 每轮做：`result.push_back(num); std::copy(acc.begin(), acc.end(), back_inserter(result)); return result;`。因为 `accumulate` 传入参数的顺序是 `(acc, element)`，每轮结果是“当前元素 + 之前的累加器”，折叠效果为反转：1,2,3 → [1] → [2,1] → [3,2,1]。注意别把 lambda 形参顺序读反，否则会把“反转”误读成原序拼接。
- **比对与输出**：`v25_after_transform` 经 accumulate 后与 `fib_vector` 逐项比对；最后用 `std::copy_if` 把命中条件的输入一部分输出，成功路径打印 `"You win!"`。
- **IDA 里的模板噪声**：`std::vector<int, std::allocator<int>>::vector/end/begin`、`_gnu_cxx::__normal_iterator<int*, vector<int>>::operator* /operator++ /operator!=`、`std::back_insert_iterator` 都只是 STL 内联展开的迭代器样板；真正承载语义的是算法名（`std::transform`、`std::accumulate`、`std::copy_if`）和 `main::{lambda(...)#N}::operator()` 的函数体。
- **为什么能还原**：STL 算法本身不加密，只是语义不直观。把模板调用按“map（transform）/ fold（accumulate）”还原，再读出 lambda 与捕获，输入约束就退化成可逆的线性加减 + 序列反转，可直接反推。

## 触发条件

- 目标是 C++ 编译（GCC/libstdc++ 常见，x86-64 或 32 位）的 crackme/逆向题，输入是定长整数或字节数组。
- 反编译中出现 `std::transform`、`std::accumulate`、`std::copy_if`、`std::back_insert_iterator`、`std::vector<...>::push_back` 等模板实例。
- 校验核心是常量数列（如 Fibonacci）或逐项比较，不含真正不可逆的哈希/加密；运算为可逆的加减、排列。
- 符号未完全剥离时 IDA 能显示 `main::{lambda(<args>)#N}::operator()`；若已剥离，可按 `std::transform`/`std::accumulate` 的调用点反推 lambda 地址。

## 利用步骤

1. 在 `main` 中找 `scanf`/`push_back`，确定输入个数（本题 16）与 `std::vector<int>` 容器。
2. 找构建目标数列的循环（`fib_vector` 的 `push_back`），确认 `fib(0)=fib(1)=1` 的初值与项数，得到比较目标。
3. 找 `std::transform` 调用：注意首迭代器是 `begin+1`（首元素被跳过、作为被捕获的加数），输出是 `back_inserter(v25)`。
4. 点进 lambda `operator()`：读 `**a1 + a2` 判断加的是捕获的首元素；结合 `std::transform` 的一元语义确认 v25 各项 = 对应输入 + 首元素。
5. 找 `std::accumulate` 的初值（空 vector）与二元 lambda：按 `result = [num] + acc` 推演，或自己写最小 C++ 代码验证它等于反转。
6. 写出正向语义 `reverse([x1+x0, ..., x15+x0])` 与 `fib_vector` 相等，反解 16 个整数；原文脚本用 `fib(i)-fib(15)`（i 从 15 到 0）生成 16 个数作为输入。
7. 把算出的 16 个整数按顺序输入程序，确认走到 `std::copy_if` 成功分支并输出 flag / `"You win!"`。

## PoC

原文解题脚本（生成 16 个整数输入）：

```c
#include <stdio.h>

int fib(int n) {
    if (n == 0 || n == 1) return 1;
    return fib(n - 1) + fib(n - 2);
}

int main(void) {
    for (int i = 15; i >= 0; --i)
        printf("%d ", fib(i) - fib(15));
    putchar('\n');
    return 0;
}
```

用最小 C++ 程序验证 `std::accumulate` 二元 lambda 的“反转”语义（按原文逻辑整理为可编译形式）：

```cpp
#include <vector>
#include <numeric>
#include <algorithm>
#include <iterator>

int main() {
    std::vector<int> v = {1, 2, 3};
    std::vector<int> rev = std::accumulate(
        v.begin(), v.end(), std::vector<int>{},
        [](std::vector<int> acc, int num) {
            std::vector<int> result;
            result.push_back(num);
            std::copy(acc.begin(), acc.end(), std::back_inserter(result));
            return result;
        });
    // rev == {3, 2, 1}
    return 0;
}
```

## 变体与关联

- **STL 容器布局对照**：[[code-analysis-reverse-linux-cpp-stl-container-layout-disassembly]] 讲 string/vector/map/unordered_map 的内存布局识别，本卡讲的是 STL 算法与 lambda 的语义还原，两者互补。
- **其它 C++ 逆向卡**：[[ctf-reverse-cpp-vector-bytecode-vm-constant-xor]]（`vector::push_back` 拼字节码 + 自定义 VM）、[[ctf-reverse-cpp-vtable-modified-tea-mask-xor]]（虚表间接调用 + 魔改 TEA）、[[ctf-reverse-cpp-ascii-art-identifier-compile-print-z3]]（源码级字符画标识符 + z3）。
- **同类算法藏逻辑**：`std::copy_if` 的谓词、`std::for_each` 的回调、`std::sort/stable_sort` 的比较器、`std::accumulate` 带字符串拼接或 XOR 的折叠，都可以把校验条件藏在 lambda 里；逆向套路相同——先认 API 语义，再读 lambda 与捕获。
- **形参与捕获陷阱**：`std::accumulate` 的二元 op 形参顺序为 `(acc, element)`（与直觉相反）；`std::transform` 一元 op 只有 `(element)`。捕获 `[&]`/`[=]` 在模板展开后表现为 lambda 对象里的指针成员，要分清 `*a1` 与 `**a1` 的层级。
- **STL 实现差异**：libc++/MSVC STL 与 libstdc++ 的模板符号、迭代器实现不同，但 API 语义和 lambda 体不变；32 位/64 位只影响对象布局，不影响算法还原。

## 检测与防御

- **加固视角**：把校验逻辑放进 STL 模板里只是提高可读性成本，不构成真正的安全边界；客户端本地校验可被静态还原，关键授权/flag 判断不应只依赖本地常量比较。
- **代码审计/逆向提示**：反编译出现大量 `__normal_iterator`、`allocator`、`back_insert_iterator` 样板并伴随 `std::transform/std::accumulate` 调用时，直接抽象为 map/fold 并优先阅读 `{lambda(...)}::operator()`，必要时用 gdb 在 lambda 内下断动态观察参数。
- **检测信号**：C++ 程序中固定长度整数输入 + `push_back` 常量数列 + `std::transform`/`std::accumulate`/`std::copy_if` 组合，且最终只有 `strcmp` 式布尔结果，属于典型的“简单算术 + STL 混淆”题面。
- **真实防御**：对必须本地执行的校验使用服务端签名/授权、不可逆承诺或白盒密码学，并配合 PIE/ASLR、符号剥离、加固编译提高逆向成本；不要把“调用序列难读”当作防破解手段。
