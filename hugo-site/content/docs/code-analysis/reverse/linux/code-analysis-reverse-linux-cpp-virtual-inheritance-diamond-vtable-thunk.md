---
id: code-analysis-reverse-linux-cpp-virtual-inheritance-diamond-vtable-thunk
title: C++ 虚继承菱形继承布局与虚函数 thunk：B/C 只存指向公共 A 子对象的偏移，g++ 下 D 对象在 0/16/32 处有三个 vptr，A 虚表槽为 virtual thunk to D::function
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: cpp-virtual-inheritance-diamond-vtable-thunk
tags:
- reverse
- cpp
- virtual-inheritance
- diamond-inheritance
- vtable
- thunk
- g++
- msvc
- ida
- gdb
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:27:50+08:00'
  notes: 已对照原文核对：图11 main 的 operator new(0x30) 与 *(_QWORD*)(*addr-24) 取 vbase offset、图12 D::D 在偏移 0/16/32 写三张虚表（0x400A48/0x400A70/0x400A90）、图13 gdb RDI=0x614c40→0x400a90→0x40083e virtual thunk to D::function 均一致；图12 注释把 C/A 虚表都写成 A 类，卡片已按实际子对象正确标注。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-cpp-virtual-inheritance-diamond-vtable-thunk/
draft: false
kb_aliases:
- 虚继承内存布局
- 菱形继承 内存布局
- 虚基类偏移
- virtual thunk
- vbase offset
- vbtable
- 多继承多 vptr
---

## 一句话结论

B、C 都虚继承 A 再由 D 多继承 B、C 时，B、C 内不各存一份 A，而是保存到公共 A 子对象的偏移（MSVC 用 vbptr/偏移表，g++ 用虚表负偏移项）；g++ 的 D 对象（0x30 字节）在偏移 0/16/32 处分别放 B、C、A 三个子对象各自的 vptr（0x400A48/0x400A70/0x400A90），A 子对象虚表槽被覆盖为 `virtual thunk to D::function()`，调用时 thunk 负责把 `this` 从 A 子对象调整回 D 对象首地址。

## 原理

- **虚继承的动机**：菱形继承 `A ← B, A ← C, B,C ← D` 若 B、C 各自内嵌 A 子对象，D 中就会出现两份 A（数据冗余与访问二义）；虚继承让 B、C 不再保存 A 的内容，只保存一份指向「公共位置」的偏移，A 的数据在 D 对象中只保留一份。
- **MSVC（VS2019 x64 release）**：VS 调试器对象布局视图可见 D 内 B、C 子对象及其虚表指针，A 子对象由偏移定位到公共位置（原文：B、C 里保存偏移地址，A 类数据保存在公共位置处）。
- **g++（Itanium ABI）D 的构造**（IDA）：`A::A((D*)((char*)this + 32)); B::B(this); C::C((D*)((char*)this + 16), off_400AB0);` 之后依次把三张虚表写入三个子对象首字段：`*(QWORD*)this = off_400A48`（B 虚表，偏移 0）、`*((QWORD*)this + 2) = &off_400A70`（偏移 16，C 子对象）、`*((QWORD*)this + 4) = &off_400A90`（偏移 32，A 子对象）——即 D 内 0/16/32 三个子对象各带一个 vptr，整个对象 0x30 字节。
- **通过虚基类指针调用**：`A* A_ptr = (A*)new D(); A_ptr->function();` 在 g++ IDA 中写成 `addr = operator new(0x30); D::D(addr); func = (void (__fastcall ***)(_QWORD))((char *)addr + *(_QWORD *)(*addr - 24LL)); (**func)(func);`——从 D 首 vptr 往前 24 字节读 vbase offset（负偏移表项），`addr + offset` 就是 A 子对象地址，`(**func)(func)` 取 A 子对象 vtable[0] 并以其地址为 `this` 调用。
- **virtual thunk**：A 的虚表槽（0x400A90→表项 0x40083E）并非 A::function 本体，而是 `virtual thunk to D::function()`（被 D 覆盖）：gdb 停在调用点时 `RDI = 0x614c40`（= D 对象 0x614c20 + 0x20，即 A 子对象）指向 vptr 0x400a90，表项 0x40083e 是 virtual thunk；thunk 把 `this` 从 A 子对象调整回 D 对象（减偏移）再跳到 `D::function()`。B、C 子对象自己的虚表项分别指向 `B::func`、`C::func`。
- **识别价值**：多继承/虚继承对象有多个 vptr（不是只有首字段）；通过虚基类指针调用时 this 是子对象地址，需经 thunk（this 调整）而非直接等于对象首地址。

## 触发条件

- 逆向含虚继承/多重继承的 C++ 程序（示例 VS2019 x64 release 与 g++ 编译），有 IDA 伪代码或调试器/对象布局视图（gdb/VS）。
- 能看到派生类构造函数里多次 `Base::Base(this+offset)` 调用与多处 vptr 赋值。

## 利用步骤

1. 看派生类构造函数：若出现多个 `Base::Base((char*)this + offset)` 且在不同偏移写入多个 vptr，即为多继承/虚继承布局。
2. 记录各子对象偏移与 vptr 对应虚表（g++ 示例 D：0→B 虚表 0x400A48，16→C 虚表 0x400A70，32→A 虚表 0x400A90）。
3. 求虚基类子对象偏移：直接看构造参数里的偏移（`this+32`）；或像原文 main 那样从首 vptr 之前读 vbase offset（`*(QWORD*)(*addr - 24)`）；MSVC 可看调试器布局或 vbptr/偏移表。
4. 看虚表表项符号：`virtual thunk to D::function()` 表示该槽已被 D 覆盖且带 this 调整；gdb 调用点 `arg[0]` 若是子对象地址并指向 thunk，即需按 thunk 还原回 D 对象。
5. 分析调用点时注意 `this` 可能是子对象指针：`A_ptr->function()` 的 this 是 A 子对象（D+32），不是 D 首地址。

## PoC

```cpp
class A { public: virtual void function(){ printf("A virtual function\n"); } int a; };
class B : virtual public A { public: virtual void func(){ printf("B virtual func()\n"); } int b; };
class C : virtual public A { public: virtual void func(){ printf("C virtual func()"); } int c; };
class D : public B, public C { public: virtual void function(){ printf("D virtual function()"); } int d; };
// main: A* A_ptr = (A*)new D(); A_ptr->function();
```

```text
# g++ D::D(this)（IDA 反编译关键句）
A::A((D*)((char*)this + 32));              // 虚基类 A 子对象偏移 32
B::B(this);                                // B 子对象偏移 0
C::C((D*)((char*)this + 16), off_400AB0);  // C 子对象偏移 16
*(_QWORD *)this = off_400A48;              // B 虚表 @0
*((_QWORD *)this + 2) = &off_400A70;       // C 虚表 @16
*((_QWORD *)this + 4) = &off_400A90;       // A 虚表 @32

# g++ main：经 vbase offset 取 A 子对象再虚调用
addr = operator new(0x30); D::D(addr);
func = (void (__fastcall ***)(_QWORD))((char *)addr + *(_QWORD *)(*addr - 24LL)); // vtable[-24] = vbase offset
(**func)(func);

# gdb 断在 call 处：RDI=0x614c40（D(0x614c20)+0x20）
# RDI -> 0x400a90 -> 0x40083e <virtual thunk to D::function()>
```

## 变体与关联

- 虚表访问/虚函数调用定位的既有卡：[[code-analysis-reverse-windows-game-call-vtable-access]]。
- this 指针/vptr 赋值识别构造析构/RTTI：[[code-analysis-reverse-linux-cpp-class-this-vptr-ctor-dtor-rtti-identification]]；C++ STL 布局：[[code-analysis-reverse-linux-cpp-stl-container-layout-disassembly]]。
- MSVC 全局对象构造代理：[[code-analysis-reverse-windows-cpp-global-object-initterm-atexit-ctor-proxy]]。
- 边界：虚继承是 C++ ABI 相关（MSVC 与 Itanium 布局字段不同）；编译器优化可能内联/去虚化使 thunk 消失；无 RTTI 时仍可从构造与虚表结构还原。

## 检测与防御

- 分析侧：结合构造函数中的 `this+offset` 基类构造调用、多个 vptr 写入偏移和 vtable 中的 `virtual thunk to X::f` 符号，可在 IDA 中重建多继承/虚继承对象布局并标注 this 调整。
- 对抗侧（防逆向）：剥离符号/RTTI、去虚化与内联会增加此类布局识别成本。
