---
id: code-analysis-reverse-linux-cpp-class-this-vptr-ctor-dtor-rtti-identification
title: C++ 类逆向识别：this 指针（rdi/rcx）+ 构造/析构都写 this 首字段虚表指针，虚表 xref 定位构造析构，vtable[-1] 取 RTTI
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: cpp-class-this-vptr-ctor-dtor-rtti-identification
tags:
- reverse
- cpp
- vtable
- this-pointer
- constructor
- destructor
- rtti
- ida
- g++
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:27:47+08:00'
  notes: 已对照原文核对：图02 rdi=this 成员函数调用、图03/05 构造与析构均写 &off_400C18 虚表指针、图04 _ZTV4base 的 typeinfo 槽与 xref、图01/09 虚调用 (**(...)(v3))(v3) 均与原文一致；g++ typeinfo 位置与 MSVC vptr-1 取 RTTI 的叙述照录原文，未夸大。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-cpp-class-this-vptr-ctor-dtor-rtti-identification/
draft: false
kb_aliases:
- C++ 类识别
- this 指针识别成员函数
- 构造函数识别 虚表指针
- 析构函数 虚表指针
- vptr 赋值
- vtable[-1] typeinfo
- RTTICompleteObjectLocator vptr-1
---

## 一句话结论

识别无符号 C++ 二进制的类相关函数可看三点：x64 成员函数的第一个参数 `this` 在 SysV 是 `rdi`、Windows 是 `rcx`（`rcx` 未初始化就使用很可能是成员函数）；构造函数和析构函数都会先把虚表地址写进 `*(_QWORD *)this`（vptr），凭此可把这类函数判为构造/析构，并沿虚表（`off_xxx` / `_ZTV<类>`）的交叉引用找到同类的构造/析构与虚函数；RTTI 在虚表附近——g++ 虚表前一个字段（vtable[-1]）存 typeinfo 地址、真正 typeinfo 对象在虚表之后，MSVC 用 `*(vptr-1)` 取 `RTTICompleteObjectLocator`。

## 原理

- **this 指针**：IDA 反编译中 `base::` 的每个函数都多一个参数 `(base*)&v5`，即对象 `this`；普通成员函数调用序列是 `lea rax,[rbp+var_30]; mov rdi, rax; call base::func`（SysV x64 用 `rdi` 传第一参），Windows x64 则用 `rcx`。原文提示：C++ 生成的 exe 中若看到 `rcx` 还没初始化就直接被使用，很可能是类的成员函数。
- **构造/析构里的 vptr 赋值**：`base::base(base *this)` 开头执行 `*(_QWORD *)this = &off_400C18;`（虚表地址，`_ZTV4base`），然后才初始化成员（`a=1; b=2.3`）并打印；`base::~base` 也先 `*(_QWORD *)this = &off_400C18;` 再返回。析构重设 vptr 看似多余，但若析构中有虚函数调用，可保证此时虚表正确（对象在构造/析构中途经基类指针调用时 vptr 需指向当前类），因此「写 vptr」是识别构造函数或析构函数的强特征。
- **沿虚表交叉引用定位**：vtable 是 `_ZTV<类>` 的静态数据（IDA 中 `off_400C18`，xref 指向 `base::base`、`base::~base`、`base::v_func`），找到虚表就能用 xref 反查构造/析构；`_ZTI<类>` 是 typeinfo、`_ZTS<类>` 是类型名字符串。
- **vptr - 1 / typeinfo 位置**：g++ 实现中虚表前一个字段存放 typeinfo 地址，而真正的 typeinfo 对象在虚表之后；MSVC 则用 `RTTICompleteObjectLocator str = *((RTTICompleteObjectLocator*)(*((int*)ptrvf[0] - 1))); // vptr-1` 取 RTTI（对象继承关系等描述）。
- **虚函数调用形态**：`base* b = (base*)new derived(); b->v_func();` 在 IDA 中为 `(**(void(__fastcall***)(derived*))v3)(v3)`（对象首字段 vptr → 虚表槽，v3 作为 this 传来）。
- **边界**：非虚成员函数没有 vptr 写入，只能靠 this 参数识别；编译开了 devirtualization/内联后可能看不到虚表访问；关闭 RTTI 时没有 typeinfo；恶意代码可故意伪造 vptr 赋值误导分析。

## 触发条件

- 逆向带类/虚函数的 C++ 二进制（原文 `g++ test.cpp -o test`，IDA 伪代码 + gdb），x64 下看 `rdi`/`rcx` 传参。
- 有符号或能从 `_ZTV`/`_ZTI` 命名、vtable 数据结构中定位虚表。
- 至少能看到构造函数/析构函数对 `this` 的 vptr 赋值或虚函数调用。

## 利用步骤

1. 看函数首参是否为 `this`（SysV `rdi`、Windows `rcx`）且函数体按 `[this+off]` 访问成员 → 成员函数候选。
2. 在伪代码/汇编中搜 `*(_QWORD *)this = &off_xxx`（vptr 赋值）：命中的函数就是构造函数或析构函数；结合成员赋值与调用关系区分二者（构造先写 vptr 再初始化成员，析构先重置 vptr 再析构成员/基类）。
3. 取 `off_xxx`（`_ZTV<类>`）做交叉引用：引用它的就是该类的构造/析构与对虚函数表的其它使用；表中逐槽读函数指针即各虚函数。
4. 需要 RTTI/类名：g++ 看 vtable 前一个字段（vtable[-1]）指向的 typeinfo（typeinfo 在虚表之后，`_ZTI`/`_ZTS` 给出类名）；MSVC 用 `*(vptr-1)` 读 `RTTICompleteObjectLocator`。
5. 虚函数调用点：`mov rax, [obj]`（取 vptr）→ `call [rax+offset]` 或 `(**(... )obj)(obj)`，调用点首参为对象地址即 this。

## PoC

```cpp
class base {
public:
    int a; double b;
    base() { this->a = 1; this->b = 2.3; printf("base constructor\n"); } // *(QWORD*)this = &vtable; a=1; b=2.3
    void func() { printf("%d  %lf\n", a, b); }                          // rdi = this
    virtual void v_func() { printf("base v_func()\n"); }
    ~base() { printf("base destructor\n"); }                            // *(QWORD*)this = &vtable
};
class derived : public base {
public:
    derived() { printf("derived constructor\n"); }
    virtual void v_func() { printf("derived v_func()"); }
    ~derived() { printf("derived destructor\n"); }
};
// main: base a; a.func(); a.v_func();
//       base* b = (base*)new derived(); b->func(); b->v_func();
//       // IDA: v3 = operator new(0x18); derived::derived(v3); base::func(v3);
//       //      (**(void(__fastcall***)(derived*))v3)(v3);
```

```text
# IDA 关键片段（原文）
base::base(base *this):  *(_QWORD *)this = &off_400C18;  *(DWORD*)(this+8)=1;  ...
base::~base(base *this): *(_QWORD *)this = &off_400C18;  return puts("base destructor");
vtable _ZTV4base @400C18: xref -> base::base(void), base::~base(), base::v_func(void)
```

## 变体与关联

- 用虚表访问断点定位游戏对象方法 call 的既有卡：[[code-analysis-reverse-windows-game-call-vtable-access]]。
- C++ STL 容器布局识别：[[code-analysis-reverse-linux-cpp-stl-container-layout-disassembly]]；全局对象构造代理定位：[[code-analysis-reverse-windows-cpp-global-object-initterm-atexit-ctor-proxy]]。
- 虚继承菱形继承（多个 vptr、虚基类偏移与 virtual thunk）见同文相关卡。
- 边界：纯非虚成员函数无 vptr；RTTI 被关闭或剥离；伪造 vptr 赋值可误导。

## 检测与防御

- 分析侧：结合 `_ZTV`/`_ZTI` 符号与 vtable xref 批量标注类、构造/析构与虚函数，快速还原类结构。
- 对抗侧（防逆向）：剥离 RTTI（-fno-rtti）、去符号、内联并 devirtualize；恶意样本也常伪造交叉引用干扰 IDA。
