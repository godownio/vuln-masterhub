---
id: ctf-pwn-llvm-pass-cpp-exp-workflow
title: LLVM Pass PWN 通用定位与 C++ 编写 exp：RegisterPass 标识符、.data.rel.ro 虚表末项 runOnFunction、gdb 比对 mangled 函数名
type: scenario
domain: ctf
path: ctf/pwn
technique: llvm-pass-cpp-exp-workflow
tags:
- ctf
- pwn
- llvm
- pass
- cpp
- name-mangling
- gdb
- vtable
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1141
  verified_at: '2026-12-13T09:50:29+08:00'
  notes: 已对照原文核对：RegisterPass 标识符 Co00o0oOd3、.data.rel.ro 虚表末项 runOnFunction、gdb 在 llvm::operator== 比对 mangled 名、C++ 写 exp 的流程与原文一致；修正 IDL 笔误为 IDA；与 VM 利用卡互关联但非同一利用链
url: /docs/ctf/pwn/ctf-pwn-llvm-pass-cpp-exp-workflow/
draft: false
kb_aliases:
- LLVM pass 题定位流程
- RegisterPass 标识符
- opt -load 自定义 pass
- .data.rel.ro 虚表 runOnFunction
- c++ exp 函数名修饰
- mangled name 匹配
---

## 一句话结论

LLVM pass pwn 题的服务形态是 `opt -load ./xxx.so -<标识符> ./exp.ll`：先在 `_cxx_global_var_init_*` 里 `RegisterPass` 的 `StringRef` 参数处拿到标识符，再在 `xxx.so` 的 `.data.rel.ro` 虚表最后一项定位 `runOnFunction`（题目逻辑所在），用 gdb 在 `llvm::operator==` 断点观察 pass 期望的函数名（C++ 修饰后的 mangled 形式，如 `_Z10c0deVmMainv`），最后用 C++ 定义同名类/方法让编译器直接生成匹配的 mangled 名来编写 exp——比用 C 再手改 `.ll` 更省事。

## 原理

- **题目形态**：提供 `ld-linux-x86-64.so.2`、`libc.so.6`、`opt-12`、`xxx.so` 和说明文档；选手把 `.ll`/`.bc` 按 base64 编码上传，服务端用 `opt` 加载自定义 pass 处理 IR。漏洞在 `xxx.so`（即 `runOnFunction` 重写的逻辑），攻击面是 `opt` 进程。
- **找标识符**：pass 通过 `RegisterPass<T>` 静态对象注册，构造函数参数是命令行标识符与描述。IDA 里搜 `init`，在 `_cxx_global_var_init_17` 一类函数中可见 `llvm::StringRef::StringRef(&v3, "Co00o0oOd3")` 与 `RegisterPass<...>`，即运行参数 `-Co00o0oOd3`（需先把 `xxx.so` 放入库搜索路径，如 `sudo cp xxx.so /lib`）。
- **找入口**：`FunctionPass` 的虚表在 `.data.rel.ro`，表中依次是析构、`getPassName`、`doInitialization`、`doFinalization`、`print`、`createPrinterPass`、`assignPassManager`、`preparePassManager`、`getPotentialPassManagerType`、`getAnalysisUsage`、`releaseMemory`、`getAdjustedAnalysisPointer`、`getAsImmutablePass`、`getAsPMDataManager`、`verifyAnalysis`、`dumpPassStructure`，最后一项即重写的 `runOnFunction`——点进去就是题目逻辑。
- **gdb 定位期望函数名**：`gdb opt-12`，`set args -load ./xxx.so -<标识符> ./exp.ll`；在 `main` 下断并运行到所有 `llvm::initialize*` 初始化函数结束，`vmmap` 取 `xxx.so` 基址后按 IDA 偏移下断。pass 用 `llvm::Value::getName` 取 IR 函数名、用 `llvm::operator==(StringRef, StringRef)` 与硬编码串比较；随便写一个函数名，在比较处就能同时看到“自己输入的名字”和“期望的名字”（均为 mangled 形式）。对 `isValidOp` 等逐 op 校验的函数同样处理，可一次性收集全部期望函数名。
- **C++ 的优势**：pass 比较的是编译后 mangled 名（`_Z` 开头、长度+类名+函数名+参数类型编码）。用 C++ 定义 `class edoc { void addi(unsigned char, int, int); ... }`，编译器自动生成 `_ZN4edoc4addiEhii`，与题目期望完全一致；C 没有 class，要用 struct 并把 `.ll` 里的 `struct` 改成 `class`，还得 `#include <stdbool.h>` 才有 `bool`。
- **为什么有效**：pass 只按名字识别“指令函数”，名字由语言编译器生成；用同语言同签名声明即可精确命中，不需要手写 IR 或反推修饰规则（但掌握规则可加速核对）。

## 触发条件

- 服务允许提交 `.ll`/`.bc`（通常 base64 编码）并由 `opt -load` 加载题目 pass 运行。
- 能获取/推断题目 `.so`（逆向分析其 `runOnFunction`）与标识符。
- 本机有匹配版本的 `clang`/`opt`（如 clang-12/opt-12），且 `xxx.so` 能被 `-load` 到。

## 利用步骤

1. 在 IDA 搜 `init`，从 `_cxx_global_var_init_*` 的 `RegisterPass` 参数拿到标识符与描述。
2. 将 `xxx.so` 放到库路径（`sudo cp xxx.so /lib`）或使用 `-load ./xxx.so`。
3. 在 `.data.rel.ro` 找到 `vtable`，最后一项即 `runOnFunction`，进入分析题目逻辑（VM/校验/改写）。
4. 用 gdb 在 `llvm::operator==` 下断，传任意函数名，记录两侧字符串，得到入口函数与各指令函数的 mangled 名。
5. 用 C++ 定义与期望 mangled 名一致的类/方法（参数类型按修饰规则核对）。
6. `clang-12 -emit-llvm -S exp.cpp -o exp.ll` 生成 IR。
7. base64 编码 `.ll` 并按要求（常见结尾 `EOF`）提交/`opt -load` 本地复现。

## PoC

```cpp
// 与 pass 期望的 mangled 名一一对应；函数体留空即可
class edoc {
public:
    void addi(unsigned char x, int y, int z) {}
    void chgr(unsigned char x, int y) {}
    void sftr(unsigned char x, bool y, unsigned char z) {}
    void borr(unsigned char x, unsigned char y, unsigned char z) {}
    void movr(unsigned char x, unsigned char y) {}
    void save(unsigned char x, unsigned int y) {}
    void load(unsigned char x, unsigned int y) {}
    void runc(unsigned char x, unsigned int y) {}
};

edoc obj;

int c0deVmMain() { return 0; }
```

```bash
clang-12 -emit-llvm -S exp.cpp -o exp.ll
opt-12 -load ./xxx.so -<标识符> ./exp.ll
```

## 变体与关联

- [[ctf-pwn-llvm-pass-satool-heap-list-stealkey-leak-fakekey-onegadget]]：同为 LLVM pass pwn，题目把堆操作抽象成 `save/takeaway/stealkey/fakekey/run` 指令；本卡聚焦“如何定位并写 C++ exp”的通用流程。
- [[ctf-pwn-llvm-pass-signed-char-weaponlist-negative-index-pointer-overwrite]]：利用 pass 内 `char` 下标回绕写 BSS 指针；入口/函数名的定位方式与本卡相同。
- [[code-analysis-reverse-obfuscation-llvm18-new-pass-manager-minimal-loop]]：LLVM 18 新 PassManager 的编写方法，可用于对照 pass 注册/虚表结构。
- 变体：老式 `FunctionPass` 用 `.data.rel.ro` 虚表；新 PassManager（`llvm::PassInfoMixin`）通过 `PassBuilder` 注册，入口在 `run(Function&, FunctionAnalysisManager&)`，定位方式不同。

## 检测与防御

- 出题/防守视角：pass 不应对 IR 内容做无边界的内存/指针操作；限制 `opt` 以低权限、隔离环境运行上传的 IR；如非必要不要把可执行 `.so` 交给选手逆向。
- 解题视角：先确认 `opt` 的 PIE/RELRO 与 libc 版本，再决定后续利用原语；gdb 观察字符串比较是最快的逆向捷径。
