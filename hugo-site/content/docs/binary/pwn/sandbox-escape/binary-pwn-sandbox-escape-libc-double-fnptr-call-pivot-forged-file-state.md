---
id: binary-pwn-sandbox-escape-libc-double-fnptr-call-pivot-forged-file-state
title: libc 中带两个连续函数指针调用的函数（fflush/FILE 或 0x32e50）作双跳板：伪造首参结构（lua_State/FILE）先调 mprotect 再跳 shellcode
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: libc-double-fnptr-call-pivot-forged-file-lua-state
tags:
- pwn
- sandbox-escape
- libc
- file-struct
- function-pointer
- call-pivot
- luajit
- mprotect
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1387
  verified_at: '2026-12-19T13:34:05+08:00'
  notes: 已通读原文核对：sub_32E50 反编译骨架（a1[5]>a1[7] 后先 a1[9](a1,0,0) 再 a1[10](a1,v3,v4)）、FILE/fflush 载体、lua_State 固定 0x10000378、text_base+0x56ca0 与 ld_so+0x32e50 均与原文一致；原文未给出该路线完整 PoC（最终 exp 走 jit_State mcode mprotect 路线），卡内已注明，confidence medium；原文未声明受影响版本；dedup 除自匹配外无重复。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-libc-double-fnptr-call-pivot-forged-file-state/
draft: false
kb_aliases:
- 双函数指针调用跳板
- FILE 结构两次函数指针调用
- fflush 双调用
- 连续两次受控调用
- 伪造 lua_State 为 FILE 结构
- mprotect 加 shellcode 两次跳转
---

## 一句话结论

当任意调用原语一次只能完成一次受控跳转、且被调函数第一参数固定为可写的 lua_State*（或其他已知可写结构指针）时，可以在 libc 里找一个“首参作结构体、内部连续做两次函数指针调用”的函数（FILE 相关的 `fflush`，或原文找到的 0x32e50：先 `a1[9](a1,0,0)` 再 `a1[10](a1,v3,v4)`），用任意写把该首参对象伪造成满足条件的内存（`a1[5] > a1[7]` 等），`a1[9]` 放 mprotect 类函数、`a1[10]` 放 shellcode，从而在一次“任意调用”里完成两次受控调用：先 mprotect 页为可执行，再跳到 shellcode。

## 原理

- **为什么需要两次调用**：把 LuaJIT 沙箱逃逸推到执行 shellcode 通常要先让页可执行（mprotect）再跳转，但伪 GCfuncC/lua_CFunction 原语一次只给一次受控跳转，且第一个参数是 lua_State*（不是攻击者随意指定的参数）。
- **借结构体做二次派发**：libc（含 `fflush` 一类 FILE 相关函数）和 C 运行库里很多函数把第一参数当结构体，从结构体字段里取多枚函数指针顺次调用。原文用 IDA 在目标 libc 里找到 0x32e50 处的函数（反编译骨架）：
  ```
  if ( a1[5] > (unsigned __int64)a1[7] ) {
      ((void (__fastcall *)(int64_t *, _QWORD, _QWORD))a1[9])(a1, 0LL, 0LL);   // 第一次调用
      if ( !a1[5] ) return 0xFFFFFFFFLL;
  }
  ...
  if ( ((__int64 (__fastcall *)(int64_t *, __int64, _QWORD))a1[10])(a1, v3, v4) < 0 )  // 第二次调用
      return 0xFFFFFFFFLL;
  ```
- **首参可控**：调用 lua_CFunction 时第一参数就是 lua_State 指针（原文目标内 State 地址固定 0x10000378、无 ASLR），而攻击者有任意写，可直接把 lua_State/GG_State 内存按 FILE 结构布局伪造：让 `a1[5] > a1[7]` 成立（例如 a1[5]=1、a1[7]=0），`a1[9]` 填 mprotect 相关函数（原文复用 luajit 内的 mprotect 部分，text_base+0x56ca0），`a1[10]` 填 shellcode 地址（asaddr）。
- 调用这个 libc 函数（把伪 GCfuncC 的 lua_CFunction 设为 libc_base+0x32e50）即依次触发两次调用：第一次 mprotect 把 asaddr 页变可执行，第二次跳到 asaddr 的 shellcode。
- 原文提到同思路的另一个载体是 FILE 结构体附近的 `fflush`（FILE 里函数指针最多，原文原话：“在 FILE 相关的函数附近，大佬使用了 fflush”）。

## 触发条件

- 已有任意写（能伪造 lua_State/FILE 结构所在内存）与一次任意调用原语（可调用任意函数、首参为 lua_State*）；
- 已知 libc 基址与目标结构体派发函数的偏移（原文目标中 ld.so.1 即 libc）；
- 存在可复用的 mprotect 实现（luajit 内自带 mprotect 相关函数，或 libc 的 mprotect）。

## 利用步骤

1. 泄露 libc/ld.so.1 基址与 luajit text_base（见关联卡）。
2. 用任意写把 lua_State（0x10000378）内存按 sub_32E50 的布局伪造：满足 `a1[5] > a1[7]`；`a1[9] = text_base + 0x56ca0`（mprotect 相关）；`a1[10] = asaddr`（页对齐的 shellcode 页）。
3. 把伪 GCfuncC 的 lua_CFunction 设为 `ld_so_base + 0x32e50`，调用 → a1[9] 先执行（mprotect），返回后 a1[10] 跳到 shellcode。

## PoC

无原文完整 PoC（原文只给出 sub_32E50 反编译与思路；完整 exp 最后走了 jit_State mcode 的 mprotect 路线）。最小骨架：

```c
// 伪造首参（lua_State 当作该结构体）：
//   a1[5] = 1; a1[7] = 0;                  // 满足 a1[5] > a1[7]
//   a1[9] = text_base + 0x56ca0;           // 第一次调用：mprotect 相关
//   a1[10] = asaddr;                       // 第二次调用：shellcode
// 伪 GCfuncC.lua_CFunction = ld_so_base + 0x32e50; 调用之
```

## 变体与关联

- 关联 [[binary-pwn-sandbox-escape-luajit-bytecode-kpri-tvalue-type-confusion-arb-rw-call]]（任意写/任意调用原语）、[[binary-pwn-sandbox-escape-luajit-jit-state-mcode-mprotect-rx]]（另一条路：伪造 jit_State mcode 字段触发 JIT 自带 mprotect）。
- FILE 结构（`fflush` 系列函数）是同一思路的另一载体。

## 检测与防御

- 严格 W^X、限制 mprotect/mmap；沙箱不加载不可信字节码；开启 ASLR 使 lua_State 等首参地址不可预测。
