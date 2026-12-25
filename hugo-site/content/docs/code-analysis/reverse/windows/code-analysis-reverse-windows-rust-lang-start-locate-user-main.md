---
id: code-analysis-reverse-windows-rust-lang-start-locate-user-main
title: Rust（MSVC Windows x64）启动链逆向：mainCRTStartup→lang_start→闭包 vtable→FnOnce::call_once，定位用户 main（文件名__main）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: rust-mswin-lang-start-startup-chain-locate-user-main
tags:
- reverse
- windows
- rust
- pe
- startup
- lang-start
- debugging
- main
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1086
  verified_at: '2026-12-12T19:20:40+08:00'
  notes: 已对照原文全文与15张截图核对启动链各跳：mainCRTStartup→__scrt_common_main_seh→包装main→lang_start→args数组与vtable(+0x28)→lang_start_internal→__rust_begin_short_backtrace→FnOnce::call_once call rcx→test_pro__main；并核对TLS回调cmp edx,3跳过run_keyless_dtors与PE指纹。已修正strip字节特征指令顺序为原文实际的 lea rcx→xor r9d,r9d→call，并将闭包调用按原文局部变量精确化；rustc 1.76.0仅为环境说明，未设affected_versions
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-rust-lang-start-locate-user-main/
draft: false
kb_aliases:
- Rust 逆向 main 定位
- rustc 程序启动流程
- std::rt::lang_start
- lang_start_internal vtable +0x28
- 文件名__main
- FnOnce::call_once call rcx
- Rust PE 识别
---

## 一句话结论

Windows x64 Rust（MSVC 工具链）程序的入口并不是开发者写的 `fn main`：PE 入口 `mainCRTStartup` → `__scrt_common_main_seh` → 编译器生成的 `main` 先调用 `std::rt::lang_start`，把用户 main（符号名形如 `<crate>__main`）作为第一个参数传入；随后 `std::rt::lang_start_internal` 经闭包 vtable 偏移 `+0x28` 处的函数指针进入 `std::rt::lang_start::{{closure}}`，再经 `__rust_begin_short_backtrace` → `core::ops::function::FnOnce::call_once` 里的 `call rcx` 才真正执行用户 main。逆向时按这条链或直接搜 `_ZN3std2rt10lang_start` 符号与 `lea rcx, <crate>__main` 特征即可快速定位。

## 原理

- **入口与 CRT 链**：PE OptionalHeader 的 AddressOfEntryPoint 指向 `mainCRTStartup`。它先 `call __security_init_cookie`，再 `jmp __scrt_common_main_seh`；后者初始化 CRT（`__p___argv`/`__p___argc`/`_get_initial_narrow_environment`），然后 `call main`（编译器生成的包装 main，而非用户 main）。
- **包装 main → lang_start**：包装 main 形如 `lea rcx, <crate>__main; mov r8, envp; movsxd rdx, argc; xor r9d, r9d; call std::rt::lang_start::<hash>`。即用户 main 地址作为第 1 参数（rcx），argc/argv/envp 随后。`<crate>__main` 是 rustc 给用户 `fn main` 生成的符号（crate 名 + `__main`）。
- **lang_start → lang_start_internal**：`std::rt::lang_start` 把 main 指针、argc、argv 写入栈上 args 数组（main 指针会写两份），再以 args 地址和第 2 参数——`impl<closure_env, Fn>::vtable` 数组地址——调用 `std::rt::lang_start_internal`。
- **lang_start_internal 的运行时初始化**：先把 `std::sys::windows::stack_overflow::vectored_handler` 用 `AddVectoredExceptionHandler` 挂到 SEH 链，`SetThreadStackGuarantee(0x5000)` 设置栈保证；随后 `Thread::set_name("main")`、`Thread::new`、`thread_info::set` 初始化主线程信息。
- **闭包调用**：初始化完成后执行 `mov rcx, [rbp+var_48]`（args 地址）、`mov rax, [rbp+var_40]`（vtable 地址）、`call qword ptr [rax+0x28]`，即调用 vtable 偏移 +0x28 处的函数指针 `std::rt::lang_start::{{closure}}`；该闭包从 args 取出 main 指针，调用 `__rust_begin_short_backtrace` → `core::ops::function::FnOnce::call_once`，在 `call_once` 中执行 `call rcx`，此时 rcx 就是 `<crate>__main`，用户代码开始运行。
- **TLS 回调**：Rust 程序 PE 带 TLS 目录，回调为 `std::sys::windows::thread_local_key::on_tls_callback`；它根据回调 reason（DLL_PROCESS_DETACH 等，第二个参数是否等于 3）决定是否执行 `run_keyless_dtors`，属于 Rust 线程本地存储清理逻辑，一般不影响 main 定位，但可作为 Rust 指纹。
- **PE 指纹（rustc 1.76, x64 MSVC）**：File Info 显示 Microsoft Visual C++ 8.0；FileAlignment 为 0x200（比常见 C/C++ 的 0x400/0x1000 小，Rust 为减小编译体积所做）；导入 `api-ms-win-crt-runtime-l1-1-0.dll`、`api-ms-win-crt-math/stdlib/locale/heap` 等 UCRT 转发 DLL；存在 TLS Directory；`.text/.rdata/.data/.pdata/.reloc` 节区无明显额外 Go 风格节区。

## 触发条件

- 目标为 Windows x64 Rust 程序（MSVC 工具链，本文为 rustc 1.76.0 编译的 debug 版 Hello World）。
- 保留符号（未 strip）时可直接按 demangle 名搜索；strip 后需按调用链/字节特征定位。
- 版本相关偏移（如 vtable 的 `+0x28` 槽位、栈上 args 布局、函数名 hash）可能随 rustc 版本变化，不能跨版本硬套。

## 利用步骤

1. **PE 识别**：查看 File Info（VC++ 8.0）、Data Directories 是否有 TLS、FileAlignment 是否为 0x200、导入表是否含 `api-ms-win-crt-*`；这些组合基本可判定为 Rust/MSVC 程序。
2. **找 TLS 回调**：读 TLS Directory 的 AddressOfCallBacks 数组，得到 `std::sys::windows::thread_local_key::on_tls_callback`；动态跟随时该回调通常在上一个判断处跳走，不执行 `run_keyless_dtors`。
3. **从入口到包装 main**：在入口 `mainCRTStartup` 下断，单步到 `__scrt_common_main_seh` 的 `call main`；进入后可看到 `xor r9d, r9d` 等 lang_start 调用前的参数准备。
4. **锁定 lang_start 与用户 main**：在包装 main 中找 `lea rcx, <crate>__main` 和 `call std::rt::lang_start::<hash>`，rcx 即用户 main 地址（符号 demangle 后为 `<crate>::main`）。若符号被 strip，可在入口附近搜 `48 8D 0D ?? ?? ?? ?? 45 31 C9 E8 ?? ?? ?? ??`（`lea rcx,[rip+...]` + `xor r9d,r9d` + `call`）或搜 `_ZN3std2rt10lang_start` 的调用 xref。
5. **验证闭包链（可选）**：跟进 `lang_start_internal`，观察 `mov rax, [vtable]; call qword ptr [rax+0x28]`，再依次跟进 `__rust_begin_short_backtrace` → `FnOnce::call_once` → `call rcx`，确认 rcx 与第 4 步的 main 一致。
6. **直接下断**：也可在 `core::ops::function::FnOnce::call_once` 的 `call rcx` 或 `<crate>__main` 符号处下断，命中后即为用户 main 入口，跳过所有运行时初始化噪音。

## PoC

```rust
// 被测程序（rustc 1.76.0，x86_64-pc-windows-msvc，debug）
fn main() {
    println!("Hello World");
}
```

```asm
; 包装 main（节选，地址随编译变化）
main proc near
    sub     rsp, 28h
    mov     r8, rdx                 ; envp
    movsxd  rdx, ecx                ; argc
    lea     rcx, test_pro__main     ; 用户 main
    xor     r9d, r9d
    call    _ZN3std2rt10lang_start17h09171374b7c116e9E
    add     rsp, 28h
    retn
main endp

; lang_start_internal 末尾（节选）
mov     rcx, [rbp+var_48]           ; args 数组地址
mov     rax, [rbp+var_40]           ; vtable 数组地址
call    qword ptr [rax+28h]         ; -> std::rt::lang_start::{{closure}}

; FnOnce::call_once 末尾（节选）
call    rcx                         ; 这里才真正进入 <crate>__main
```

```text
# 符号/特征检索（IDA/Ghidra）
_ZN3std2rt10lang_start
<crate>__main
48 8D 0D ?? ?? ?? ?? 45 31 C9 E8 ?? ?? ?? ??   ; lea rcx, main; xor r9d,r9d; call lang_start
```

## 变体与关联

- **rustc 版本差异**：不同版本的 `lang_start`/`lang_start_internal` 实现、vtable 布局（`+0x28` 项）、args 数组结构可能变化；本文为 rustc 1.76.0。跨版本应先在目标上验证调用链，再套偏移。
- **release 构建**：优化可能内联/重排部分包装代码，但 `mainCRTStartup → __scrt_common_main_seh → main → lang_start → 用户 main` 的主链仍在；可通过符号或 `call rcx` 处断点定位。
- **strip 符号**：无法按名称搜索时，用 TLS/PE 指纹 + `lea rcx` + `xor r9d,r9d` + `call lang_start` 字节特征 + `FnOnce::call_once` 的 `call rcx` 形态定位；也可按 `.pdata` 异常表与函数边界辅助。
- **与其他语言对比**：Go 程序会增加额外节区且有 `runtime.main` 链；Rust 不增加明显节区，但 TLS 回调 + UCRT 转发导入 + FileAlignment 0x200 是较好指纹。
- **关联**：Rust 恶意样本分析时，定位用户 main 后可继续按字符串/导入表（如 `CreateRemoteThread`、`VirtualAlloc`）与配置解密逻辑展开；Rust 的 panics/unwind 函数（`core::panicking`、`rust_begin_unwind`）也可作为语言识别特征。

## 检测与防御

- **样本识别**：安全产品/分析师可用“VC++8.0 链接器版本 + FileAlignment 0x200 + TLS 目录 + `api-ms-win-crt-*` 导入 + Rust demangle 符号”组合判定 Rust 编译产物；Rust 恶意软件常 strip 符号，需结合代码特征。
- **分析对抗**：Rust 程序 strip 后仍保留启动链与 TLS 回调，可通过本文调用链稳定定位 main；样本若加壳/混淆，应先脱壳再按 PE 指纹与 `lang_start` 特征分析。
- **版本适配**：把 rustc 版本指纹（链接器版本、CRT 导入、启动链形态）纳入分析脚本，避免跨版本硬编码 vtable/偏移。
- **防御视角**：该知识本身不是漏洞；对防守方而言，识别 Rust 程序有助于快速归类样本、定位真正的业务逻辑入口，减少在运行时初始化代码上的分析耗时。
