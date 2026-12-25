---
id: binary-pwn-browser-v8-expose-wasm-flag-flip-reenable-wasm-rwx
title: Chrome 用 --noexpose_wasm 关闭 wasm 时：任意写翻转 libv8.so 全局 FLAG_expose_wasm 重开 wasm，同标签页走 wasm RWX 执行 shellcode
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-flip-flags-expose-wasm-global-reenable-wasm-rwx
tags:
- v8
- browser
- chrome
- wasm
- flag
- arbitrary-write
- rwx
- shellcode
- pwn
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:11:49+08:00'
  notes: 已对照原文核对；--noexpose_wasm 关闭 wasm、IDA 找 FLAG_expose_wasm 全局变量并写 1、obj.constructor->code->text_addr 泄 libv8.so 基址、同标签页复用进程、wasm_function->shared_info->WasmExportedFunctionData->instance+0x68 取 RWX 的步骤均与原文一致，截图地址（text_base 0x7f877001d000、FLAG_expose_wasm 0x7f8770f0a418）一致；原文 exp 为外链未附完整代码；原文无版本号故未设 affected_versions。
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-expose-wasm-flag-flip-reenable-wasm-rwx/
draft: false
kb_aliases:
- --noexpose_wasm
- --no-expose-wasm
- FLAG_expose_wasm
- 重开 wasm
- wasm 禁用绕过
- Builtins_ArrayConstructor
- libv8.so 基址泄露
- WasmExportedFunctionData
- wasm_function shared_info
- wasm RWX shellcode
---

## 一句话结论

当 Chrome 通过 `--js-flags=--noexpose_wasm`（即 `--no-expose-wasm`）关闭 WebAssembly 时，渲染进程里的任意写不必绕过 wasm，而是直接从 V8 内建代码地址泄露 libv8.so 基址，定位 .data 中的全局开关 `FLAG_expose_wasm` 并写 1，把 wasm 重新打开，再在同一标签页（同一渲染进程）里用常规 wasm RWX 路线写 shellcode；新开标签页会起新进程、flag 复位，因此重开与利用必须在同一进程内分两步完成。

## 原理

- `--noexpose_wasm` 不是编译期删除 wasm 支持，而是在进程内把 libv8.so 的全局 bool `FLAG_expose_wasm` 置为 false，JS 侧拿不到 `WebAssembly` 对象。攻击者已在 renderer 内拿到任意读写时，这个全局变量就是普通可写数据。
- 泄露 libv8.so 基址：从 JS 对象链 `obj.constructor` 取到内建构造器的 code 对象，读其 `text_addr`（`Builtins_ArrayConstructor` 的代码地址），减去 IDA/符号中的固定偏移即得 libv8.so 基址。题目构建中 V8 运行在 libv8.so，GOT/ROP 偏移都在该模块内查找（原文示例：`code_text_addr=0x7f8770406dc0` → `text_base=0x7f877001d000`）。
- 定位开关：在 IDA 中搜索字符串 `"FLAG_expose_wasm"`，找引用它的全局变量，得到相对基址的偏移（原文 `FLAG_expose_wasm=0x7f8770f0a418`），`arb_write64(FLAG_expose_wasm, 1)` 即可。
- 重开后的 wasm 利用：创建 wasm 实例后，编译代码位于 RWX 页。按 mark 找到 `wasm_function` 对象，走 `wasm_function->shared_info->WasmExportedFunctionData(data)->instance+0x68` 得到 RWX 区域地址，写入 shellcode 后调用导出函数执行。
- 进程语义是这个技巧的关键：Chrome 会派生子进程，只有被写入 flag 的那个进程内 wasm 才可用；后续新标签页/新子进程的 `FLAG_expose_wasm` 仍是 false，所以两个 exp 页必须在同一标签页先后加载。

## 触发条件

- 攻击者已在 Chrome 渲染进程内获得任意地址读写（本例由 V8 类型混淆漏洞提供），且目标环境用 `--js-flags=--noexpose_wasm` 或 `--no-expose-wasm` 关闭 wasm。
- 目标构建中 V8 位于 libv8.so（或已知 V8 代码所在模块），能获取该模块符号/偏移（版本匹配的 IDA 分析或符号）。
- 需要识别真正执行 JS 的进程：Chrome 会起多个进程，作者环境中是第三个 chrome 子进程（libv8.so）；可通过逐进程附加后读取泄露的 text_addr 处内容是否可识别来判断，也可先创建 wasm 对象观察哪个进程出现 rwxp 内存。
- 无沙箱或 `--no-sandbox` 时最直接；若启用了渲染进程沙箱，单靠改 flag 只能在 renderer 内执行，逃逸仍需其它漏洞。

## 利用步骤

1. 用已有的任意读，沿 `obj.constructor` 取构造函数对象的 code 字段与 `text_addr`，计算 libv8.so 基址。
2. 在匹配版本的 libv8.so 中查 `FLAG_expose_wasm` 的 .data 偏移，加上基址得到变量地址。
3. `arb_write64(FLAG_expose_wasm, 0x1n)` 把开关置 true；确认写的是执行 JS 的那个渲染进程。
4. 在同一标签页加载第二个页面（不得新开标签页），创建 `WebAssembly` 模块/实例，此时 wasm 已可用。
5. 用对象地址原语找到 `wasm_function`，按 `shared_info->WasmExportedFunctionData(data)->instance+0x68` 定位 RWX 页，写入 shellcode，调用导出函数完成执行（原文截图弹出计算器）。

## PoC

原文 exp 为外链 HTML，未在文中给出完整代码。关键操作只有一步：

```javascript
arb_write64(FLAG_expose_wasm, 0x1n);   // FLAG_expose_wasm 为 libv8.so .data 中全局开关地址
```

随后在同一标签页运行标准 wasm RWX 利用页：定位 `wasm_function->shared_info->data->instance+0x68` 的 RWX 区域写入 shellcode 并调用导出函数。偏移随 V8 版本变化，需按目标版本在 IDA 中确认。

## 变体与关联

- 同一思路可推广到其它运行时全局特性开关（如 `FLAG_expose_*`、调试/特性 flag）：拿到任意写后直接改进程内全局 bool，把「功能被关闭」变成「重新可用」，绕过依赖「wasm 不可用」的利用限制。
- 与 [[binary-pwn-browser-v8-arb-rw-libc-environ-stack-rop-mprotect-shellcode]] 互补：两者都以「任意读写」为前提，本卡选择恢复 wasm 获得 RWX，另一卡在无法恢复 wasm 或 free hook 不可用时改走栈 ROP + mprotect。
- wasm RWX 路线本身可参考 [[binary-pwn-browser-j2v8-thehole-map-corruption-wasm-rwx]]、[[binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce]]、[[binary-pwn-browser-v8-wasm-lazycompile-jump-table-start-control-flow-hijack]]。
- 前提漏洞见 [[binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion]]。

## 检测与防御

- 不要把 `--noexpose_wasm`/`--no-expose-wasm` 当作安全边界：它只是进程内开关，renderer 内任意写即可翻转。真正降低风险靠 V8 沙箱、指针压缩、站点隔离与渲染进程沙箱。
- 及时修复提供任意读写的 V8 漏洞；生产环境避免使用 `--no-sandbox`。
- 检测：渲染进程对 libv8.so .data 段（只读段之外的全局变量区）的异常写；页面在同一标签页内先做大量内存操作再创建 WebAssembly 的行为；`FLAG_expose_wasm` 相关符号地址被写入的调试/监控信号；进程出现新的 RWX 页并执行无文件 shellcode。
