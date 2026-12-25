---
id: web-generic-xss-emscripten-linear-memory-buffer-overflow-static-string-innerhtml
title: Emscripten WASM 线性内存缓冲区溢出覆写相邻「静态可信」字符串：EM_ASM 的 innerHTML 把用户输入原样渲染 → DOM XSS
type: scenario
domain: web
path: web/generic/xss
technique: wasm-linear-memory-buffer-overflow-overwrite-static-string-innerhtml-xss
tags:
- xss
- dom-xss
- wasm
- webassembly
- emscripten
- linear-memory
- buffer-overflow
- memory-corruption
- client-side
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1383
  verified_at: '2026-12-19T11:33:36+08:00'
  notes: 已对照原文 4.1 节核对：bof/bof1/bof2、strcpy、EM_ASM innerHTML 代码与原文一致；原文仅给代码与'可能允许XSS'说明、未附弹窗回显，卡已标 confidence medium 并注明；dedup 判 new 核实无同链（相关候选 sink 为格式化字符串任意读写/读常量）。
url: /docs/web/generic/xss/web-generic-xss-emscripten-linear-memory-buffer-overflow-static-string-innerhtml/
draft: false
kb_aliases:
- Buffer Overflow -> XSS
- WASM 缓冲区溢出 XSS
- Emscripten 线性内存溢出 XSS
- WASM 相邻变量覆盖
- EM_ASM innerHTML XSS
- strcpy 溢出覆盖静态字符串
---

## 一句话结论

Emscripten 编译到 WebAssembly 的代码里，线性内存只存局部/全局变量（不存返回地址和 Canary）；若一处 `strcpy` 溢出恰好覆盖相邻的另一个缓冲区（开发者当作「硬编码静态可信字符串」、不做任何编码就写进 DOM），攻击者对 p2 的 GET/POST 输入超长写入就能把它改写成自己的内容，随后 `EM_ASM` 用 `Pointer_stringify` 把该变量写进 `innerHTML` —— 用户输入被当成「可信常量」渲染，构成 DOM XSS。

## 原理

- **WASM 线性内存布局**：Emscripten 用线性内存存放局部变量、全局变量、静态数据（类似 GCC 用虚拟内存，但按索引寻址）；与 GCC 不同，执行环境（wasm 执行栈/运行时）自己管理返回地址和 Canary，线性内存里没有这些控制数据。好处是溢出不会改指令地址；坏处是任何相邻的局部/全局变量都有被溢出的可能。
- **触发代码**：`bof(char *p1, char *p2)` 中声明相邻的 `char bof1[16]; char bof2[16];`，两个都 `strcpy`。`p1` 是 JavaScript 侧给定的硬编码静态字符串（开发者认为它安全，不做清理或编码），`p2` 来自 GET/POST 用户请求。
- **为什么溢出能打到 DOM 信任点**：编译布局里 `bof2` 与 `bof1` 连续存放，`strcpy(bof2, p2)` 未限长；超长 `p2` 越界写入相邻的 `bof1`，把「静态字符串」覆盖成攻击者文本。之后 `EM_ASM({ document.getElementById("XXS").innerHTML = Pointer_stringify($0,$1); }, bof1, strlen(bof1));` 把 bof1 转成 JS 字符串赋给 `innerHTML`——因为它本应是安全的静态内容，开发者没做任何 HTML 编码 → 注入 HTML/脚本。
- **为什么成立**：WASM 运行时只检查访问地址是否落在线性内存总范围内，不管 C 数组边界；C 层的 `strcpy` 缺边界检查在 wasm 里依旧存在，只是后果从「控制流劫持」变为「相邻变量/数据被改写」。一旦被改写的变量又被送进 `innerHTML` 这类 sink，就变成 XSS。
- **布局依赖**：`bof1`/`bof2` 的相邻关系与先后顺序由编译器决定（原文示例假设 bof2 紧邻 bof1）；实际利用要先按目标 `.wasm` 的 `wasm2wat`/内存布局确认偏移。原文未贴最终弹出 alert 的回显。

## 触发条件

- 目标是用 Emscripten 编译、在浏览器中运行的 C/C++ WebAssembly 程序（页面侧有 Emscripten 胶水代码）。
- 程序中有可被用户输入触发的缓冲区溢出（如不限长度的 `strcpy`），且溢出能覆盖到另一个会被送进 DOM/JS sink 的变量。
- 被覆盖的变量会被无 HTML 编码地写进 `innerHTML` 等危险 sink（原文：经 `EM_ASM` 的 `Pointer_stringify` + `innerHTML`）。
- 攻击者能控制 GET/POST 传入的字符串（即 p2）。

## 利用步骤

1. 审计目标 Emscripten 产物的 C 源码/导出函数：找 `strcpy`/`memcpy`/`sprintf` 等不限长写入，以及相邻的、被 `EM_ASM`/JS 互操作读取的缓冲变量。
2. 区分输入来源：哪些来自 GET/POST（p2 可控），哪些是硬编码「静态可信」字符串（p1，被假定安全）。
3. 构造超长 p2：正常前缀 + 覆盖 bof1 的恶意 HTML/脚本（如 `<img src=x onerror=alert(1)>`），让 bof1 的内容变成 payload。
4. 触发后续 `EM_ASM`/`Pointer_stringify` 把 bof1 写进 `innerHTML` 等 DOM sink，浏览器把 payload 当 HTML 解析执行。
5. 原文环境用 `emcc` 编译成 .html/.js/.wasm 三件套，本地 Web 服务器托管验证。

## PoC

原文示例（C）：

```c
extern void bof(char *p1, char *p2)
{
    char bof1[16];
    char bof2[16];
    strcpy(bof1, p1);   // p1：JS 侧硬编码静态字符串，源码认为可信
    strcpy(bof2, p2);   // p2：来自 GET/POST 的用户输入，未限长
    EM_ASM({
        document.getElementById("XXS").innerHTML = (Pointer_stringify($0, $1));
    }, bof1, strlen(bof1));
}
```

说明：`bof1`/`bof2` 的相邻顺序与偏移以实际编译结果为准（用 `wasm2wat`/调试确认）；原文未贴最终弹窗回显，本会话未编译执行。

## 变体与关联

- 关联：[[web-generic-wasm-unchecked-index-linear-memory-write]]（同为 wasm 线性内存越界写：JS 传越界下标覆盖相邻变量；本卡是从 C 输入出发、经 `strcpy` 溢出覆盖后被 DOM sink 消费 → XSS）、[[web-generic-wasm-exported-memory-secret-read]]（同源 JS 读线性内存里的敏感常量）。
- 同一论文的下一招：[[web-generic-xss-wasm-indirect-call-function-pointer-emscripten-run-script-eval]]（间接调用/函数指针劫持 → eval → XSS/RCE）。
- 变体：把 `innerHTML` 换成 `document.write`/`eval` 等其它 sink；把 `strcpy` 换成 `sprintf`/`memcpy`/越界下标写等 C 层内存破坏；任何「被假定可信的变量」送去 HTML 渲染的用法同理。
- 边界：要求 C 层存在可触发溢出；WASM 不把返回地址/Canary 放线性内存，此类溢出通常只改数据，不等于任意代码执行或控制流劫持。

## 检测与防御

- **检测**：对 wasm 源码做 C 层缓冲区安全检查（`strcpy`/`sprintf`/`memcpy` 是否限长）；审计经 `EM_ASM`/`Pointer_stringify` 进入 DOM 的数据流；编译部署时用 `-s SAFE_HEAP=1`/ASan 可抓到越界写。
- **防御**：面向用户输入的拷贝做长度限制（`strncpy`/`snprintf`/显式边界检查）；进入 DOM 前做 HTML 编码（不用 `innerHTML`，或改用 `textContent`）；不把「静态字符串」当成经过验证的信任标记；CI 中用 Clang 静态分析 / AddressSanitizer（wasm ASan）检出越界。
