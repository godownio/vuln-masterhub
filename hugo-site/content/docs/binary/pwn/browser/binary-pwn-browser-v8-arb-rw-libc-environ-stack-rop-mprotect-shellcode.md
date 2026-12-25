---
id: binary-pwn-browser-v8-arb-rw-libc-environ-stack-rop-mprotect-shellcode
title: V8 任意读写且 wasm/free hook 不可用时的栈 ROP 路线：printf GOT 泄 libc→environ 取栈地址→栈上铺 ROP 调 mprotect 执行堆上 shellcode
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-arb-rw-libc-environ-stack-rop-mprotect-heap-shellcode
tags:
- v8
- browser
- chrome
- arbitrary-read-write
- libc
- environ
- rop
- mprotect
- shellcode
- pwn
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:11:51+08:00'
  notes: 已对照原文核对；printf GOT 泄 libc 基址、environ 取栈地址、add rsp 0x78;pop rbx;pop rbp;ret 跳过易失槽、pop rdi/rsi/rdx + mprotect(addr,0x1000,7) + shellcode 的链布局均与原文伪代码一致；ROP 触发时机原文未详述，confidence=medium 合理；原文称 free 函数在 libcbase.so 且释放数据不走该 free，卡片解读为 libv8.so 内部 free 属合理推断（原文表述不明确，复现时需确认）；原文无版本号故未设 affected_versions。
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-arb-rw-libc-environ-stack-rop-mprotect-shellcode/
draft: false
kb_aliases:
- environ 栈地址
- printf GOT 泄露 libc
- mprotect shellcode
- add rsp 0x78 gadget
- chrome 栈 ROP
- free hook 不可用
- libc-2.31.so
- --no-v8-untrusted-code-mitigations
---

## 一句话结论

在 Chrome 渲染进程中拿到任意地址读写后，如果 wasm 被关闭、且对象释放不经过 libc `free`（改 free hook 为 system 无效），可以读取 printf 的 GOT 项求出 libc 基址，再读 libc 全局变量 `environ` 得到栈地址，直接用任意写把 ROP 链铺到该栈区域，调用 `mprotect` 把堆上的 shellcode 页改为 RWX 并跳过去执行。

## 原理

- 以 `--no-sandbox` 运行时 V8 与 libc 同在一个渲染进程，任意读可以直接读已解析的 GOT：`printf` 的 GOT 槽在启动后填的是 libc 中 printf 的真实地址，减去 `libc-2.31.so` 中 printf 偏移即得 libc 基址。
- libc 的全局变量 `environ` 保存指向当前环境/栈区的指针，任意读该变量即得一个可写栈地址，无需栈泄露或栈溢出。
- 该题环境下对象释放走的是 libv8.so 内部的 free 实现，不是 libc `free`，所以「GOT/free hook 改 system」这条常规路线不成立；于是改为「堆上放 shellcode + 栈上放 ROP」。
- 栈上部分槽位在执行过程中会被后续调用覆盖，因此链的前段铺多个 `add rsp 0x78; pop rbx; pop rbp; ret` 作为跳过 gadget，越过这些易失槽位后才能连续 ret 到最终调用；之后是 `pop rdi`（shellcode 地址）、`pop rsi`（0x1000）、`pop rdx`（7）、`mprotect`、`shellcode 地址`。
- `mprotect(shellcode_addr, 0x1000, 7)` 把存放 shellcode 的堆页改为可读可写可执行，返回后跳入 shellcode 执行。原文通过该方式在题目 Chrome 中弹出计算器，证明路线可用；但原文未详述 ROP 链的具体触发时机（哪次函数返回进入链），复现时需按目标版本调试确认，故本卡 confidence 标 medium。

## 触发条件

- 渲染进程内已有任意地址读写（本例来自 V8 类型混淆漏洞），且可多次稳定写（铺链需要大量 write64）。
- 目标使用 libc 且版本可知（原文 `/usr/lib/x86_64-linux-gnu/libc-2.31.so`），能取到 printf、environ、mprotect 与各 gadget 的偏移；libv8.so 基址泄露方式与 wasm 卡相同，可从内建代码地址求得。
- wasm 不可用或不想用 wasm；对象释放不经过 libc free（否则优先 free hook→system 更简单）。
- 必须把链写在真正执行 JS 的渲染进程栈上：作者发现 ROP 出现在带 `--no-v8-untrusted-code-mitigations` 标志的 chrome 子进程中；也可先创建 wasm 对象、观察哪个进程出现 rwxp 内存来定位 JS 进程。

## 利用步骤

1. 任意读 `printf@got`，减 libc printf 偏移得到 libc 基址。
2. 读 `environ` 得到栈地址。
3. 用任意读写把 shellcode 写进堆上一段受控数据区，记录其地址。
4. 从泄露的栈地址起构造 ROP 链：先铺若干 `add rsp 0x78; pop rbx; pop rbp; ret`（以及 `ret` 填充）越过运行时会被覆盖的栈槽，再接 `pop rdi; shellcode_addr; pop rsi; 0x1000; pop rdx; 0x7; mprotect_addr; shellcode_addr`。
5. 用 write64 把链逐 8 字节写入目标栈地址；待控制流进入链后执行 `mprotect` 并将堆页改为 RWX，跳转 shellcode（原文截图弹出计算器）。

## PoC

原文 exp 为外链 HTML，未给出完整代码。链布局（原文伪代码）：

```
add rsp 0x78; pop rbx; pop rbp; ret
add rsp 0x78; pop rbx; pop rbp; ret
……
ret
ret
……
ret
pop rdi; ret
shellcode_addr
pop rsi; ret
0x1000
pop rdx; ret
0x7
mprotect_addr
shellcode_addr
```

说明：`mprotect(void *addr, size_t len, int prot)`；前段跳过 gadget 用于越过运行中被覆盖的栈槽。触发点与具体 gadget/偏移依赖 libc 版本与进程，需现场调试。

## 变体与关联

- 若释放路径经过 libc free，优先走 `free_hook`/GOT 改写为 system 的更短路径；本卡覆盖的是该路线不可用时的替代方案。
- 与 [[binary-pwn-browser-v8-expose-wasm-flag-flip-reenable-wasm-rwx]] 同属「拿到任意读写后如何取得执行」的后半段，两条路线互补：能重开 wasm 时更省事，不能时走本卡的栈 ROP。
- 通用 ROP→mprotect→shellcode 技巧见 [[binary-pwn-rop-mprotect-bss-rwx-read-shellcode]]；堆上 environ 取栈地址的通用做法见 [[binary-pwn-heap-environ-leak-fixed-offset-stack-hijack]]（本卡的区别是入口为浏览器内任意写而非堆漏洞）。
- 前提漏洞见 [[binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion]]。

## 检测与防御

- 修复提供任意读写的 V8 漏洞是第一要务；生产环境不要使用 `--no-sandbox`。
- 启用渲染进程沙箱、CFI/控制流完整性、栈保护与 ASLR；Linux 上尽量避免让大量堆页可写后又被 mprotect 成 RWX。
- 检测：渲染进程读 printf GOT、读 `environ`、对栈区的大量 8 字节写、`mprotect` 对堆页授予 W+X、随后执行非文件映射代码，都是高价值告警组合；关注带 `--no-v8-untrusted-code-mitigations` 等调试标志的异常子进程。
