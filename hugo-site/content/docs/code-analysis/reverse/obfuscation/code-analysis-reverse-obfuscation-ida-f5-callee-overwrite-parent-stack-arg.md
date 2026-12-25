---
id: code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg
title: x86 子函数用 esp 偏移改写父函数栈上参数：wrapper 第二次 printf 输出被改，IDA F5 无法反编译 func 而 wrapper 伪代码看不出痕迹
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ida-f5-callee-overwrite-parent-stack-arg
tags:
- reverse
- ida
- hex-rays
- decompiler-deception
- obfuscation
- anti-analysis
- x86
- stack-args
- patch
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1325
  verified_at: '2026-12-16T15:59:24+08:00'
  notes: 已对照原文与图 08-13 核对：func 内 3 个 getchar 调用 NOP 后，在 NOP 区写 add esp,24h; push 2; sub esp,20h（img11），gdb 中 esp=0xffffcfb0、[ebp+0x8]=0xffffcfd0 -> 0x1（img09/10），偏移 0x20 计算成立；运行输出 12（img12），IDA F5 对 func 失败、func_wrapper 伪代码仍为 printf/%d a1; func(); printf/%d a1（img13）看不出来。PoC 与原文一致；无 CVE、无版本；dedup rec=new，top 候选为 esp 非对齐压栈假参数（不同机制），非同链。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg/
draft: false
kb_aliases:
- 子函数改父函数参数
- callee 修改 parent stack arg
- add esp push sub esp 改写上层参数
- 混淆 IDA F5 父函数参数
- 栈参数跨函数篡改
---

## 一句话结论

x86 cdecl 下父函数参数存放在栈上且调用后继续复用：把子函数 `func()` 里 3 个 `call getchar` patch 成 NOP 留出空间，算出子函数内 esp 到父函数参数槽的偏移（`0x20`），在子函数里插入 `add esp, 0x24; push 2; sub esp, 0x20`（净 esp 不变）把父函数 `func_wrapper` 的栈参数 `num` 从 1 改成 2——运行后 `func_wrapper` 两次 `printf("%d", num)` 输出 `1` 和 `2`，而 IDA F5 打不开 `func`、对 `func_wrapper` 的反编译仍显示 `a1` 未被修改（`printf("%d",a1); func(); printf("%d",a1);`），看不出任何篡改痕迹。

## 原理

- **x86 栈参数共享内存**：`func_wrapper(int num)` 的参数 `num` 位于 `[ebp+8]`；调用 `func()` 后 `func_wrapper` 继续读栈上同一槽位做第二次 `printf`。`func` 的栈帧与父函数参数槽是同一块内存，子函数用 esp 相对寻址即可改写它。
- **patch 步骤与偏移计算**（原文）：
  1. 源码 `func_wrapper(int num){ printf("%d",num); func(); printf("%d",num); return 2; }`，`func(){ getchar(); getchar(); getchar(); return 1; }`；目标：两次 `printf("%d", num)` 输出不同值；
  2. patch1：`func` 中 3 个 `call _getchar`（各 4 字节）改成 NOP，留出写汇编的空间（img08）；
  3. patch2：gdb 断在 `func_wrapper` 的 `printf("%d",num)` 参数入栈前（`0x8048460 <func_wrapper+9>: push [ebp+0x8]`）看到 `[ebp+0x8] = 0xffffcfd0 -> 0x1`（参数 num 地址）；跟进 `func()` 的 NOP 区，此时 `esp=0xffffcfb0`（`push ebp; mov ebp,esp; sub esp,8` 之后）；算出 esp 距父函数参数偏移 `0xffffcfd0 - 0xffffcfb0 = 0x20`；
  4. patch3：在 `func` 的 NOP 区写入 `add esp, 24h; push 2; sub esp, 20h`：
     - `esp + 0x24` 使 `push 2` 正好落在 `0xffffcfd0+4` 写前 4 字节到 `0xffffcfd0`（父参数槽）→ 值变为 2；
     - `sub esp, 0x20` 把 esp 还原，不影响后续 `leave; retn` 与返回值 `mov eax,1`；
  5. 运行：原输出 `11` 变成 `12`（img12 终端 `./xxx.bak.bak` 打印 12）。
- **为什么 IDA 看不出**：`func` 中 `add esp,0x24` / `sub esp,0x20` 与 `push` 混合破坏了 F5 的栈模型（IDA 无法对 `func` 反编译）；而 `func_wrapper` 的伪代码仍是 `printf("%d",a1); func(); printf("%d",a1); return 2;`（img13），看起来 `a1` 从未被赋值，完全看不出 `func()` 内部改了父函数的参数。
- **本质**：利用 cdecl 栈参数在 callee 执行期间仍在栈上可寻址、且 callee 可任意修改父帧内存，制造「函数调用前后同一变量值悄悄改变」的反编译盲区。

## 触发条件

- x86 32 位 cdecl 程序（原文 `gcc -m32`），父函数把参数放栈上并在调用之后继续复用（未拷入寄存器/局部变量）；
- 子函数内有可 NOP 掉的指令（原文 3 次 `getchar()`）或可写空间，且已知/可测子函数内 esp 与父参数槽的偏移；
- 分析者只看静态 F5（且 IDA 对新插入的 esp 运算无法反编译出原意），不做动态对比。

## 利用步骤

（混淆者视角）

1. 编译源码，`main` 调用 `func_wrapper(1)`；
2. IDA 打开 `func`，把 3 个 `call _getchar` NOP 掉；
3. gdb 在 `func_wrapper+9`（`push [ebp+0x8]`）记录参数槽地址 `0xffffcfd0`（值 1）；进入 `func` 的 NOP 区记录 `esp=0xffffcfb0`，偏移 `0x20`；
4. 在 `func` 的 NOP 区写入：`add esp, 24h; push 2; sub esp, 20h`（净 esp 变回原值），后接 nop 填充、`mov eax,1; leave; retn`；
5. 运行验证输出由 `11` 变 `12`；
6. 用 IDA 重新打开：`func` 无法 F5（栈不平衡），`func_wrapper` F5 仍显示 `printf("%d",a1); func(); printf("%d",a1);` 无异常。
7. 分析者视角：F5 对某个被调函数失败/栈不平衡时，别只看调用方伪代码；调试时在子函数返回前后各看一次父参数槽内存是否变化，或对 `add esp, imm / push / sub esp, imm` 这种净 esp 不变的序列保持警觉。

## PoC

```asm
; func() 原形（gcc -m32）：
;   push ebp; mov ebp, esp; sub esp, 8
;   call getchar        ; x3（patch 成 NOP 留空间）
;   mov eax, 1; leave; retn
;
; patch 后在 func 中插入（内层 esp = 父参数槽 - 0x20）：
add     esp, 24h        ; esp 指向父参数槽 + 4
push    2               ; 把 2 写到父函数 func_wrapper 的参数槽 [ebp+8]
sub     esp, 20h        ; 恢复 esp，净变化为 0
nop
nop
nop
nop
mov     eax, 1
leave
retn
```

```c
// func_wrapper 的 F5 结果（IDA 看不出被改过）
signed int __cdecl func_wrapper(int a1)
{
  printf("%d", a1);
  func();
  printf("%d", a1);
  return 2;
}
// 实际运行输出: 12（原本 11）
```

## 变体与关联

- 变体：同法可改父函数的其它栈槽（局部变量、返回地址、其它参数）或祖父函数更深的槽；结合递归函数/随机条件可让栈回溯更复杂（原文总结提到递归函数与内联汇编的设想，未展开实测）。
- 关联：[[code-analysis-reverse-obfuscation-ida-f5-flat-func-push-to-sub-esp-arg-reuse]]（同文第一招：patch push→sub esp 复用参数槽让 F5 显示 vuln(v3)）、[[code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args]]（esp 非对齐压栈令 F5 显示假参数）、[[code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk]]（栈不平衡压制 F5）。
- 边界：编译器优化（参数放寄存器/不重用栈槽）或加栈保护时不适用；动态调试逐条看 esp 即可发现 `add esp,24h/push 2/sub esp,20h` 的净零操作；F5 若修复对 func 的识别也会暴露。

## 检测与防御

- 分析侧：发现某函数 F5 报错/栈不平衡（如本例 `func`）且其调用方 F5 看起来毫无异常时，单独动态跟踪该函数：看 `add esp / sub esp / push` 的净效果是否对调用方栈帧写入；比对调用前后父参数槽的内存值；用 patch diff 看 NOP 区是否被写入指令。
- 工具侧：可用 IDAPython 扫描「`add esp, imm` + `push imm` + `sub esp, same imm`（净零）」这类改写栈的序列并标注；阻断/告警 F5 失败函数的可疑栈指针操作。
