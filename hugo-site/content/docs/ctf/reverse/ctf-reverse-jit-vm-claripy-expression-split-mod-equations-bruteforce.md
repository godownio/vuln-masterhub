---
id: ctf-reverse-jit-vm-claripy-expression-split-mod-equations-bruteforce
title: JIT 型 VM 逆向：munmap 时机抓生成的 x64 或按字节码语义用 claripy 重建表达式，把 XOR 链拆成独立模方程后按 hex 分块 2^32 爆破
type: scenario
domain: ctf
path: ctf/reverse
technique: jit-vm-claripy-expression-mod-equation-bruteforce
tags:
- reverse
- vm
- jit
- symbolic-execution
- claripy
- modular-equation
- bruteforce
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1131
  verified_at: '2026-12-13T07:53:31+08:00'
  notes: 已对照原文全文与23张图片核对：原文VM字节码转x64、munmap处dump思路、claripy BVS v1..v5与opcode模拟(F0 add/F1 sub/F2 mul/F3 xor/F6 mod/F7 push/F8输出)及打印的多项式%P异或常量表达式、5个模方程拆分、hex 8字符按uint32拆v1/v2后2^32爆破、v3/v4/v5顺序求解均一致；卡片未写入已解出变量/flag片段(原文输出3cfbaf5f9a18382aa23}等未保留)；标题/别名/正文无比赛名
url: /docs/ctf/reverse/ctf-reverse-jit-vm-claripy-expression-split-mod-equations-bruteforce/
draft: false
kb_aliases:
- JIT VM 逆向
- munmap dump 生成代码
- claripy 表达式重建
- 模方程分段爆破
- XOR 链拆方程
- hex 分块爆破
- 64 位栈式 VM
---

## 一句话结论

VM 型 crackme 把字节码转换成 x64 机器码执行时，可以断在 `munmap` 释放 JIT 缓冲区处 dump 生成的汇编，或直接按反编译出的 opcode 语义用 claripy 对输入建符号变量、逐条模拟得到校验表达式；当最终结果形如"若干多项式取模项与常量异或"时，把每一项与对应常量相等作为充分条件拆成独立模方程，再利用输入是 hex 字符串（每 8 个字符 = 两个 32 位变量）把每个方程化为 2^32 量级的爆破，逐段求出各变量后拼回明文。

## 原理

- **JIT-VM 的形态**：程序内嵌一套字节码，运行时把字节码翻译成 x64 机器码再执行；校验逻辑分散在 opcode 语义里，静态直接看机器码是生成的、无法直接对应输入。
- **两条提取路径**：（1）在 JIT 内存被 `munmap` 释放的位置下断点/记录参数，dump 刚生成的 x64 指令；（2）逆向 opcode 分发器，把语义（栈式加减、乘法（含自乘）、按表异或、取模、压栈/出栈）在新写的 Python 模拟器里实现，用 claripy 的 `BVS` 表示 5 个 64 位输入变量，逐步执行得到最终的符号表达式。
- **表达式结构**：本题输出形如 `(((v2*a + v1*v2*b - v1*v1*c) % P) ^ C1) ^ (((v1*d + v2*e + v1*v1*f) % P) ^ C2) ^ ...`，即每个输入变量对参与的多项式先 `% P`（P 为 32 位素数），再与常量异或后串联。模拟器打印出的表达式即可看出分组。
- **拆方程（充分条件）**：若每项 `(多项式 % P)` 恰等于其异或常量 C_i，则该项与 C_i 异或为 0，整条 XOR 链结果为 0（校验通过）。据此把 5 个未知量拆成 5 个独立模方程；这是充分而非必要条件，但对本题恰好可解。
- **hex 分块降低复杂度**：输入是十六进制字符串，按 8 字符一组切分并 `uint32` 成对解释，因此每个 64 位变量只由 4 字节字符构成，取值范围可枚举 2^32 个 8-hex 组合；C 里用 `any_conv(x, buf)` 把计数 x 写成 8 位十六进制再按 `*(uint32*)&buf` 拆成两个变量，代入前两个方程即可在可接受时间爆出 v1/v2；v3 只需在 v1 已知时代入方程 3，再顺次解 v4、v5。
- **为什么可行**：校验函数对输入做了"分组独立"设计（每对方程只涉及相邻变量，后面的方程只依赖前面已求出的变量），没有跨组非线性耦合；白盒/VM 只是增加语义恢复成本，不改变方程可解性。

## 触发条件

- 目标是 VM/字节码或 JIT 保护的逆向题，输入为固定格式（本例十六进制字符串），校验结果由 64 位变量上的多项式和取模/异或组合判断。
- 能拿到 opcode 语义（反编译/调试/日志）或 JIT 生成的代码（`munmap` 处 dump）。
- 校验表达式的 XOR 链可按常量分组，且每组只依赖少量变量；输入按 4/8 字节分块后每块搜索空间可枚举（如 2^32）。
- 校验方程之间存在可顺序求解的依赖关系（先 v1/v2，再 v3，再 v4/v5）。

## 利用步骤

1. **定位 VM 与输入**：确认程序把字节码翻译执行，输入被切成多个 64 位/32 位变量（本例 `v1..v5`）。
2. **提取语义**：在 JIT 缓冲区 `munmap` 处下断点 dump 生成汇编，或直接按 opcode 分发器逐指令实现 Python 模拟器（栈式 add/sub、mul（自乘分支）、xor 表、mod P、push/pop、输出）。
3. **符号化重建**：用 claripy `BVS('vN', 64)` 表示输入，模拟执行到输出，打印最终符号表达式。
4. **拆方程**：把表达式按 `% P` 项与异或常量配对，令每项 `% P == C_i`，得到独立模方程（充分条件）。
5. **利用输入格式爆破**：把 hex 输入按 8 字符一组写成计数器的格式化串，按 `uint32` 拆成两个变量，先枚举前两组变量代入前两个方程；再依次解后续变量。
6. **拼接验证**：把各段拼回明文（注意大小端），回代完整校验确认；必要时用 Z3 对整组方程求解以处理枚举量过大的情况。

## PoC

```c
/* 按原题结构：把 32 位计数写成 8 位 hex，再按 uint32 拆成两个变量 */
#define P 0x5e2f4391
void any_conv(char *p, uint32_t n) {
    const char *t = "0123456789abcdef";
    for (int i = 0; i < 8; i++) { p[7 - i] = t[n % 16]; n /= 16; }
}
for (uint32_t x = 0; ; x++) {
    char buf[9] = {0}; any_conv(buf, x);
    uint64_t v1 = *(uint32_t *)&buf[0], v2 = *(uint32_t *)&buf[4];
    if (((v2*0x58 + v1*v2*0x6 - v1*v1*0x3) % P) == C1 &&
        ((v1*0x11 + v2*0xd + v1*v1*0x2) % P) == C2) {
        printf("%s\n", buf); break;     /* 前 8 个字符 */
    }
}
/* v3、v4、v5 同理：分别以 v1、v3、v4 已知为前提逐段爆破 */
```

```python
# 符号表达式重建（claripy，变量为 5 个 64 位输入）
from claripy import BVS
v = [BVS(f'v{i}', 64) for i in range(1, 6)]
# ... 按 VM 语义模拟 add/sub/mul/xor/mod 后得到 res 表达式 ...
# res 形如 ((poly1 % P) ^ C1) ^ ((poly2 % P) ^ C2) ^ ...
# 令 poly_i % P == C_i 拆成独立方程，再按 hex 分块枚举
```

说明：P、系数与常量来自目标二进制（原文为 `0x5e2f4391` 及若干 32 位常量），实际的已解出变量值属于 flag 片段未列入本卡；原文用 C 程序在本地完成爆破，未展示完整 flag 截图。

## 变体与关联

- **同类 VM 逆向**：`[[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]`（三元组 opcode，可逆性手撕或 Z3 正向）、`[[ctf-reverse-vm-opcode-low2-format-high6-dispatch]]`（opcode 编码格式还原）、`[[ctf-reverse-vm-tea-interpreter-recovery]]`（VM 内识别 TEA）、`[[ctf-reverse-vm-encryptor-core-context-two-stage-inverse]]`。
- **同类方程求解**：`[[ctf-reverse-batch-funcn-linear-equations-idapython-z3]]`（批量函数线性方程）、`[[ctf-reverse-angr-constraints-avoid-path-explosion]]`（约束求解）。
- **变体**：XOR 链无法按常量拆分时（多项式之间交叉耦合），需要整体交给 Z3 或做代数消元；输入不是 hex 分块而是逐字节校验时，改用按字节爆破或插桩侧信道；JIT 用双缓冲/多次生成的，需在每个 `munmap`/生成点都下断点。
- **边界**：校验使用密码学哈希、方程跨组强耦合或每块搜索空间超出枚举能力时，本手法失效。

## 检测与防御

- **出题/实现视角**：避免"分组独立 + 每项与常量异或"的可分离校验；把各分组的中间结果再混合（哈希、跨组乘法）或将输入切分粒度改小；不要把输入限定为 hex 以便枚举。
- **分析视角**：先用调试器在 JIT 生成/释放点确认代码生成路径，再决定是 dump 汇编还是直接模拟字节码；符号模拟时保留原始输入变量副本，避免被覆盖后无法回溯。
- **检测信号**：样本进程被频繁断在 `munmap`/JIT 缓冲区；大量 CPU 时间用于 2^32 级枚举（属离线分析，不在目标侧）。
