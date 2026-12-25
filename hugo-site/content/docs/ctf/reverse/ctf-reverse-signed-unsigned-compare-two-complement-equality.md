---
id: ctf-reverse-signed-unsigned-compare-two-complement-equality
title: C 有符号 int 与无符号 unsigned int 比较按 32 位二进制（补码）判等：%d 打印无符号大数显示为负数，-1 与 0xffffffff 相等
type: scenario
domain: ctf
path: ctf/reverse
technique: signed-unsigned-compare-two-complement-binary-equality
tags:
- ctf
- reverse
- c-semantics
- signed-unsigned
- two-complement
- ida
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1346
  verified_at: '2026-12-17T04:54:10+08:00'
  notes: 已对照原文与图04汇编核对：mov edx,[rbp+input1]; mov eax,[rbp+input2]; add eax,edx; cmp [rbp+num1],eax 的 32 位比较语义、int/unsigned 补码比较 -1==0xffffffff 的小 C 实验与原文一致。未设 affected_versions；未执行 PoC。
url: /docs/ctf/reverse/ctf-reverse-signed-unsigned-compare-two-complement-equality/
draft: false
kb_aliases:
- int 与 unsigned int 比较
- -1 == 0xffffffff
- 补码比较相等
- unsigned 打印负数
- 无符号有符号比较按二进制
- '%d 打印 unsigned'
---

## 一句话结论

C 里 `int` 与 `unsigned int` 比较时，`int` 会按 `mod 2^32` 转换为无符号数再比较，等价于"比较 32 位二进制位型"：`int` 的 `-1` 与 `unsigned int` 的 `0xffffffff` 相等。因此把 `-2*(rand()%10000)` 这类小负数赋给 `unsigned int` 后，`%d` 打印出来仍是负数（补码），用负数 int 参与求和后再与这个 unsigned 比较照样能相等——逆向时不要被 `unsigned` 类型标注误导。

## 原理

- **C 的常规算术转换**：`int == unsigned int` 时 `int` 被转换为 `unsigned int`（即加上 2^32 的补码表示），比较的是两边的无符号值。补码下 `-1` 的位型是 `0xffffffff`，与 `unsigned int` 的 `0xffffffff` 位型相同，比较为真。
- **原文小实验**：
  `int num1 = -1; unsigned int num2 = -1; if (num1 == num2) printf("num1==num2");` —— 实际会输出 `num1==num2`（`num2` 实际是 `0xffffffff`）。
- **题目里的表现**：`srand(time(0)); num1 = -2 * (rand() % 10000);` —— 右侧是绝对值很小的负 `int`，赋给 `unsigned int num1` 后变成 `0xFFFFxxxx` 这样的大正数；`printf("%d ; %d ; %d ;\n", num1, num2, num3)` 按有符号打印显示为负数（如 `-13832 ; -14278 ; -8948 ;`）。
- **汇编层面**：两个输入 int 相加后与 unsigned 变量比较——
  `mov edx, [rbp+input1]; mov eax, [rbp+input2]; add eax, edx; cmp [rbp+num1], eax`——是 32 位寄存器/内存比较；只要 32 位位型相等就判等。输入 int 是负数，其补码正好与 unsigned 变量的位型对上，所以可以直接用 `%d` 打印出的负数解方程。

## 触发条件

- 逆向目标为 C/C++ 程序，IDA 反编译同时出现 `unsigned int` 变量（由负数赋值而来）与 `%d` 打印或 `int` 参与比较。
- 比较在汇编层是 32 位（`cmp`/`add` 用 eax/edx 等 32 位寄存器），不是符号扩展后的 64 位比较。
- 使用者按"无符号大数不可能等于负数"的字面理解会卡住（原文即卡在这一步，写下本补充）。

## 利用步骤

1. 反编译看到 `unsigned int num = -2 * (...)`、`printf("%d", num)` 或 `if (num == intA + intB)` 这类混用，先用补码视角理解数值。
2. 看汇编确认比较宽度（32 位 eax/edx），确认是按位型比较。
3. 做个小 C 实验（`int a = -1; unsigned int b = -1; a == b` 为真）验证。
4. 求解时直接用 `%d` 打印出的负数做方程运算（或用 mod 2^32 计算），再按需要编码成输入。

## PoC

```c
#include <stdio.h>
int main(int argc, char **argv) {
    int num1 = -1;
    unsigned int num2 = -1;
    if (num1 == num2) {
        printf("num1==num2\n");   // 实际输出：num1==num2
    }
    return 0;
}
```

IDA/汇编形态（原文）：

```text
.text:...BF1  mov  edx, [rbp+input1]
.text:...BF7  mov  eax, [rbp+input2]
.text:...BFA  add  eax, edx
.text:...BFC  cmp  [rbp+num1], eax
```

## 变体与关联

- 关联：[[ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset]]（本补充来源：`num1 = -2*(rand()%10000)` 赋给 unsigned、输入 int 负数的三元一次方程校验）。
- 变体：有符号比较用 `jg/jl`、无符号用 `ja/jb`——IDA 反编译类型标错时分支条件可能被读反；`movsx`/`movzx` 符号扩展也会改变比较结果，需以汇编为准。
- 边界：若编译器把比较做了符号扩展/64 位提升（如一方为 `long long`），按位型比较不再成立，需按具体汇编判断。

## 检测与防御

- 编码建议：避免有符号/无符号混用比较；开启 `-Wsign-compare` 等警告，显式强制转换；跨位宽比较注意整型提升。
- 做题提示：遇到 `%d` 打印出负数的 unsigned、或 `unsigned` 与 `int` 比较不"相等"的疑惑时，先按 32 位补码位型统一。
