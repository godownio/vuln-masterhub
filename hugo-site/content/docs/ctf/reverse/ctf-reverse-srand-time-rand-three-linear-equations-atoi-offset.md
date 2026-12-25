---
id: ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset
title: RE 逆向：srand(time(0)) 生成三元一次方程组常数，scanf 读入的字符串按 10 字节偏移 atoi 成 3 个 int 两两求和校验，解方程构造 30 字节输入
type: scenario
domain: ctf
path: ctf/reverse
technique: srand-time-rand-three-linear-equations-atoi-offset-input
tags:
- ctf
- reverse
- linear-equations
- atoi
- srand
- rand
- ida
- scanf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1346
  verified_at: '2026-12-17T04:53:52+08:00'
  notes: 已对照原文与12张图核对：图01 main 中 char s[10]+nptr+v15/v16、atoi(s)/atoi(&nptr)/atoi(&v15) 偏移10/20、字符白名单 (s[i]<='/'||s[i]>'9')&&s[i]!=45、v6==v9+v10 等三式；图02 srand(time(0))、num=-2*(rand()%10000)、%d 输出；图03 输出 -13832 ; -14278 ; -8948 ;；图04 汇编 add+cmp；卡片按公式推算的 30 字节示例已复算正确（-4251/-9581/-4697）。未设 affected_versions；未执行原程序或 PoC。
url: /docs/ctf/reverse/ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset/
draft: false
kb_aliases:
- srand(time(0)) 三元一次方程
- atoi 偏移 10 20 拆三个 int
- char s[30] IDA 变量重定义
- 三数两两求和校验
- rand 可预测方程求解
---

## 一句话结论

程序 `srand(time(0))` 后用 `rand()%10000` 生成三个常数 `num1..3 = -2*(rand()%10000)` 并打印，再 `scanf("%s", s)` 读入字符串，用 `atoi(s)`、`atoi(s+10)`、`atoi(s+20)` 按 10 字节偏移拆成 3 个 int 做两两求和校验（`num1==i1+i2`、`num2==i2+i3`、`num3==i3+i1`）。把 IDA 误识别的 `char s[10]` 重定义为 `char s[30]` 即可确认三段；用同一时间种子复现 `rand()` 序列、解三元一次方程组得到 3 个整数，再按 10 字节一段编码成 30 字节字符串输入即可通过。

## 原理

- **变量偏移识别**：IDA 默认把栈上缓冲识别成 `char s[10]`，后面紧跟 `char nptr; char v15; char v16;` 三个变量；把 `s` 的类型重定义为 `char s[30]` 后就能看出 `atoi(&nptr)` 与 `atoi(&v15)` 分别相对 `s` 偏移 10 和 20——输入字符串每 10 个字符被 `atoi` 解析成一个 int，共 3 个。
- **字符白名单**：循环检查 `(s[i] <= '/' || s[i] > '9') && s[i] != 45`，即只允许数字 `0-9` 和 `'-'`（45），所以三段的"-N"编码可以合法。
- **三元一次方程组**：校验为 `v6 == v9 + v10`、`v7 == v10 + v11`、`v8 == v11 + v9`（`v9/v10/v11` 即三个 atoi 结果）。三式相加除以二可得 `i1+i2+i3 = (num1+num2+num3)/2`，再分别减去每一式：
  `input1 = (num1 + num3 - num2) / 2`，`input2 = (num1 + num2 - num3) / 2`，`input3 = (num2 + num3 - num1) / 2`。
- **随机数可预测**：`v3 = time(0LL); srand(v3); num1 = -2 * (rand() % 10000); ...` —— 种子是当前时间，序列确定；在本地用同样 `srand(time(0))` 跑一个小 C 程序即可重现印刷出的三个数（原文即用 C 程序复现后手工喂入）。程序也会把三个数直接 `printf("%d ; %d ; %d ;\n")` 打出来，无需猜。
- **有符号/无符号补码**：`num1..3` 是 `unsigned int`，`-2*(rand()%10000)` 把小负数赋给无符号变量得到大正数；`printf("%d")` 按有符号打印成负数。三个输入是 int 负数，汇编里是 `add` 两 int 后 `cmp [rbp+num1], eax` 的 32 位二进制比较——两边二进制相同即相等（`-1` 与 `0xffffffff` 相等），所以直接拿 `%d` 打印出的负数解方程即可。

## 触发条件

- 程序用 `srand(time(0))`（或其它可预测种子）生成参与校验的随机数，并/或直接打印。
- 输入经 `atoi` 按固定偏移拆成多个整数，校验是若干两两求和（线性方程组）。
- 能本地运行程序或能复现 rand 序列（同 libc 的 rand 实现）。
- 字符集仅限数字与 '-'（原文校验如此）。

## 利用步骤

1. IDA 打开，把 `char s[10]` 重定义为 `char s[30]`，确认 `atoi(s)`、`atoi(s+10)`、`atoi(s+20)` 三处调用。
2. 运行程序读它打印的三个数（原文示例：`-13832 ; -14278 ; -8948 ;`），或用同种子的 C/Python 程序复现 `srand(time(0)); rand()%10000` 序列。
3. 解方程：
   `input1 = (num1 + num3 - num2)/2`，`input2 = (num1 + num2 - num3)/2`，`input3 = (num2 + num3 - num1)/2`。
4. 把三个 int 各编码成 10 字节（`'-'` 开头 + 补足位数的数字，如 `-000004251`），拼成 30 字节字符串作为输入。
5. 输入后程序继续执行后续逻辑（原文该题为通关前置校验）。

## PoC

原文打印的三个数：

```text
-13832 ; -14278 ; -8948 ;
```

按公式解出（示例计算）：`input1 = (-13832-8948+14278)/2 = -4251`、`input2 = (-13832-14278+8948)/2 = -9581`、`input3 = (-14278-8948+13832)/2 = -4697`。

按 10 字节一段拼成 30 字节输入（每段 `'-'`+9 位数字）：

```text
-000004251-000009581-000004697
```

（验证：`-4251 + -9581 = -13832`、`-9581 + -4697 = -14278`、`-4697 + -4251 = -8948`；该字符串编码为原文数字的推算示例，原文未贴出最终输入）

方程组公式（原文）：

```text
input1 + input2 = num1
input2 + input3 = num2
input3 + input1 = num3
=>
input1 = (num1 + num3 - num2) / 2
input2 = (num1 + num2 - num3) / 2
input3 = (num2 + num3 - num1) / 2
```

## 变体与关联

- 关联：[[ctf-reverse-signed-unsigned-compare-two-complement-equality]]（本题补充：unsigned int 与 int 的 32 位二进制比较语义）、[[ctf-reverse-linear-equations-rand-check-custom-base58-alphabet]]（rand 值线性组合校验的另一形态）。
- 变体：种子换成 `time(NULL)`、`srand(0x...固定值)`、`rand()` 序列被 XOR/乘法变换；校验从"两两求和"换成 N 元线性方程组，用 z3 或高斯消元求解。
- 边界：rand 实现跨平台不同（glibc/MSVC 序列不同），需在同环境复现；校验若为非线性或带取模，需换 z3/暴力。

## 检测与防御

- 本题为逆向题技巧（非真实漏洞场景）；实际软件中不应以客户端可复现的 `time(0)` 随机数作为安全校验。
- 出题/审计思路：把输入拆分偏移与方程常数写清楚；若用 `%u` 打印无符号值或直接把 unsigned 参与比较，需要注意补码语义以免解题者混淆。
