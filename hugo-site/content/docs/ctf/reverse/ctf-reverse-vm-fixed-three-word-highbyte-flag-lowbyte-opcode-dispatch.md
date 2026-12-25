---
id: ctf-reverse-vm-fixed-three-word-highbyte-flag-lowbyte-opcode-dispatch
title: C++ 自定义寄存器 VM 逆向：定长三 word 指令，首 word 高 8 位为条件执行 flag、低 8 位为 opcode，func_table 按 opcode-1 分发 handler，标注结构体后写 Python 解释器反汇编并逆 4 轮相邻异或与 (36+i)*2 异或校验
type: scenario
domain: ctf
path: ctf/reverse
technique: vm-fixed-three-word-highbyte-flag-lowbyte-opcode-dispatch
tags:
- ctf
- reverse
- vm
- opcode
- conditional-execution
- function-table
- interpreter
- struct-recovery
- ida
- python
- xor
- disassembly
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1384
  verified_at: '2026-12-19T11:55:35+08:00'
  notes: 已对照原文与全部截图核对：定长 3 word 指令、首 word 高字节条件前缀+低字节 opcode、func_table[opcode-1] 分发、26 条指令反汇编输出、4 轮原地相邻异或与 (36+i)*2 异或的校验与逆推脚本、vmobj/lkk_env/lk_str 结构体布局均一致；未验证点：条件前缀（flag==1/2 才执行）的语义系按截图反汇编落点归纳，原文脚本仅打印未按 flag 过滤。
url: /docs/ctf/reverse/ctf-reverse-vm-fixed-three-word-highbyte-flag-lowbyte-opcode-dispatch/
draft: false
kb_aliases:
- 定长三 word 指令 VM
- 首 word 高字节条件执行 flag
- 低字节 opcode
- func_table 函数表分发
- vmobj 结构体恢复
- lkk_env 结构体
- 自写 VM 解释器反汇编
- 4 轮相邻异或逆推
- 36+i 乘 2 异或
---

## 一句话结论

C++ 自定义寄存器 VM 逆向题：`main` 只负责读入，校验藏在函数指针表 `func_table` 驱动的解释器里；每条指令定长 3 个 16 位 word（`vmcode[3*pc+0..2]`），首 word 高 8 位是条件执行 flag（0 无条件、1 仅上次 cmp 相等、2 仅不等）、低 8 位才是 opcode，分发用 `func_table[opcode-1]`（13 个 handler + `vm_main_loop`）；在 IDA 标出 `vmobj{func_table,result,field_C,lkk_env*}`、`lkk_env{pc,flag,vmcode,regs,mem[20],enc_flag[20]}` 后写 Python 解释器反汇编 26 条指令，还原出校验 =「输入先做 4 轮原地相邻异或 `s[i]^=s[i-1]`，再逐字节异或 `(36+i)*2` 后与 20 word 常量比较」，倒序异或即可恢复 flag。

## 原理

- **定位 VM**：main 的 F5 结果只看得出 C++ 的 `cout` 与若干间接调用（`cout` 前还有两个反调试函数，原文用 gdb 会直接报错退出，nop patch 后可调试，但原文只做静态分析）。直接运行：输出 `my block 1...`，输入任意串后打印 `err...`。
- **顺 xref 找函数表**：从 `err...` 字符串的交叉引用往上找，发现函数指针表（`off_205A10` / `func_table`，一串 `dq offset sub_xxx`），再由表指针的 xref 找回 `cin` 之后的调用链：
  - `sub_2BE0`：把 `cin` 读入的字符串拷进 `lk_str`（`std::string` 风格：`s`/`len`/内联缓冲/容量，0x20 字节）；
  - `sub_2D50`：4 轮原地相邻异或（见下）；
  - `sub_2DD0`（`VM(lk_str*)`）：`new(0x18)` 建 `vmobj`、`new(0x68)` 建 `lkk_env`，把输入写 `enc->mem[i]`、把常量数组写 `enc->enc_flag[i]`，`enc->vmcode = &vmcode`、`enc->regs = &regs`，最后 `func_table[0xD]`（= `vm_main_loop`）间接调用，`return ... == 1`。
- **结构体标注（关键）**：
  - `vmobj`（`new(0x18)`）：`func_table`(0x0, dq)、`result`(0x8, dd)、`field_C`(0xC, dd)、`lkk_env*`(0x10, dq)；
  - `lkk_env`（`new(0x68)`）：`pc`(0x0, dd)、`flag`(0x4, dd)、`vmcode`(0x8, dq)、`regs`(0x10, dq)、`mem[20]`(0x18, dw×20)、`enc_flag[20]`(0x40, dw×20)；
  - `lk_str`（0x20）：`s`(0x0)、`len`(0x8)、内联缓冲(0x10)、容量(0x18)。这是 MSVC x64 `std::string` 的 SSO 布局，所以 `sub_2D50` 尾部会出现 `out->s = (char *)&out->field_10` 这类“把指针指向自身内部缓冲”的 move 代码。
  - 标注前后对比：`*(_QWORD *)(v3 + 8)` → `enc->vmcode`，`*(_WORD *)(v3 + 2*i + 24)` → `enc->mem[i]`，`*(_WORD *)(v3 + 2*i + 64)` → `enc->enc_flag[i]`，`v2[2]` → `vmobj->lkk_env`；原来满屏 `v3 + 2*v6 + 24` 的指针运算立刻可读。
- **指令格式**：`vm_main_loop` 取 `opcode_ = &vmcode[3*pc]`（按字节是 `v4 + 6*pc`）；`flag = *((byte *)opcode_ + 1)`（高字节），`opcode = *(byte *)opcode_`（低字节）。即 word0 = `(flag<<8)|opcode`，word1 = op1，word2 = op2。每个 handler 都先 `v2 = 3LL * env->pc` 再取 `vmcode[v2+1]`、`vmcode[v2+2]`（`func1_add`: `regs[vmcode[v2+1]] += regs[vmcode[v2+2]]`），佐证定长 3 word、`pc` 是指令下标。
- **条件执行前缀**：主循环 `if (flag && flag != env->flag) goto LABEL_3;` 即当高字节非 0 且不等于 `env->flag` 时跳过该指令。`env->flag` 由 `cmp_regs` 写入（相等 → 1，不等 → 2），于是 `word0=0x0104` 表示「上次 cmp 相等才执行 opcode 4（jmpoffset）」，`0x0204` 表示「不等才执行」，`0x0004` 是无条件跳。直接把 word0 当 opcode 查表会碰到 `0x0104`/`0x0204` 等“未知 opcode”——`word0 >> 8` 是条件、`word0 & 0xFF` 才是 opcode。
- **handler 表**：`func_table` 索引 0..12 对应 opcode 1..13（调用点是 `func_table + 8*(opcode-1)`，如 opcode 7 → `+48` = func7_jmpreg，opcode 3 → `+16` = func3_cmp_regs，opcode 1 → `*v2` = func1_add），索引 13 是 `vm_main_loop`：
  - 1 add、2 sub、3 cmp_regs（比较 `regs[op1]` 与 `regs[op2]`，== 置 `env->flag=1`、!= 置 2）、4 jmpoffset（相对跳转，见下）、5 mov_reg2reg、6 mov_pc_reg、7 jmpreg（pc ← reg）、8 mov_value2reg（`regs[op1] = op2`）、9 err_res0（result=0）、10 load_mem2reg（`regs[op1] = mem[regs[op2]]`）、11 load_encflag2reg（`regs[op1] = enc_flag[regs[op2]]`）、12 xor_regreg（`regs[op1] ^= regs[op2]`）、13 check_res_no0；
  - 0xFF = exit：结束解释器并返回 result，`VM()` 判 `== 1`。
  - 其中 `jmpoffset` 的语义按反汇编落点归纳为 `pc = pc + 1 + (int16)op1`：9 号 `0xFFFC(-4)` → 6；12 号 `+10` → 23；21 号 `0xFFF5(-11)` → 11；22 号 `+1` → 24，四条全部吻合。
- **输入预处理 `sub_2D50`**：`round=4; do { for (i=1; in->len>i; ++i) in->s[i] ^= in->s[i-1]; } while (--round);` —— 4 轮顺序原地相邻异或（每轮把 `s[i]` 与前一个刚更新过的字节异或；逆运算需 `for j=n-1..1: s[j]^=s[j-1]` 倒序做）。
- **解释器输出与校验逻辑**：26 条指令反汇编为：
  - 00–05 初始化：r0=20（长度）、r1=0（i）、r2=1、r7=9、r8=0、r9=0；
  - 06–09 小循环：`r9 += r8; r8 += 1; cmp r7, r8; 0x0204(-4)` → 不等跳回 06，累加 0..8 得 **36**；10 号 `r3 = r9`；
  - 11–21 主循环：`cmp r1, 20; 0x0104(+10)` → i==20 跳 23 exit；否则 13–20：`r4 = r1; r4 += r3; r4 += r4`（= `2*(36+i)`），`r5 = mem[i]`，`r5 ^= r4`，`r6 = enc_flag[i]`，`r1 += 1`，`cmp r6, r5`；21 号 `0x0104(-11)` → 相等跳回 11；22 号 `0x0204(+1)` → 24 `err_res0`。
  - 即 ∀i∈[0,20): `mem[i] ^ ((36+i)*2) == enc_flag[i]`，`mem` 为 `sub_2D50` 处理后的输入。
- **逆推**：`enc_flag` 是 20 个 word 常量 `0x2E 0x26 0x2D 0x29 0x4D 0x67 0x05 0x44 0x1A 0x0E 0x7F 0x7F 0x7D 0x65 0x77 0x24 0x1A 0x5D 0x33 0x51`；先 `res[i] = data[i] ^ ((36+i)*2)` 得 4 轮异或后的串，再 4 轮 `for j=19..1: res[j] ^= res[j-1]` 还原输入串；原文脚本输出 `flag{Y0u_ar3_S0co0L}`。

## 触发条件

- 目标是 C++ 写的自定义 VM 校验程序（CTF 逆向题）：`main` 的 F5 结果大多是 `std::string`/`operator new`/`operator<<` 内联模板，看不出直接比较。
- 有失败提示字符串（如 `err...`）或输出点，可顺着 xref 追到函数指针表与 `while(1)` 主循环。
- 各 handler 是小函数（每个只做一条寄存器运算）、每条指令按固定字长切分、`pc` 统一乘字长取参。
- vmcode 与目标常量都在二进制数据段中可静态读出；校验由可逆 XOR 链 + 定长比较组成。
- 若需动态调试，`main` 里 `cout` 前常有反调试调用，需先 nop 掉。

## 利用步骤

1. 运行程序确认行为（提示输入、输入任意串后打印 `err...`）；IDA 的 strings 里找 `err...` 的 xref，向上追到函数指针表（`off_205A10` / `func_table`）。
2. 由 `func_table` 的 xref 找回 `cin` 后的调用链：`sub_2BE0`（字符串拷贝）→ `sub_2D50`（4 轮相邻异或）→ `sub_2DD0`（`VM()`，`call func_table[0xD]` = `vm_main_loop`）。
3. （可选）动态调试前把 `cout` 前的两个反调试函数 patch 成 nop。
4. 在 IDA 按 `new(0x18)`/`new(0x68)` 与字段偏移新建 `vmobj`、`lkk_env`（及 `lk_str`）结构体，把相关函数参数改成结构体指针；重读 `sub_2DD0`/`vm_main_loop`/各 handler 伪代码，确认 `pc/flag/vmcode/regs/mem/enc_flag`。
5. 重命名 `func_table` 的 13 个 handler，逐个归纳语义；从 `func1_add` 确认 `v2 = 3*pc` 及 3 word 取参。
6. 从数据段抄 `vmcode`（26 条指令 × 3 word）与 `enc_flag`（20 word），写 Python 解释器：单独识别 `word0` 高字节条件位，打印每条指令助记符/操作数。
7. 按反汇编输出了解校验公式后求逆：先逐字节 `^ ((36+i)*2)`，再做 4 轮倒序相邻异或，即得 flag。

## PoC

```python
# 反汇编：每条指令 3 个 16 位 word；word0 = (cond << 8) | opcode
vmcode = [
    0x0008,0x0000,0x0014, 0x0008,0x0001,0x0000, 0x0008,0x0002,0x0001,
    0x0008,0x0007,0x0009, 0x0008,0x0008,0x0000, 0x0008,0x0009,0x0000,
    0x0001,0x0009,0x0008, 0x0001,0x0008,0x0002, 0x0003,0x0007,0x0008,
    0x0204,0xFFFC,0x0000, 0x0005,0x0003,0x0009, 0x0003,0x0001,0x0000,
    0x0104,0x000A,0x0000, 0x0005,0x0004,0x0001, 0x0001,0x0004,0x0003,
    0x0001,0x0004,0x0004, 0x000A,0x0005,0x0001, 0x000C,0x0005,0x0004,
    0x000B,0x0006,0x0001, 0x0001,0x0001,0x0002, 0x0003,0x0006,0x0005,
    0x0104,0xFFF5,0x0000, 0x0204,0x0001,0x0000, 0x00FF,0x0000,0x0000,
    0x0009,0x0000,0x0000, 0x00FF,0x0000,0x0000,
]
inst = {1:"add",2:"sub",3:"cmp_regs(== ->1,!= ->2)",4:"jmpoffset_newpc",5:"mov_reg2reg",
        6:"mov_pc_reg",7:"jmpreg_newpc",8:"mov_value2reg",9:"err_res0",10:"load_mem2reg",
        11:"load_encflag2reg",12:"xor_reg^reg",13:"check_res_no0",255:"exit"}
for i in range(0, len(vmcode), 3):
    w, op1, op2 = vmcode[i], vmcode[i+1], vmcode[i+2]
    cond, op = 0, w
    if w not in inst:                 # 0x0104 / 0x0204：高字节是条件前缀
        cond, op = w >> 8, w & 0xff
    print("%02d: %04x %04x %04x -- %s %d %d%s" % (
        i//3, op, op1, op2, inst[op], op1, op2,
        "" if cond == 0 else "   ; only if env->flag == %d" % cond))
```

```python
# 逆推：1) 消掉 (36+i)*2 异或；2) 逆 4 轮原地相邻异或
data = [0x2E,0x26,0x2D,0x29,0x4D,0x67,0x05,0x44,0x1A,0x0E,
        0x7F,0x7F,0x7D,0x65,0x77,0x24,0x1A,0x5D,0x33,0x51]
res = [d ^ ((36+i)*2) for i, d in enumerate(data)]
for _ in range(4):
    for j in range(len(res)-1, 0, -1):
        res[j] ^= res[j-1]
print(bytes(res))       # b'flag{Y0u_ar3_S0co0L}'
```

## 变体与关联

- 变体：条件位不一定在高字节/同一 word 里——可能是单独字段、低字节或按位掩码；判据是主循环里「取位与 `env->flag` 比较 → 取另一部分进 switch/表分发」的配对。
- 变体：条件跳转常写成带前缀的 `0x0104`/`0x0204`（配合 cmp 置 1/2 的 flag），也可能用 `cond` 字段为 0/1 表“相等/不等”；先读 cmp handler 再读跳转即可确定极性。
- 变体：指令长度与分发方式多样——变长 opcode（`ctf-reverse-vm-opcode-low2-format-high6-dispatch`）、mask 过的 opcode（`ctf-reverse-custom-vm-masked-opcode-inverse-witness-recovery`）、跳转表 switch（`ctf-reverse-custom-stack-vm-bytecode-constraint-recovery`）、C++ vector 现场拼字节码（`ctf-reverse-cpp-vector-bytecode-vm-constant-xor`）。
- 关联：`ctf-reverse-custom-python-vm-bytecode-disassembler`（同样有 `s[i] ^= s[i-1]` 原地相邻异或的逆推）；`code-analysis-reverse-vm-stack-dispatcher-reverse-workflow`（栈式 VM 分析流程）；`ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward`（三元组 opcode 的 VM 与逆推/Z3）。
- 边界：`jmpoffset` 的偏移基准（pc+1）是从跳转落点反推的，遇到其它 VM 应以实际 goto 目标/伪代码为准；结构体偏移按 64 位 MSVC 布局（qword 对齐），换编译器要重排。

## 检测与防御

- 检测（分析方）：`operator new(0x18)`/`new(0x68)` 的小对象 + 函数指针表间接调用 + 每 handler 一行 `3*pc` 取参，是定长 3 word 自定义 VM 的强指纹；失败字符串的 xref 通常直达主循环或初始化函数。
- 检测（出题/防守视角）：VM 首 word 高字节放条件位、低字节放 opcode 只是在字形上增加噪声，写出解释器即可绕过；配合反调试（main 内两处反调）只增加动态调试成本。
- 防御：把预处理/校验改为不可逆或需要完整模拟的运算（如带状态的真随机、非线性 S 盒），并对 vmcode/常量加密，能显著提高静态还原难度；对分析方而言，先标结构体再写解释器始终是 VM 题最短路径。
