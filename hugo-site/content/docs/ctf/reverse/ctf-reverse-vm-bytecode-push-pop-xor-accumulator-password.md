---
id: ctf-reverse-vm-bytecode-push-pop-xor-accumulator-password
title: 自定义栈式 VM 字节码逆向：push/pop 虚拟内存指令还原，6 字节密码逐位 XOR (0x78+i) 累加器判零反推 xyz{|}
type: scenario
domain: ctf
path: ctf/reverse
technique: custom-vm-bytecode-xor-accumulator-zero-password
tags:
- ctf
- reverse
- vm
- bytecode
- opcode
- xor
- accumulator
- stack
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1318
  verified_at: '2026-12-16T01:33:59+08:00'
  notes: 已对照原文与 2 张图核对：main 读 6 字节到 ptr+4*(i+36)=ptr[0x90]（DWORD 下标 0x24）、v8=*((_DWORD*)ptr+0x19) 判零；VM 字节码清单（B0/B5/B4/01/02/04/10/70/50/c8/c3/86/88/90/91/ff）与原文逐条一致，循环计数 ptr[0x1a]、t=input[i]^(0x78+i)、t==0 时 acc=4*acc 否则 acc+=t、ptr[0x19]==0 推出 input[i]=0x78+i → xyz{|} 的推导正确。已修正 PoC 注释一处笔误（xyz{| 补全为 xyz{|}）。dedup 重跑 top 为 likely_duplicate 0.9293（ctf-reverse-custom-stack-vm-bytecode-constraint-recovery）：核对候选为 jump-table 15 指令栈机 + 37 字节逐字符模板约束 + Unknown opcode 特征串，本卡是 push/pop 访存+虚拟寄存器 ISA + 6 字节 XOR 递增常量累加器判零，ISA/约束形态/输入/PoC 均不同，属于同类不同题，worker --force append_scenario 理由成立，并列保留；dup-scan.json 无涉及 pair。无 sources 字段、domain=ctf 与 path 首段一致、无比赛名。原文为 CTF 题无组件版本，不设 affected_versions。未验证点：未实跑 VM 解释器。
url: /docs/ctf/reverse/ctf-reverse-vm-bytecode-push-pop-xor-accumulator-password/
draft: false
kb_aliases:
- 虚拟机指令分析
- 自定义 VM 密码校验
- XOR 累加器判零
- VM 字节码 push pop
- VM 密码 xyz{|}
- 虚拟内存 ptr 校验位
---

## 一句话结论

ELF 的密码校验不是直接比较字符串，而是交给一段自定义 VM 字节码：从虚拟内存 `ptr[0x24]` 读入 6 字节输入，逐字节计算 `t = input[i] ^ (0x78 + i)`，`t != 0` 时累加到判断位 `ptr[0x19]`、`t == 0` 时把累加器乘 4，最终要求 `ptr[0x19] == 0`。累加器初值 0，只有每一位 `t == 0` 才能保持 0，于是 `input[i] = 0x78 + i`，密码即 `xyz{|}`。

## 原理

- **VM 形态**：虚拟内存 `ptr`（main 里 `malloc(0x4D0)`）、虚拟寄存器 `r1/r2/r11/r12`、虚拟栈 `esp`；字节码每条含操作码字节和可选立即数，例如 `B0` push imm32、`B5` pop r11、`B4` pop ptr[r11]、`01` mov r11, imm、`02` mov r1, ptr[r11]、`04` mov ptr[r11], r12、`10` 加立即数、`70` and、`50` shl、`c8` shr、`c3` 栈顶异或、`86` 比较、`88` 条件跳转、`90` jmp、`91` nop、`ff` exit。
- **输入落位**：main 中 `for (i = 0; i < 6; ++i) read(0, ptr + 4*(i+36), 1)`，6 个字符按 4 字节槽位写到 `ptr + 0x90 + 4*i`（原文按 4 字节下标记作 `ptr[0x24]` 起）——这也是为什么密码长度固定为 6。
- **字节码逻辑（手写反汇编按原顺序读）**：
  - 初始化：`r11=0x19; ptr[0x19]=0`（判断位/累加器 `acc`）；`r11=0x1a; ptr[0x1a]=0`（循环计数 `i`）；`jmp 0xc2`；`0xc2` 处 `r1 = ptr[0x1a]; r1 < 6; jz 0x26; exit`。
  - 循环体 `0x26`：
    - `r1 = ptr[0x1a]`，`r2 = &ptr[0x30]`，`[esp+4] = r2 + 4*r1`，`r1 = &ptr[0x30]`，`r11 = -12` → 取 `ptr[0x30-12] = ptr[0x24 + 4*i]` 即 `input[i]`；
    - `r1 = (ptr[0x1a] + 0x78) & 0xff`，左移 0x18 再右移 0x18 截断，栈上异或 → `r2 = input[i] ^ (0x78 + i)`，再 `& 0xff`；
    - `r1 = ptr[0x19]`，`if (r2 == 0) r1 = r2 + 4*r1 else r1 = r2 + r1`，写回 `ptr[0x19] = r1`；
    - `ptr[0x1a] += 1`，`if (ptr[0x1a] < 6) jz 0x26`。
  - 校验：回到 main，`v8 = *((_DWORD *)ptr + 0x19); if (v5 || v8) exit; else cat flag`——`v5` 是用户名的 `strcmp` 结果，`v8` 即 `ptr[0x19]`。
- **为什么密码是 `xyz{|}`**：`acc` 初值 0。`t == 0` 分支 `acc = 0 + 4*acc` 维持 0；一旦某位 `t != 0`，`acc` 变正且后续的乘 4 / 加法在 32 位内都不会回到 0。因此终值为 0 当且仅当每一位 `input[i] ^ (0x78+i) == 0`，即 `input[i]` 依次为 `0x78,0x79,0x7a,0x7b,0x7c,0x7d` → `x y z { | }`。
- **读法要点**：不必逐条映射全部 handler；抓住「循环计数 ptr[0x1a] < 6」「输入槽 ptr[0x24]」「判断位 ptr[0x19]」三处即可把循环体抽象成几行伪代码再求逆。

## 触发条件

- CTF reverse crackme：main 只做 `read` 定长输入 + 调一个大函数，该函数用 `switch`/分发表对一段字节流逐条解释（push/pop/mov/jmp/exit 等 opcode），校验逻辑不在 main 里明文出现。
- 虚拟内存中有显式的「输入区（每字符占多字节槽）、循环计数、判断/累加变量」。
- 校验是固定次数循环 + XOR/移位/加减/判零一类可手工推导的位运算。
- 有可 dump 的字节码（在 .data/.rodata 或内嵌常量数组里）。

## 分析步骤

1. main 中定位输入读取（`read(0, ptr+..., 1)` 循环 6 次）与最终判断（`*(_DWORD *)(ptr+0x19)` 需为 0）——确定「输入区」与「判断位」。
2. 进入解释器函数，按 case 分支/跳转表把 opcode 字节映射到指令语义（至少认 push/pop/mov/add/and/shl/shr/xor/cmp/jz/jmp/nop/exit）。
3. 把字节码 dump 出来写反汇编器（按立即数长度切分），或用原文这种整理后的指令清单人工标注。
4. 沿 `jmp 0xc2 → jz 0x26 → 循环体 → 计数<6 → 回 0x26` 画出循环；注意 `0x78` 与 `ptr[0x1a]` 相加后 `& 0xff`——每轮异或常数递增。
5. 写出循环体伪代码：`t = input[i] ^ (0x78+i); acc = (t==0 ? 4*acc : acc+t)`；由终值 0 反推每位 `input[i] = 0x78+i`。
6. 得到密码 `xyz{|}`，与用户名一起提交。

## PoC

```python
# 由 VM 字节码还原出的约束：6 位，逐位 XOR (0x78 + i) 必须为 0
password = ''.join(chr(0x78 + i) for i in range(6))
print(password)   # xyz{|}

# 按字节码逻辑复算累加器，终值应为 0
acc = 0
for i, ch in enumerate(password.encode()):
    t = ch ^ (0x78 + i)
    acc = (4 * acc + t) if t == 0 else (acc + t)
print(acc)        # 0
```

## 变体与关联

- **同类自定义 VM 字节码逆向**：[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]（跳转表 15 条指令、逐字符约束）、[[ctf-reverse-vm-opcode-low2-format-high6-dispatch]]（自描述 opcode 编码）、[[ctf-reverse-custom-vm-masked-opcode-inverse-witness-recovery]]（opcode 掩码 + 全可逆指令）、[[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]（线性三元组指令流）。本题指令集是「push/pop 直接寻址虚拟内存 + 显式虚拟寄存器」风格，且属于「判零型」校验（不是逐字符比较）。
- **判零型约束的变形**：`acc |= t`、`acc ^= t`、`acc += t` 判 0 同样蕴含「每位 t==0」；而 `acc = acc*4 + t`（t==0 才乘 4 的写法）要注意 32 位回绕下的其它解——本题因 t 非 0 后 acc 单调为正，无其它解。
- **同题用户名部分**：[[ctf-reverse-sm4-standard-custom-base64-hex-username]]（用户名走 SM4 + 换表 Base64 链）。
- **相关技巧**：VM 指令流中 `jz`/`jmp` 的目标（如 `0x26`、`0xc2`）是字节码内偏移，反汇编时要按偏移而不是顺序切分。

## 检测与防御

- **CTF/验证侧**：按字节码复算 `acc == 0` 且 6 字节长度满足，即得唯一密码 `xyz{|}`；若解释器可运行，直接代入验证也应通过。
- **真实产品侧**：自研 VM/字节码只是提高逆向成本的混淆，不构成安全边界；输入校验应放在服务端并用加盐慢哈希或 HMAC，不在本地内存保留可判零的「校验位」。
- **静态特征**：main 里 `malloc` 一块固定大小虚拟内存 + 大函数内密集 `switch`/函数指针表 + 读入字节数很少，是自研 VM 校验器的常见形态。
