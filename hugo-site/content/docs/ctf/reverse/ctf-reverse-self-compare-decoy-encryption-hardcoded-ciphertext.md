---
id: ctf-reverse-self-compare-decoy-encryption-hardcoded-ciphertext
title: 逆向题的恒真障眼校验：同一缓冲区被同一加密处理两次后与自身比较，跳过假加密并把内置"flag"串当作真校验的密文
type: scenario
domain: ctf
path: ctf/reverse
technique: self-compare-decoy-encryption-hardcoded-ciphertext-vm-inverse
tags:
- reverse
- decoy
- self-compare
- pointer-aliasing
- tea
- custom-vm
- opcode
- challenge-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1161
  verified_at: '2026-12-13T14:07:31+08:00'
  notes: 已对照原文（无图片）核对：反编译 main 中 v18=v12、v20=(int*)v12，两次 memcpy 与两次 encipher 作用于同一缓冲区，比较恒真，与原文“密文自身与自身对比可直接跳过”一致；硬编码 flag 串作为真校验密文经 VM 求逆的处理、exp 中 opcode 数字串 split(2)、count(0)-count(1) 与含 4/5 项依赖 flag[i+1] 的逆序公式均与原文 exp 一致；原文未公开完整 opcode 与最终 flag，PoC 标注为不可直接运行框架，confidence 保持 medium。
url: /docs/ctf/reverse/ctf-reverse-self-compare-decoy-encryption-hardcoded-ciphertext/
draft: false
kb_aliases:
- 加密双方后比较恒真
- 同一缓冲区自比较
- 障眼加密
- 假校验识别
- 内置 flag 是密文
- VM 题跳过假 TEA
---

## 一句话结论

反编译主逻辑时若发现两次 `encipher/encrypt` 调用的目标指针最终指向同一缓冲区（例如 `v18 = v12` 且 `v20 = (int *)v12`，随后 `memcpy(v12, 内置串); memcpy(v20, 用户输入)`），那么“加密后逐字比较”比较的其实是同一块内存与自身，校验恒真、与输入对错无关；这是题目设置的障眼法——此时不应浪费时间逆 TEA，内置的 `flag{...}` 字符串也不是答案，而是程序后半段真正校验（本例为自定义 VM）的期望密文，直接对真校验求逆即可。

## 原理

- **恒真校验的判据是内存别名**：确定性加密 `enc` 对同一输入多次计算结果相同；当比较双方别名同一缓冲区时 `enc(buf) == enc(buf)` 恒成立。识别要点不是看调用了什么加密函数，而是追 decompiler 里两个比较操作数的指针来源——本例 `v18` 与 `v20` 都由 `v12` 赋值，`memcpy(v12, v23, ...)` 写内置串后 `memcpy(v20, v24, ...)` 又把用户输入覆盖进同一缓冲区，两次 `encipher(v13, v18/v20, key)` 处理的是同一块内存，比较 `*((_DWORD *)v18 + i) == v20[i]` 必然相等。
- **内置“flag”串的真实角色**：程序里硬编码的 `flag{Love_is_not_one_sided_Love}` 类字符串是作者放的诱饵；真正决定对错的是后面的 VM/自定义校验器，用户输入经 VM 变换后与内置串比较（或内置串本身就是 VM 变换后的期望值）。作者在 exp 中以该串为起点反向还原，说明它是密文而非明文。
- **VM 段的求逆**：opcode 以整数/数字串形式嵌在程序里；每个 opcode 的十进制数字位（如 `0`/`1` 计数、是否含 `4`/`5`）编码了对当前字节与相邻字节的加减操作（含依赖 `flag[i+1]` 的项）。从最后一个字节开始逆序执行相反运算即可还原明文——这类“数字串即指令语义”的 VM 在 CTF 逆向中常见，动态调试取出 opcode 序列后按 handler 语义逐条反推即可。
- **彩蛋/提示层**：题目通过成功路径输出提示（本例提示把 flag 中的 `i` 替换成 `1`，由星号拼出的数字图暗示），说明最终提交格式可能还有一层人工修正，解题时不要把程序输出当作最终格式。
- **为什么这类障眼法有效**：加密调用、轮数常量（如 TEA delta）、逐字比较循环都是强干扰信号，容易让人先入为主去逆加密；而真正约束在另一段解释器里。

## 触发条件

- 逆向 CTF 或样本时出现“两次加密调用 + 逐字比较”，且可确认两个比较指针别名同一缓冲区（或比较同一 buffer 的不同视图）。
- 程序中另有硬编码 `flag{...}` 字符串与后续的自定义校验（VM/解释器/状态机）。
- 假校验段被识破后，真校验仍可分析（opcode/字节码可静态或动态提取）。

## 利用步骤

1. 通读 `main`：列出每次加密调用的实参及指针来源，构造别名表（谁的指针与谁相同、memcpy 覆盖顺序）。
2. 发现比较双方别名同一缓冲区 → 判定该校验恒真，标记为障眼法，直接跳过，不去求 TEA 逆。
3. 定位真正的校验（VM/解释器），动态调试提取 opcode/字节码序列（断点在解释循环，dump 指令数组）。
4. 按 handler 语义把每个 opcode 还原成对字节的运算，以硬编码串为密文，从末尾向前逆序求解。
5. 处理输出/彩蛋提示的最终格式修正（本例 `i`→`1`）。
6. 用程序行为验证（修补假校验后运行、或用真校验的判定分支观察是否接受解出的串）。

## PoC

```python
# 结构示意（原文 exp 的 opcode 数组“太长故不放出”，此处仅保留求逆框架）
flag = [ord(x) for x in "flag{Love_is_not_one_sided_Love}"]   # 内置串 = 真校验的密文
opcode = ''.join(str(i) for i in opcode_list).split("2")       # opcode 整数转数字串后按 2 切分

for i in reversed(range(len(opcode))):
    x = opcode[i]
    d = x.count("0") - x.count("1")            # 该 opcode 的基础增减量
    if x.count("4") == 1:
        d += flag[i + 1] - 70                  # 含 4：依赖后一字节的加项
    elif x.count("5") == 1:
        d -= flag[i + 1] - 70                  # 含 5：依赖后一字节的减项
    flag[i] -= d                               # 逆序执行相反运算

print("".join(map(chr, flag)))
```

说明：原文只给出该求逆框架，未附完整 opcode 数组与最终 flag（作者留作读者练习），因此本 PoC 不可直接运行，属于按 exp 结构整理的复现模板。

## 变体与关联

- 同类“诱饵校验”形态：二进制内校验是假、真实校验藏在执行环境里，见 [[ctf-reverse-emulator-fixed-address-hidden-check-decoy-flag]]（模拟器 hook 固定 mmap 地址）；本卡是“同缓冲区自比较”形态，判据是内存别名。
- VM/opcode 求逆的通用方法见 [[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]、[[ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse]]、[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]] 等。
- 变体：若两个比较指针不别名而是各自独立缓冲区，比较 `enc(a)==enc(b)` 等价于 `a==b`（对双射加密），此时可把比较转化为直接对比明文，同样可绕过加密；若加密带随机盐/IV 或不可逆，则需要另一条路线。
- 变体：TEA/XTEA 魔改（轮数、delta、移位常量变化）也可先用本例方法确认它是否只是障眼，再决定是否逆。
- 边界：若假校验被编译器优化删除、或真校验依赖环境/服务端，则本地静态分析只能得到部分约束。

## 检测与防御

- 出题/加固视角：不要用“加密双方后比较”这类恒真逻辑充当校验，它只会增加噪声不增加难度；需要校验时让比较双方来自独立来源（服务端/独立缓冲区），或用不可逆摘要 + 服务端判定。
- 逆向识别：重点检查比较指令两侧的地址来源与 memcpy 覆盖顺序，动态断在比较点观察两个操作数是同一地址还是不同地址；对固定字符串按“密文”假设先做一次逆变换验证。
- 自动化：在反编译 IR 上做简单的指针别名/数据流分析，可自动标记“同一缓冲区自比较”的恒真分支，减少人工试错。
