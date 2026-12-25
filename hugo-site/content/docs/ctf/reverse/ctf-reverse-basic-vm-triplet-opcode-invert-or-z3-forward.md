---
id: ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward
title: 基础 VM（+/-/^ 三元组 opcode）双解：按可逆性从后往前手撕逆算，或正向符号执行交给 Z3（须保留原始变量副本）
type: scenario
domain: ctf
path: ctf/reverse
technique: basic-vm-triplet-opcode-invert-or-z3-forward
tags:
- ctf
- reverse
- vm
- opcode
- z3
- constraint-solving
- inverse
- idapython
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1061
  verified_at: '2026-12-11T04:52:07+08:00'
  notes: 已对照原文与全部10张图核对(.bin实为PNG，经img_small转存读取)：v8[24]xmmword_4031D0..403320数组与for(i=v8+1;;i+=3)循环(图01/03)、op在i-1且1加/4减/5异或的分发体(图02/06/08)、.rdata 0x4031D0 opcode数据与Convert to array 24*16(图04/05)、反汇编i-1佐证(图07)、Z3表达式&与^优先级示意(图09)、表情包(图10)，均与卡片一致。解法三Frida hook 0x197F/0x19A2/0x274A已由既有卡ctf-reverse-vm-instrumentation-instruction-count-bruteforce覆盖(已grep确认同地址)，跳过正确。dedup首位仅本卡自身，其余为不同VM场景related；dup-scan未涉及。confidence medium因手撕exp有改写痕迹且未本地复跑，合理。无组件版本与来源/作者/URL泄漏字段
url: /docs/ctf/reverse/ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward/
draft: false
kb_aliases:
- 基础 VM 手撕
- VM 题 Z3
- opcode 三元组
- encode 副本坑
- VM 双解
---

## 一句话结论

基础 VM 把输入当字节数组、opcode 以 `(op, target, value)` 三元组线性排列，且只做 `+=`/`-=`/`^=`（均 mod 256、可逆）：从 `.rdata/.data` 提取 opcode 与密文数组后，可从最后一组操作倒着按逆运算还原每个下标（手撕），或把 flag 建成 8 位 BitVec、按 opcode 正向运算后约束等于密文交给 Z3；Z3 路线必须先用 `flag.copy()` 保留原始符号变量列表，否则模型取回的是被覆盖后的变换表达式，出现 `&0xFF` 与 `^` 优先级混乱、解不出原值。

## 原理

- **VM 分发结构**：反编译里可见数组 `v8[]`（每项 16 字节的 xmmword）与 `for (i = v8 + 1; ; i += 3)` 的循环；每轮取 `op = opcode[i-1]`、`target = opcode[i]`、`value = opcode[i+1]`，`op==1` 做 `flag[target] += value`、`op==4` 做 `-=`、`op==5` 做 `^=`，遇到其他值退出。真正的操作码在 `i-1` 处（`i` 从数组第二项开始），是容易看错的第一个细节。
- **opcode 提取**：在 IDA 中对 `.rdata` 起始的 xmmword 数组 `shift+8`/右键 Convert to array（元素大小 16、数量 24，多取一项防越界），或直接按 `起始地址 + 16*25` 用 IDAPython 逐字节 dump 成十六进制文本；提取量宁多勿少，后续按三元组解析时以实际数量为准。
- **手撕（逆序）**：每个 flag 下标的经历是一串 `(op, value)`；`+`/`-` 互逆、`^` 自逆，因此从最后一组操作往前、对密文字节依次应用逆运算（`+=v` 的逆为 `-=v`，`-=v` 的逆为 `+=v`，`^=v` 的逆仍为 `^=v`），每步截断到 8 位，即可还原原始字节。原文先把 op 类型重映射成 1/2/3 再按记录倒序处理，避免在正反遍历里反复判断原始编码。
- **Z3 正向**：把每个 flag 字节定义为 8 位 BitVec，用与 VM 相同的顺序执行 `(x + v) & 0xFF`、`(x - v) & 0xFF`、`(x ^ v) & 0xFF` 得到 32 个表达式，逐字节 `solver.add(encoded[j] == enc[j])`；sat 后对**原始** flag 变量列表 `model.evaluate` 取字符。
- **必须 copy 的坑**：若 `encode()` 里直接 `encoded_flag = flag` 后原地修改，`flag` 列表里的符号变量会被运算结果表达式覆盖；之后再 `model.evaluate(flag[i])` 评估的是变换后的表达式（等价于密文），而不是原始输入；配合 `&0xFF`/`^` 的优先级问题会表现为解出错误字节或直接无解。正确写法是 `encoded_flag = flag.copy()`，只让副本承载变换，模型从原始变量取值。
- **优先级**：Python 中 `&` 的优先级高于 `^`，`x & 0xFF ^ v` 等价于 `(x & 0xFF) ^ v`，与 C 的 `&0xff ^ v` 一致；但 `+`/`-` 更高，写每一步时显式加括号并逐字节截断最稳。

## 触发条件

- 反编译中出现“数组 + 按固定步长递增的循环 + 对输入字节做加减/异或”的 VM 分发结构，输入字节之间互不影响。
- 能定位 opcode 数据区（`.rdata/.data` 中的大数组/连续 xmmword）与最终比较用的密文数组。
- 操作仅含可逆运算（加、减、异或；乘/移位需要逆元/位宽分析），且每步按 8 位截断。
- 本地有 Python + z3-solver（或愿意手写逆序脚本）。

## 利用步骤

1. 反编译定位分发循环，确认三元组布局（`op` 在 `i-1`、目标 `i`、操作数 `i+1`，步长 3）与操作集（1 加 / 4 减 / 5 异或）。
2. 在 IDA 中把 opcode 数组按 16 字节元素展开，或用 IDAPython 从起始地址 dump 十六进制文本；同时从比较代码/数据区抄下 32 字节密文数组。
3. 路线 A（手撕）：把每个 flag 下标对应的 `(op, value)` 序列记录下来，从最后一条往前应用逆运算并 `&0xFF`，得到全部原始字节，拼成 flag。
4. 路线 B（Z3）：定义 `flag=[BitVec(f'flag[{i}]',8)]`，`encoded = encode(flag, opcode)`（内部 `flag.copy()`、每步 `&0xFF`），对每个下标 `solver.add(encoded[j]==enc[j])`；`check()==sat` 后从原始 `flag` 变量取模型值。
5. 用原始程序或自写解释器正向验证 flag：按 opcode 重新加密应等于密文数组。

## PoC

```python
# 三元组解码（op 在 i-1、target 在 i、value 在 i+1）
def vm_ops(opcode):
    ops, i = [], 1
    while i < len(opcode):
        op, target, value = opcode[i-1], opcode[i], opcode[i+1]
        if op not in (1, 4, 5): break
        ops.append((op, target, value)); i += 3
    return ops
```

```python
# 路线 A：从后往前逆算
def decrypt(enc, ops):
    flag = list(enc)
    for op, target, value in reversed(ops):
        if op == 1:   flag[target] = (flag[target] - value) & 0xFF
        elif op == 4: flag[target] = (flag[target] + value) & 0xFF
        elif op == 5: flag[target] ^= value
    return bytes(flag)
```

```python
# 路线 B：Z3 正向；副本是关键
import z3
flag = [z3.BitVec(f'flag[{i}]', 8) for i in range(32)]
def encode(src, ops):
    out = src.copy()                      # 必须 copy，保留原始符号变量
    for op, target, value in ops:
        if op == 1:   out[target] = (out[target] + value) & 0xFF
        elif op == 4: out[target] = (out[target] - value) & 0xFF
        elif op == 5: out[target] = (out[target] ^ value) & 0xFF
    return out
s = z3.Solver(); enc = encode(flag, ops)
for j, c in enumerate(enc_array):
    s.add(enc[j] == c)
assert s.check() == z3.sat
print(bytes(s.model().evaluate(flag[i]).as_long() for i in range(32)))
```

## 变体与关联

- 同一题第三解法（Frida 指令计数爆破，hook 分发循环计数、逐字节枚举）已由 [[ctf-reverse-vm-instrumentation-instruction-count-bruteforce]] 覆盖，本卡只覆盖前两种静态/符号解法。
- 通用约束求解：[[ctf-reverse-z3-constraint-equation-solve]]（Z3 变量表/model 取值/位运算改写）；VM 指令集还原：[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]、[[ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse]]、[[ctf-reverse-cpp-vector-bytecode-vm-constant-xor]]。
- 变体：opcode 布局可能不同（首字节是 op、两字节操作数、跳转表分发）；操作含乘/移位/查表时需要先恢复逆元或改用 Z3；存在跨字节依赖（前一字节参与后一字节运算）时手撕需整体倒推而非按下标独立。
- 边界：密文/opcode 提取错位、步长或 i-1/i 判断错误会导致解密失败；VM 含反调试/自修改字节码时需先脱壳或 dump。

## 检测与防御

- 该场景为 CTF/授权的逆向分析；对出题人：纯加减异或的 VM 只是简单混淆，容易被逆序或 Z3 求解，可用非线性/查表/跨字节依赖增加难度，或改用标准密码学。
- 对真实软件：不要把 VM 字节码当作安全边界；密钥类逻辑应使用经过验证的密码学实现和常量时间比较。
- 检测思路（分析侧）：看到 xmmword 数组 + 步长 3 的分发循环，先判 op 分布；能提取密文时优先试逆序解，再试 Z3；注意 `flag.copy()` 类建模错误导致的假“无解”。
