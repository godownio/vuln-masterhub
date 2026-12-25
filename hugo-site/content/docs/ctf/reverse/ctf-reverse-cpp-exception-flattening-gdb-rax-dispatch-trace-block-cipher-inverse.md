---
id: ctf-reverse-cpp-exception-flattening-gdb-rax-dispatch-trace-block-cipher-inverse
title: C++ 异常处理实现的平坦控制流：在异常分发点下断循环 continue 记录 $rax 轨迹还原被拆散的加密循环，再按正向 en() 逐轮取逆解自定义 16 字节分组密文
type: scenario
domain: ctf
path: ctf/reverse
technique: cpp-exception-control-flow-flattening-gdb-rax-dispatch-trace-custom-block-cipher-inverse
tags:
- ctf
- reverse
- obfuscation
- exception
- control-flow-flattening
- gdb
- trace
- custom-cipher
- inverse
- x64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:38:53+08:00'
  notes: 已对照原文核对：gdb 脚本（b *(0x8000000+0x5620)、while 循环记录 $rax 到 log 并 continue）与原文一致；en()/de() 的初始/收尾常量、四张 256 项表、xor_table 32 项、8 轮步长 4 的轮函数（ROR/ROL 方向、t5/t6 查表与 X[i..i+3] 使用顺序）逐行核对等价；de_flag 48 字节，最后 print(xor_str(de_c[16:32], de(de_c[32:48]))) 只输出 16 字节而注释为 48 字符，该不一致卡片已如实说明；异常处理平坦化为原文作者推测（自述半猜半蒙），confidence=medium 合理；已验证者修正轮数表述与 de() 注释；无比赛名。
url: /docs/ctf/reverse/ctf-reverse-cpp-exception-flattening-gdb-rax-dispatch-trace-block-cipher-inverse/
draft: false
kb_aliases:
- C++ 异常处理控制流平坦化
- 异常分发点下断记录 rax 轨迹
- gdb 循环 continue 记录寄存器轨迹
- 被拆散的循环还原
- 自定义 16 字节分组加密求逆
- 查表 ROR ROL xor_table 逐轮逆
---

## 一句话结论

当 C++ 程序把加密循环用异常处理机制做成"平坦控制流"（每个 handler 执行完就 throw，统一在异常分发/着陆点被接住再派发下一段，静态看是一堆相似 handler 的星形结构）时，在分发点下断 + gdb Python 循环 `continue` 逐次记录 `$rax`，即可拿到真实执行顺序，把被拆散的循环体拼回原始算法；再按正向 en() 的每轮步骤倒序取逆（异或自逆、ROR↔ROL 互换、查表中间值按正向时机重算）写 de() 解密 48 字节 de_flag。

## 原理

- **异常处理做平坦化**：原循环被拆成许多小 handler，每个 handler 末尾抛出异常，落到统一的 catch/分发点（固定偏移，原文为 PIE base+0x5620）；分发点依据异常对象/选择子（此处反映在 `$rax`）决定下一段执行哪个 handler。静态 CFG 呈星形（每个块都连到分发点），动态轨迹却是线性的，适合动态记录还原。
- **动态取证**：在分发点设断，每次命中记录 `$rax`，用 gdb Python 循环写日志并 `continue`，直到程序退出，得到完整的分发序列（原文称"调用函数顺序"）。
- **还原结构**：序列显示程序对用户输入做 3 个循环；中间很多 handler 代码几乎一样 → 是同一个循环体被按阶段拆散/复制出来。结合轨迹地址和重复代码段，拼回原始循环（本例为 16 字节分组的 8 轮块加密加外层包装）。
- **算法结构**（还原出的正向 en()）：
  - 16 字节输入分 4 个 32 位小端字 t1..t4；先异或初始常量：t1^=0x0C01A4D6E、t2^=0x0A4CB6636、t3^=0x5B0F5BA1、t4^=0x2B266926（均为 32 位，作者带前导 0 写）。
  - 8 轮步长 4（i=0,4,…,28），每轮四步（共消费 xor_table 的 32 项）：
    1. 取 t5 = f(t1)、t6 = g(t2)，其中 f(x)=T1[b0]^T2[b1]^T3[b2]^T4[b3]、g(x)=T2[b0]^T3[b1]^T4[b2]^T1[b3]，b0..b3 为 x 的低位起 4 个字节（`to_bytes` 返回小端字节序），T1..T4 为 4 张 256 项 32 位表；
    2. `t3 ^= (X[i] + t5 + t6) % 2^32`；`t3 = ROR(t3,1)`；`t4 = ROL(t4,1)`；`t4 ^= (X[i+1] + t5 + 2*t6) % 2^32`；
    3. 用更新后的 t3、t4 重算 t5=f(t3)、t6=g(t4)；
    4. `t1 ^= (X[i+2] + t5 + t6) % 2^32`；`t1 = ROR(t1,1)`；`t2 = ROL(t2,1)`；`t2 ^= (X[i+3] + t5 + 2*t6) % 2^32`；
    其中 X 为 32 项 xor_table。
  - 收尾异或：t3^=0x0EF75CB8F、t4^=0x0A037222A、t1^=0x0BA69619A、t2^=0x60798932；输出 LE(t3)‖LE(t4)‖LE(t1)‖LE(t2)。
- **求逆要点**：全部步骤是 XOR 与循环移位的可逆组合，但顺序交错。必须从最后一轮开始、每轮把步骤完全逆序撤销：先撤 `t2 ^= (X[i+3]+t5+2*t6)`（t5/t6 用当前 t3、t4 按 f/g 重算）→ 旋转方向反转（ROR↔ROL）→ 撤 `t1 ^= (X[i+2]+t5+t6)` → 用当前 t1、t2 重算 t5/t6 → 撤 t4 的异或与旋转 → 撤 t3 的旋转与异或；最后撤初始常量。查表中间值 t5/t6 必须按它在正向被使用的那一刻的寄存器值重新计算，不能沿用旧值。
- **外层包装**：原文最后用 `xor_str(de_c[16:32], de(de_c[32:48]))` 输出 16 字节明文，xor_str 为 16 字节逐字节 XOR；de_flag 为 48 字节数组，注释给出 48 字符的结果，但 48 字节如何切成其余明文段原文未展开。

## 触发条件

- 目标 C++ 二进制的控制流被"异常处理/SEH"风格平坦化：大量相似 handler + 统一的投掷/捕获分发点。
- 能在统一分发点下断（知道 PIE 基址或关闭 ASLR）。
- 程序有可重复的输入驱动，能 `run < input` 稳定重放同一状态机。
- 加密为 XOR/循环移位/查表这类可逆结构。

## 利用步骤

1. 定位统一异常分发/着陆点（固定偏移，原文为 base+0x5620），设断 `b *(base+0x5620)`。
2. 写 gdb 脚本：`run < input` 后在 while 循环里不断读 `$rax` 写日志并 `continue`，直到进程退出（起始 `set $ipx=1`，进程结束后循环自然停止）。
3. 读日志得到 handler 命中序列；对照反汇编把各地址归到 handler，合并相邻重复块。
4. 从序列识别循环结构（原文：3 个循环；固定步长的重复模式 → 合并成 8 轮、每轮 4 步共 32 步）。
5. 把每个 handler 的语义拼回循环体得到 en()；按"倒序撤销、异或自逆、ROR↔ROL 互换、查表中间值按正向时刻重算"写 de()。
6. 对 de_flag 的 16 字节块调用 de()，再与另一段 16 字节异或得明文。

## PoC

gdb 轨迹记录脚本（原文）：

```gdb
b *(0x8000000+0x5620)
python f = open('log','w')
run < test_input
set $ipx=1
while ($ipx)
  python a = hex(gdb.parse_and_eval("$rax"))
  python f.write(a+'\n')
  continue
end
```

逆算法骨架（T1..T4 与 X[32] 即 xor_table；u32/p32/ror/rol 用 pwntools；字节 b0..b3 取低位起）：

```python
def f(x):
    b = [(x >> (8*k)) & 0xff for k in range(4)]
    return T1[b[0]] ^ T2[b[1]] ^ T3[b[2]] ^ T4[b[3]]
def g(x):
    b = [(x >> (8*k)) & 0xff for k in range(4)]
    return T2[b[0]] ^ T3[b[1]] ^ T4[b[2]] ^ T1[b[3]]
M = 0xffffffff

def de(data16):
    t3, t4, t1, t2 = u32(data16[0:4]), u32(data16[4:8]), u32(data16[8:12]), u32(data16[12:16])
    t3 ^= 0x0EF75CB8F; t4 ^= 0x0A037222A; t1 ^= 0x0BA69619A; t2 ^= 0x60798932
    for i in range(28, -1, -4):
        t5, t6 = f(t3), g(t4)                        # 正向第 3 步由 t3/t4 算出、供第 4 步用的 t5/t6
        t2 ^= (X[i+3] + t5 + 2*t6) & M
        t2 = ror(t2, 1); t1 = rol(t1, 1)
        t1 ^= (X[i+2] + t5 + t6) & M
        t5, t6 = f(t1), g(t2)                        # 正向第 1 步由 t1/t2 算出、供第 2 步用的 t5/t6
        t4 ^= (X[i+1] + t5 + 2*t6) & M
        t3, t4 = rol(t3, 1), ror(t4, 1)
        t3 ^= (X[i] + t5 + t6) & M
    t1 ^= 0x0C01A4D6E; t2 ^= 0x0A4CB6636; t3 ^= 0x5B0F5BA1; t4 ^= 0x2B266926
    return p32(t1) + p32(t2) + p32(t3) + p32(t4)

def xor_str(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

plain16 = xor_str(de_c[16:32], de(de_c[32:48]))
```

说明：T1..T4、X 与 de_c（48 字节）为原文给出的常量表；原文 de() 与上骨架逐行等价（原文在每轮打印中间值辅助核对）。

## 变体与关联

- 同类动态轨迹手法：在 VM 分发点/解释器主循环下断记录字节码或寄存器序列，再还原语义（参见 [[ctf-reverse-signal-based-vm-exception-opcode-ptrace-child]]、[[ctf-reverse-tls-callback-exception-vm-sm3-maze]] 等异常/回调风格混淆）。
- 关联：[[ctf-reverse-ollvm-flat-xor-dict-template-recover]]（OLLVM 平坦化的静态模板还原；本卡是异常分发式平坦化 + 动态轨迹）。
- 关联：[[code-analysis-reverse-obfuscation-cpp-exception-flow-runtime-decrypt]]（同为 C++ 异常处理藏逻辑，但那张是异常流里运行时解密；本卡是异常分发点做控制流平坦化 + 轨迹还原）。
- 变体：分发点寄存器不一定是 $rax（可能是异常对象指针的内存字段/虚表），可在分发点读出选择子再记录；若分发逻辑混淆更重，可用 Intel PT / QEMU 插桩记录间接跳转目标替代单点断点。
- 求逆变体：若正向轮混合了加法/乘法常量，按"先减/先乘逆元"同样从最后一轮倒序撤销；注意查表中间值的存在会打破朴素"异或自逆"直觉，必须按正向读取时刻重算。

## 检测与防御

- 这是逆向题型；防御方角度：异常分发式平坦化可抬高静态分析成本，但动态轨迹（断点日志、PT 跟踪）能还原；可再加反调试（ptrace 检测、时间差）与内联消除分发点。
- 检测：二进制中出现大量相似的 `__cxa_throw`/`_Unwind_Resume`/SEH 结构、单点被大量 handler 引用；运行时同一地址被高频命中且 `$rax` 呈序列变化。
- 加固：关键校验分散到多个独立状态机、加密轮函数加不可逆/依赖输入的分支，使线性轨迹不足以还原；同时对表数据做运行时解密而非静态常量。
