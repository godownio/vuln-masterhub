---
id: ctf-reverse-parent-child-selfdebug-blowfish-vm-stackqueue
title: 父进程改写子进程 EIP 的自我调试反调试：附加子进程 + Findcrypt 识别 Blowfish + VM 栈/队列变换逆
type: scenario
domain: ctf
path: ctf/reverse
technique: parent-child-self-debug-blowfish-vm-stack-queue
tags:
- ctf
- reverse
- anti-debug
- self-debugging
- blowfish
- vm
- idapython
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V966
  verified_at: '2026-11-18T09:32:26+08:00'
  notes: 已对照8175原文与图10-14核对：图10为 sub_140014080 中 CreateProcess(0x140020034)+GetThreadContext+Context.Rip=0x1400113A7+SetThreadContext+ResumeThread，与卡中自我调修改子进程Rip及该地址一致；图11为对 flag{i_am_not_right_but_i_believe_you_can_find_out_what_happened} 的 quick_sort 与码表异或；图12 switch 按 opcode & 0xff 分发；图13/14 IDAPython 按 byte_140021150 每8字节取 Qword&0xff dump opcode、按比较数据取64字节，与卡中 VM 描述一致；正文 exp 的 ans[i]-=a[i]*(i+1)*4、整体反转、Blowfish ECB key who_am_i 与卡 PoC 一致。dedup：与 ptrace 父子门控卡（Linux PTRACE/GETREGS）和通用 attach 绕过卡（启动期反调试）机制不同，理由成立。CTF题不涉及组件版本。未验证点：PoC未实际运行
url: /docs/ctf/reverse/ctf-reverse-parent-child-selfdebug-blowfish-vm-stackqueue/
draft: false
kb_aliases:
- 父进程设置子进程 RIP
- SetThreadContext 反调试
- 附加子进程调试
- Findcrypt Blowfish who_am_i
- VM 链栈链队列变换
- opcode & 0xff 垃圾数据
---

## 一句话结论

PE64 题把关键逻辑放进子进程并用父进程改它的 EIP 来执行（自我调试反调试，IDA 里下断点根本不命中）；绕过方法是附加子进程调试。关键函数线程先对一段字符串快速排序并用结果异或解密两张表，Findcrypt 可直接识别出 Blowfish（key `who_am_i`）；随后是一段 vm 保护，按 `& 0xff` 过滤垃圾 opcode、用 IDAPython 导出操作序列后，逆“链栈倒序 + 链队列每 4 元素做 `ans -= n*data`”的变换，再 Blowfish 解密即可得到 flag。

## 原理

- **自我调试反调试**：父进程 `CreateProcess` 创建子进程后取线程上下文（`GetThreadContext`），把 `Context.Rip` 改成关键函数地址（案例 `0x1400113A7`），再 `SetThreadContext` + `ResumeThread`。用户输入的代码路径其实在子进程里，父进程只是调度器；在 IDA 里对父进程流程下断点自然不命中，且单步/断点会被这种结构绕开。
- **附加子进程**：识别到 `CreateProcess/GetThreadContext/SetThreadContext/ResumeThread` 组合后，等子进程起来再 attach（或父进程起子进程时挂起、直接 attach 子进程），在子进程的 Rip 目标函数上调试即可看到真实逻辑。
- **线程内表解密**：关键函数创建线程，对 `flag{i_am_not_right_but_i_believe_you_can_find_out_what_happened}` 做快速排序，用排序结果（及相关数据）对程序中的两张表做异或解密。附加调试时该线程通常已执行完，表已还原，因此 `Findcrypt` 能直接把加密常量识别为 Blowfish，key 为 `who_am_i`。
- **VM opcode**：解释器的 opcode 先 `& 0xff` 再分发，其余高位是垃圾数据，静态看很像大量无效分支；用 IDAPython 按程序顺序打印 `*(_QWORD*)byte_table[8*j] & 0xff` 之类的取值，即可还原真实操作序列（案例输出了一串 0x10/0x1a/0x4a/0x6a 等）。
- **栈/队列变换**：VM 初始化链栈与链队列；把 Blowfish 加密后的字符串依次压栈、再出栈（整体倒序），然后入队；当入队元素数 `% 4 == 0` 时，取当前队列长度 `n` 和 opcode 表中的一个 `data`，把刚入队的 4 个字节按整数 `ans` 做 `ans -= n * data`。最终按 4 字节与 opcode 表中的比较数据比较，64 字符共 16 组全部相等即通过。
- **逆运算**：把密文按 4 字节整数分组，减去 `n*data`（n 即 4、8、…、64，等价于 `(i+1)*4`），重新打包后整体反转（抵消入栈倒序），再用 Blowfish ECB 解 `who_am_i`。案例脚本正是此流程。

## 触发条件

- 程序在入口附近出现 `CreateProcess` + `Get/SetThreadContext` + `ResumeThread`，且入口流程明显是假路径。
- 关键函数由线程执行，静态数据中有明显被异或/排序处理过的表。
- 存在 opcode 解释器结构与大量被掩码的常量。

## 利用步骤

1. IDA 载入，从可疑字符串/数据表交叉引用回溯真实流程（案例从 base64 字符串上方的表定位真实分支再到 main）。
2. 识别自我调试：定位父进程改子进程 `Rip` 的代码，确认关键函数地址；不要死磕父进程断点。
3. 运行程序并附加子进程（或用挂起方式启动子进程再 attach），在关键函数下断；此时表解密已完成。
4. `Findcrypt` 识别出 Blowfish，记录 key `who_am_i`；确认加密模式（ECB）。
5. 对 VM 段：用 IDAPython 按执行顺序 dump opcode（先 `& 0xff`），重建“压栈→出栈→入队→每 4 元素减 n*data→分组比较”的流程。
6. 按逆流程写脚本解密并打印 flag；用正向重算比对确认。

## PoC

```python
import struct
from Crypto.Cipher import Blowfish

a = [49,102,49,53,53,53,101,49,50,99,56,98,48,51,54,57]   # opcode 表中的 data（16 组）
enc = bytes([...])  # 从 idapython 导出的 64 字节比较数据

ans = []
for i in range(0, 64, 4):
    ans += list(struct.unpack("i", enc[i:i+4]))
out = b""
for i in range(16):
    ans[i] -= a[i] * (i + 1) * 4      # n = (i+1)*4，等价于“当前队列长度 * data”
    out += struct.pack("i", ans[i])
out = out[::-1]                        # 抵消链栈倒序
print(Blowfish.new(b"who_am_i", Blowfish.MODE_ECB).decrypt(out))
```

## 变体与关联

- 与 [[ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar]] 的区别：那张卡是 SMC + 花指令 + 算法层；本卡是“父进程改写子进程 EIP”的自我调试结构，静态断点会失效，必须识别进程模型。
- 与 [[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]] 等 VM 卡的区别：本卡的 VM 不直接校验字节，而是先用链栈/链队列做顺序与数值变换，再交给 Blowfish；逆运算要先还原容器行为。
- 变体：`Rip` 可能改到多个函数、或父进程在运行中反复改写；也可用 `CREATE_SUSPENDED` 直接附加。`& 0xff` 之外若还有长度/校验干扰，按执行顺序动态 dump 更稳。
- 识别 Findcrypt 结果时注意 key 可能从排序后的字符串派生，而不是硬编码常量。

## 检测与防御

- 防御方视角：父进程创建子进程并修改其线程上下文是恶意软件的常见反调试/反沙箱手法，可监控 `SetThreadContext` 修改非自身线程 `Rip`、以及父进程直接控制子进程执行流的组合。
- 分析侧：遇到断点不命中优先检查 `CreateProcess/CreateRemoteThread/SetThreadContext` 与调试状态检查；先理清进程/线程模型再谈算法。
- 对 VM + 标准加密组合，优先用 Findcrypt/常量扫描定算法，再用动态 dump 还原解释器语义，避免陷入垃圾 opcode。
