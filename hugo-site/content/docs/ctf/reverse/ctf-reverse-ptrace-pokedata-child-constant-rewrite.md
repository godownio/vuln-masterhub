---
id: ctf-reverse-ptrace-pokedata-child-constant-rewrite
title: 父进程 ptrace(PTRACE_POKEDATA) 改写子进程常量：静态偏移 4 运行时变 3，按改写后的值逆向循环移位
type: scenario
domain: ctf
path: ctf/reverse
technique: ptrace-pokedata-child-constant-rewrite
tags:
- ctf
- reverse
- ptrace
- self-debugging
- linux
- anti-analysis
- dynamic-analysis
- patch
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1114
  verified_at: '2026-12-13T03:50:15+08:00'
  notes: 已对照原文与图29/30/31核对：father .data中addr dd 60004040h、son .data中dword_60004040初始4为循环移位位数、密文byte_60004020，父进程PTRACE_POKEDATA写入3后需按ROL3逆推，卡片与PoC脚本enc<<3|enc>>5一致；与TRACEME反调试卡及父进程改EIP卡机制不同；标题别名正文无比赛名，题无版本不设versions
url: /docs/ctf/reverse/ctf-reverse-ptrace-pokedata-child-constant-rewrite/
draft: false
kb_aliases:
- PTRACE_POKEDATA 改常量
- 父进程修改子进程数据
- fork execl ptrace 自调试
- 运行时偏移变化
- 循环移位逆向
- father son ptrace
---

## 一句话结论

Linux 题把程序拆成 father/son 两个 ELF：father `fork()` 后子进程 `ptrace(PTRACE_TRACEME)` 并 `execl("./son", ...)`，father 用 `ptrace(PTRACE_POKEDATA, addr, addr, 3)` 把 son 用于循环移位的全局常量从静态初始值 4 改成 3，再 `PTRACE_CONT` 放行；只做静态分析会按 4 逆推出乱码，必须按父进程改写后的运行时值 3 逆向（`plain = ROL(cipher, 3)`）才能还原明文。

## 原理

- **父子进程自调试结构**：father 里 `fork()` 返回 >0 为父进程、=0 为子进程；子进程调用 `PTRACE_TRACEME` 声明“允许父进程调试我”，随后 `execl()` 把自身替换为 `./son` 并把输入作为参数传入。父进程 `wait()` 后成为子进程的 tracer，可读写其地址空间。
- **PTRACE_POKEDATA 的语义**：`ptrace(PTRACE_POKEDATA, pid, addr, data)` 把 `data` 写入被跟踪子进程 `addr` 处的一个机器字。father 二进制中 `addr` 以字面量 `0x60004040` 存放（ELF 非 PIE、固定加载基址），与 son 里同名全局变量地址一致，于是父进程可以直接改写子进程的全局数据。
- **为什么静态分析会错**：son 的加密循环把 `dword_60004040` 当作右移位数：`out = (s >> shift) | (s << (8 - shift))`，该变量在 `.data` 中的初始值写死为 4，静态读代码会按 4 逆运算；但运行时父进程在子进程执行前把它改成 3，真实变换是 `ROL` 3 位，按 4 逆运算得到的是错误字节。
- **识别关键**：看见 `fork` → 子进程 `PTRACE_TRACEME` → `execl` → 父进程 `wait` + `PTRACE_POKEDATA` + `PTRACE_CONT` 的组合，就必须解析 POKEDATA 的第 3/4 个参数（地址与写入值），再到 son 中找该地址上的变量被谁使用。
- **逆向**：按运行时 shift=3 对密文做反向循环移位（`((c << 3) | (c >> 5)) & 0xff`），逐字节即可恢复明文；若父进程改的是标志位/比较值，思路同理——以 POKEDATA 写入的值为准重算。

## 触发条件

- Linux ELF 题由 father/son（或等价的两个可执行文件）组成，需放在同一目录运行。
- father 使用 `fork`/`execl`/`wait`/`ptrace` 系列，子进程 `PTRACE_TRACEME`，父进程有 `PTRACE_POKEDATA` 调用。
- son 中对应地址的变量参与校验/解密运算；文件为非 PIE 或地址可静态对应。
- 分析者允许静态分析 + 动调（gdb/IDA）任一方式确认运行时值。

## 利用步骤

1. 打开 father，定位 `fork()` 后的父子分支：子进程分支通常是 `ptrace(PTRACE_TRACEME, 0, 0, 0)` + `execl("./son", "son", &s, 0)`；父进程分支是 `wait()` + `ptrace(PTRACE_POKEDATA, ...)` + `ptrace(PTRACE_CONT, ...)`。
2. 解析 POKEDATA 参数：案例 father 的 `.data` 中有 `addr dd 60004040h`，写入值为 `3`；即父进程把 son 的 `0x60004040` 处数据从初始 4 改为 3。
3. 打开 son，找到该地址的符号（如 `dword_60004040`，初始值 4）及其引用：案例中它是循环移位位数，变换为 `byte = (s >> shift) | (s << (8 - shift))`。
4. 取 son 中的密文数组（比较用 `byte_60004020`）与运行时偏移 3，写脚本逆向：每个密文字节按 `ROL(c,3)` 还原。
5. 校验输出可打印、符合 flag 格式；如与静态假设（偏移如 4）结果不符，回到 POKEDATA 参数确认实际写入值。
6. 也可动态验证：在 father 的 `PTRACE_POKEDATA` 之后、`PTRACE_CONT` 前读子进程内存，确认变量已变成 3。

## PoC

father 关键调用形态：

```c
pid_t pid = fork();
if (pid > 0) {                      // 父进程
    wait(NULL);
    ptrace(PTRACE_POKEDATA, pid, 0x60004040, 3); // 把 son 的移位常量 4 改为 3
    ptrace(PTRACE_CONT, 0, 0, 0);
    wait(NULL);
} else {                            // 子进程
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    execl("./son", "son", input, 0);
}
```

son 中被改写的常量与变换：

```c
// .data: 0x60004040 处初始值 4，运行时被父进程改为 3
byte_out[i] = ((unsigned char)input[i] >> shift)
            | (input[i] << (8 - shift));
```

按运行时 shift=3 逆向：

```python
enc = [0xCC, 0x8D, 0x2C, 0xEC, 0x6F, 0x88, 0xED, 0xEB, 0x2F, 0xED,
       0xAE, 0xEB, 0x4E, 0xAC, 0x2C, 0x8D, 0x8D, 0x2F, 0xEB, 0x6D,
       0xCD, 0xED, 0xEE, 0xEB, 0x0E, 0x8E, 0x4E, 0x2C, 0x6C, 0xAC,
       0xE7, 0xAF]
print(''.join(chr(((c << 3) | (c >> 5)) & 0xFF) for c in enc))
```

## 变体与关联

- ptrace 反调试（TRACEME 返回值比较 + jz→jnz patch + 栈上自解密 dump）见 [[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]；本卡不是检测调试器，而是父进程主动改写子进程数据，静态参数与运行时不一致。
- 父进程改写子进程 EIP/Rip 的自我调试反调试（CreateProcess + SetThreadContext）见 [[ctf-reverse-parent-child-selfdebug-blowfish-vm-stackqueue]]；机制同为“父进程控制子进程”，但改写目标与平台不同。
- 变体：`PTRACE_POKEDATA` 可改标志位、密钥、比较长度；也可用 `PTRACE_POKEUSER` 改寄存器；地址可与 son 符号通过固定基址（非 PIE）直接对应。
- 边界：PIE 二进制基址随机化时需先取子进程加载基址；父进程写入在 `PTRACE_CONT` 前后时机不同，动调读内存时需确认已写入。

## 检测与防御

- 分析侧检测信号：father 中出现 `fork`+`execl`+`ptrace(PTRACE_POKEDATA/PTRACE_CONT)` 组合，且 son 存在被引用的全局常量；不要只静态逆推 son，要与 father 的 POKEDATA 参数联合分析。
- 防御（实现侧）：此类自调试/POKEDATA 改写只是提高静态分析成本，不能作为安全边界；敏感校验应放服务端或加完整性绑定。
- CTF 设计侧：可用非 PIE 简化地址对应，或在 POKEDATA 中写入与初始值不同的数据制造静态/动态差异；避免仅用固定常量导致可被脚本直接逆推。
