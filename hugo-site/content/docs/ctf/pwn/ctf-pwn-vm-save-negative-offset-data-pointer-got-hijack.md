---
id: ctf-pwn-vm-save-negative-offset-data-pointer-got-hijack
title: 虚拟机解释器 save 偏移未校验：负偏移改写数据段指针指向 GOT，借 VM 内存读写把 puts 换成 system
type: scenario
domain: ctf
path: ctf/pwn
technique: vm-save-negative-offset-data-pointer-got-hijack
tags:
- ctf
- pwn
- vm
- bytecode
- interpreter
- signed-offset
- oob-write
- got-hijack
- libc-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1242
  verified_at: '2026-12-14T10:41:03+08:00'
  notes: 已对照原文与14张截图核对：VM 指令/操作数 chunk、mov 追加不判负、save 负偏移改段指针指向 GOT、读 puts@GOT 减差值写回 system、name 传 /bin/sh 触发等环节与原文一致；PoC 为原文脚本结构整理未复跑；原文为 CTF 题无组件版本信息；dedup 对比同域 VM 卡均非同链
url: /docs/ctf/pwn/ctf-pwn-vm-save-negative-offset-data-pointer-got-hijack/
draft: false
kb_aliases:
- VM save 负偏移
- VM 数据段指针劫持
- chunk 元数据覆写
- VM 内存读写改 GOT
- 虚拟机 GOT 劫持
- load/save 偏移未校验
---

## 一句话结论

自定义栈式虚拟机把指令段和操作数段放在带元数据的 chunk 里，内存读写指令 `load(offset)`/`save(value, offset)` 不校验 offset；用负偏移改写操作数 chunk 的段指针字段、使其指向 GOT 后，VM 自身的 load/save 就变成对 GOT 的任意读写——先读 `puts@GOT` 泄露 libc，再按 `puts-system` 差值把 `puts@GOT` 写回 `system`，最后程序用攻击者可控的名字（如 `/bin/sh`）调用 puts 即执行 `system("/bin/sh")`。

## 原理

- **题目形态**：程序依次读取 name、instruction、data 三段输入；instruction 按空白切分后映射为 `push/pop/add/sub/mul/div/load/save` 操作码存入指令 chunk，data 用 `atol` 解析为整数存入操作数 chunk。两个 chunk 都用同一个追加函数 `mov(chunk, val)`：`idx = chunk->idx + 1; if (idx == chunk->size) return 0; *(chunk->section_ptr + 8*idx) = val; chunk->idx = idx;`——只做 `idx == size` 的相等判断。
- **执行方式**：VM 从指令 chunk 取操作码，从操作数段取字面量；`save(value, offset)` 把 value 写到数据段 offset 处，`load(offset)` 从数据段 offset 处读值压栈。offset 来自攻击者提供的整数，是有符号的且完全不校验范围。
- **关键原语**：chunk 的元数据（包括决定数据段基址的指针字段）就位于数据区之前的固定负偏移处。一条 `save(GOT_BASE, -3)` 形式的负偏移写就能把数据段指针改写成二进制中可写的 GOT 区域（非 PIE 时是固定地址，如 `0x404088`）。
- **为什么能变成 GOT 读写**：段指针被劫持后，VM 后续的 push/load/save 全部以 GOT 为段基址，利用脚本用 push/load/add/save 的组合完成“读 `puts@GOT` → 减去同一 libc 内 `puts-system` 的固定差值 → 写回 `puts@GOT`”（具体哪条指令命中哪个 GOT 槽由数据段下标决定，换题需重新标定）。整个利用只用 VM 自己的合法指令，不需要宿主栈溢出。
- **触发最终危害**：利用脚本把 name 设为 `/bin/sh`，让程序后续某次以 name 为参数的 puts 调用在被改写为 system 后执行 `system("/bin/sh")`。
- **成立边界**：chunk 元数据与数据区在内存上连续（负下标可达）、GOT 可写（非 Full RELRO）、二进制非 PIE（GOT 地址固定）、目标 libc 中 puts 与 system 差值固定。

## 触发条件

- VM 的 load/save 等内存访问指令接受攻击者提供的、未经边界校验的有符号偏移。
- 数据段元数据（段指针/长度等）位于数据区之前，可通过负偏移写到。
- GOT 可写（Partial RELRO 或无 RELRO），且二进制非 PIE 或 GOT 地址可预测。
- 程序后续会以攻击者可控的字符串调用一个可被劫持的 libc 函数（本例 puts）。

## 利用步骤

1. 逆 VM 的输入解析与 chunk 结构：确认指令/操作数的切分方式、追加函数的写入逻辑、chunk 中 idx/size/段指针的字段布局。
2. 用测试输入（如 `push push add pop` 配 `3 1 5`）确认 push/pop/add 的操作数消费顺序，标定 save/load 的参数顺序与数据段基址。
3. 找到数据段指针字段相对数据区的负偏移（本例 -3），构造 `push GOT_BASE; push -3; save` 把段指针改成 GOT。
4. 在 VM 程序里继续用 load 读出 `puts@GOT`、add 减去 `puts-system`、save 写回，得到 `puts@GOT = system`。
5. name 输入 `/bin/sh`，VM 执行完后程序对 name 的 puts 调用触发 `system("/bin/sh")`。
6. 校验：确认 GOT 地址与目标 libc 的 puts/system 偏移匹配，二进制未开启 Full RELRO。

## PoC

```python
from pwn import *

p = process('./pwn')
libc = ELF('/lib/x86_64-linux-gnu/libc.so.6')

p.sendlineafter('name:\n', '/bin/sh')
# 指令书写顺序即执行顺序（程序内部反序压入指令段）
p.sendlineafter('instruction:\n', 'push push save push load push add push save')

# GOT 基址（非 PIE 固定）；-3 为数据段指针字段相对数据区的负下标
got_base = 0x404088
offset = -(libc.sym['puts'] - libc.sym['system'])
data = [got_base, -3, -12, offset, -12]
p.sendlineafter('data:\n', ' '.join(str(x) for x in data))
p.interactive()
```

说明：PoC 按原文利用脚本整理为结构示意，`-3`/`-12` 等下标与目标 chunk 布局相关，换题需重新标定；未复跑。

## 变体与关联

- 变体：负偏移也可改写 chunk 的 size/idx 等其他元数据，或把段指针指向 .bss 中的其他全局表（如函数指针表）；若 GOT 只读，可把目标换成可写的 libc 钩子或返回地址。
- 关联：其他 VM 越界原语见 [[ctf-pwn-bytecode-vm-signed-offset-oob-write-global-command-system]]（有符号偏移越界写相邻全局缓冲区）、[[ctf-pwn-custom-vm-oob-register-index-handle-syscall-hijack]]（越界寄存器索引改函数指针）、[[ctf-pwn-custom-vm-opcode-native-memory-got-restart-onegadget]]（VM 原生内存读写改 GOT）。
- 边界：VM 若校验偏移范围、chunk 元数据与数据区分离分配、开启 Full RELRO/PIE/ASLR，该链需另寻原语。

## 检测与防御

- 解释器实现：所有 VM 内存访问对偏移做有符号上下界检查；元数据与数据区分离并加隔离；段指针等控制字段不放在可被负下标触及的连续内存。
- 二进制加固：Full RELRO 使 GOT 只读，PIE+ASLR 隐藏地址。
- 分析侧：审计 `switch(opcode)` 中 load/save/store 的 offset 来源，检查追加函数的 `idx == size` 相等判断与负偏移写入路径。
