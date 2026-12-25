---
id: binary-pwn-rop-two-stage-xchg-heap-stack-pivot
title: 间接调用点只有 ecx 持有堆指针：xchg eax,ecx; call [eax] 接 xchg eax,esp 两步栈迁移到堆执行 ROP
type: scenario
domain: binary
path: binary/pwn/rop
technique: two-stage-xchg-heap-stack-pivot
tags:
- pwn
- rop
- i386
- stack-pivot
- gadget
- heap
- xchg
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:07:35+08:00'
  notes: 已对照原文与 exp 核对；xchg eax,ecx 接 call [eax] 与 xchg eax,esp 的 gadget 组合及 payload 布局与 exp 一致；未在本机复跑
url: /docs/binary/pwn/rop/binary-pwn-rop-two-stage-xchg-heap-stack-pivot/
draft: false
kb_aliases:
- 两步栈迁移
- xchg eax,esp 栈迁移
- xchg eax,ecx 接 call [eax]
- 堆上 ROP
- ecx 栈迁移
- 寄存器交换栈迁移
---

## 一句话结论

32 位程序通过 `call [v2+4]` 间接调用、调用前 `mov ecx, [notes+idx*8]` 把 note 堆指针留在 ecx 时，若 v2 可控，可布置 v2=payload+4，使 `*(DWORD*)v2==0` 且 `[v2+4]` 为 gadget1（`xchg eax, ecx; call dword [eax]`）：xchg 后 eax=堆指针，`call [eax]` 取出 payload 头部的 gadget2（`xchg eax, esp; ...; ret`），esp 随之落到堆 payload，弹过填充后 ret 进入 system/ROP 链。

## 原理

- 调用点寄存器状态：`mov ecx, [eax+edx*8]` 把 note 指针装入 ecx，后续未改写；随后 `mov eax, [eax+edx*8+4]`、`add eax, ecx`、`mov eax, [eax]`、`test eax, eax`、`jnz`，为零时 `mov eax, [v2+4]; call eax`。所以 call 时 eax=被调地址，ecx=note 堆指针。
- gadget1 `xchg eax, ecx` 后 eax=note 堆指针、ecx=原 gadget1 地址；紧跟的 `call dword [eax]` 从堆 payload 第一个 dword 取 gadget2 地址并调用。
- gadget2 `xchg eax, esp` 把 esp 与 eax（仍为堆指针）交换，栈顶落到可控堆块；`add esp, 0x14; pop; pop; ret` 跳过填充，把控制流转到 payload 中布置的下一个返回地址。
- 关键前提是 v2 指向 payload 中一个“值为 0 的 dword”之后（如 payload+4）：这样 `*(DWORD*)v2==0` 进入 call 分支，且 `[v2+4]` 恰好是 gadget1 地址；payload[0] 放 gadget2，payload 后续放 system 与参数。
- 该技巧适合无法直接控制 esp、但某个寄存器（示例 ecx）恰好持有可控缓冲地址的 32 位间接调用场景；用两段寄存器交换把该地址搬进 esp，避免依赖 leave/ret 或栈上已有可控数据。

## 触发条件

- 32 位程序存在可控函数指针的间接调用（call eax/call [reg]），且调用时某寄存器持有攻击者可控缓冲区地址；
- 可找到 `xchg eax, <持有堆指针的寄存器>; call [eax]` 类 gadget 与 `xchg eax, esp; ...; ret` 类 gadget（libc 或程序内均可）；
- 可控缓冲区内容可布置：首 dword 为第二段 gadget 地址，偏移 0x14 后为 ROP 链；
- 已获得 libc 基址（示例使用 libc gadget 与 system）。

## 利用步骤

1. 在调用点反汇编确认 call 前各寄存器：哪个寄存器保存堆/缓冲区指针（示例 ecx），eax 从何处取值。
2. 在 libc/程序中找 `xchg eax, ecx; call dword [eax]`（或 xchg eax, <reg> 后间接 call）与 `xchg eax, esp; ...; ret`。
3. 布置堆 payload：offset 0 = gadget2；offset 4 = 0（满足 `*(DWORD*)v2==0`）；offset 8 = gadget1；0x14 后放填充与 ROP 链（ret 槽后接 system 与 /bin/sh 指针）。
4. 令 v2 = payload+4（通过残留指针或任意写把可控指针字段设成该值），触发间接调用。
5. gadget1 交换 eax/ecx 后 `call [eax]` 调 gadget2；gadget2 把 esp 迁到 payload，弹 0x14 填充后 ret 进入 ROP，system("/bin/sh")。
6. 若偏移不匹配，按 gadget2 的 add esp/pop 数量调整 payload 布局。

## PoC

```text
payload（32 位小端）：
  +0x00: gadget2        # xchg eax, esp; sal bh,0xd8; mov esi,eax; add esp,0x14; mov eax,esi; pop ebx; pop esi; ret
  +0x04: 0              # 满足 *(DWORD*)v2 == 0
  +0x08: gadget1        # xchg eax, ecx; cld; call dword [eax]
  +0x0c: 填充
  +0x10: 填充
  +0x14: 填充          # pop ebx
  +0x18: 填充          # pop esi
  +0x1c: system
  +0x20: 0             # system 的返回地址占位
  +0x24: "/bin/sh" 指针
v2 = payload + 4
```

```python
# 示例 libc-2.23 i386 的 gadget 偏移（需按目标 libc 重新确认）
magic_gadget1 = libc_base + 0x161871   # xchg eax, ecx ; cld ; call dword [eax]
magic_gadget2 = libc_base + 0x72e1a    # xchg eax, esp ; ... ; add esp,0x14 ; pop ebx ; pop esi ; ret
```

说明：gadget 偏移与 payload 布局来自 32 位示例环境的参考 exp，未在本机复跑。

## 变体与关联

- gadget1 的 xchg 目标寄存器可换成实际持有缓冲地址的寄存器；`call [eax]` 也可换成 `jmp [eax]` 等间接转移。
- 第二段也可用 `mov esp, <reg>; ret`、`leave; ret`、`xchg esp, <reg>` 等代替 `xchg eax, esp`。
- 关联：[[binary-pwn-rop-bss-fake-stack-frame-ecx-indirect-jump-mprotect-shellcode]]（同为 ecx 持指针的间接跳转栈迁移）；[[binary-pwn-rop-jop-dispatcher-jumptable-xchg-syscall-execve]]（xchg 类 gadget 组链）；[[binary-pwn-heap-spray-fixed-address-probe-heap-base]]（同一链中堆 payload 的布置）。
- 边界：栈迁移后仍需满足 ROP 链的 gadget 与参数约束；payload 地址含 0x00 导致复制截断、gadget2 的 add esp 偏移不匹配、或调用点寄存器状态与示例不同，都需要重新调整；64 位调用约定不同，思路需重新适配。

## 检测与防御

- 防御：开启 CET/影子栈等控制流保护（对传统 ROP 有效）；避免把用户可控数据当函数指针或经间接 call 调用；对关键调用点使用 CFI；堆上数据不可执行（NX）只能阻止直接执行 shellcode，不能阻止本卡这类 ROP 迁移，需要控制流完整性措施。
- 检测：程序出现异常的 `xchg eax, esp` 类 gadget 执行序列（栈指针跳到堆区间）；调用栈中 esp 落在堆地址；间接调用目标落在 libc 的非预期偏移。
- 审计：关注 `call [可控指针]`、`mov ecx, [可控数组+idx]` 后紧跟间接调用的代码路径，以及堆 payload 可被用户完整控制的管理器。
