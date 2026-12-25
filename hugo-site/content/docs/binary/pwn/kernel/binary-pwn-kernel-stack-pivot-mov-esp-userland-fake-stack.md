---
id: binary-pwn-kernel-stack-pivot-mov-esp-userland-fake-stack
title: 内核栈溢出空间不足时栈迁移：mov esp, imm32 gadget 切到用户态 mmap 的 fake stack 执行完整 ROP 链
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-stack-pivot-mov-esp-fake-stack
tags:
- kernel
- pwn
- stack-pivot
- kernel-rop
- stack-overflow
- privilege-escalation
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V903
  verified_at: '2026-11-17T12:18:18+08:00'
  notes: 已对照原文核对：mov esp,0x5b000000;pop r12;pop rbp;ret gadget 地址 0xffffffff8196f56a、mmap(0x5b000000-0x1000,0x2000) 两页、fake_stack[0]=0xdead 坐实第一页避免 double fault、offset=0x1000/8、溢出 payload 仅覆盖返回地址，均与原文 stack_pivot 代码一致；原文只给代码未单独展示该链输出（同文其他链已取 root），confidence medium 恰当；SMAP 失效/KPTI 需 trampoline 为合理推断；PoC 未在本机复跑
url: /docs/binary/pwn/kernel/binary-pwn-kernel-stack-pivot-mov-esp-userland-fake-stack/
draft: false
kb_aliases:
- 内核栈迁移
- kernel stack pivot
- mov esp 0x5b000000
- fake stack
- 用户态假栈
- 栈溢出面 ROP
---

## 一句话结论

内核栈溢出可控长度只够覆盖返回地址（继续写会踩坏栈上其他帧的 cookie 触发 stack guard）时，把返回地址改成一条直接改写栈指针的 gadget（如 `mov esp, 0x5b000000 ; pop r12 ; pop rbp ; ret`），让 rsp 切到用户态提前 `mmap` 好的 fake stack，在其中的固定页上布置完整 ROP 链（`prepare_kernel_cred(0)` → `commit_creds` → 返回用户态），溢出载荷只剩一个返回地址，即可完成 kernel ROP 提权。

## 原理

- **为什么需要栈迁移**：完整内核提权 ROP 链（`pop rdi`、`prepare_kernel_cred`、`mov rdi, rax` 搬运、`commit_creds`、`swapgs/iretq` 或 KPTI trampoline、iret 帧）需要几十个 qword；若溢出点只能覆盖到返回地址附近，把整条链写在内核栈上会覆盖更高地址处的其他栈帧及其栈保护 cookie，触发 stack guard 直接终止（原文实测 payload 过大即崩溃）。用户态 ROP 常用的 `leave; ret` 依赖保存的 rbp，而内核态有大量可直接改 `esp/rsp` 的 gadget，利用更简单。
- **gadget 语义**：x86-64 上写 32 位 `esp` 会零扩展高 32 位。gadget `mov esp, 0x5b000000 ; pop r12 ; pop rbp ; ret` 执行后 rsp=0x5b000000，然后从新栈弹出两个值到 r12/rbp，再 `ret` 取走 fake stack 上的第一个 ROP 地址。只要立即数是页对齐、可映射的用户地址即可。
- **fake stack 布置**：在用户态提前 `mmap` 两页 `[0x5b000000-0x1000, 0x5b000000+0x1000)`，ROP 链从 0x5b000000（第二页）开始。之所以往前多映射一页：ROP 链调用的内核函数会使用栈，且栈向低地址增长，esp=0x5b000000 时向下的栈空间落在第一页；若 esp 指向页首，调用时栈空间不足会异常结束。
- **第一页必须写一次的原因**：匿名页的页表项通常在首次访问（写入）时才建立；只读映射/只映射不触碰时，fake stack 在缺页处理前并未真正插入页表。若第一页从未被写，ROP 在内核态压栈/取数触发缺页，内核无法在异常上下文修复栈访问，直接 double fault panic（原文观察到 `PANIC: double fault`）。因此先写一个 dummy 值（如 `fake_stack[0]=0xdead`）把第一页坐实。
- **SMEP 不影响、SMAP 会阻断**：fake stack 的访问是数据读写，SMEP 只禁止在用户页取指，故 SMEP 开启时该方式仍可用；但 SMAP 禁止内核态访问用户页数据，SMAP 开启时内核读写 fake stack 会触发页错误，该方式失效——此时应改用完全不依赖用户内存的纯内核 ROP 链。
- **KPTI 不阻断 fake stack**：KPTI 下内核页表仍保留用户空间映射（供 `copy_from_user` 等使用），fake stack 可正常访问；KPTI 只影响链尾返回用户态的路径（需 trampoline 切页表）。

## 触发条件

- 存在可控内核栈返回地址的溢出（典型为驱动 write 处理函数），且已能绕过栈 canary（如先泄露 cookie）。
- 溢出可控长度有限，不足以在内核栈上布置完整 ROP 链；或继续写会破坏相邻栈帧 cookie。
- 能在用户态用 `MAP_FIXED` 在 gadget 立即数地址建立映射（示例 0x5b000000，页对齐且未被占用）。
- 目标开启 SMEP（不影响）但 **未开启 SMAP**；KPTI 状态不限。
- 已知内核基址/gadget 与 `prepare_kernel_cred`、`commit_creds` 地址（KASLR 关闭或已泄露）。

## 利用步骤

1. 在内核镜像 gadget 中寻找直接改栈指针的指令：`mov esp, imm32 ; pop ... ; ret`、`mov rsp, imm`、`xchg` 类等，确认立即数页对齐、地址可由用户态映射。
2. `mmap((void*)(addr-0x1000), 0x2000, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_PRIVATE|MAP_FIXED, -1, 0)` 建立两页 fake stack（是否需要 PROT_EXEC 取决于用途，作为栈只需读写；原文用了 RWX）。
3. 向第一页写一个 dummy 值，确保页表项已建立，避免内核态缺页 double fault。
4. 从第二页起按 gadget 的 pop 数量放占位，然后布置完整 ROP 链：`pop rdi; 0; prepare_kernel_cred; 搬运 gadget; commit_creds; 返回用户态路径; iret 帧`。
5. 构造溢出 payload：`[cookie][保存 rbp/填充][pivot gadget 地址]`，只覆盖到返回地址；触发溢出。
6. 返回地址被 pivot gadget 接管后 rsp 切到 fake stack，ROP 链执行提权并返回用户态 `get_root_shell`。

## PoC

```c
// 示例：把栈迁到 0x5b000000 的用户态 fake stack
unsigned long *fake_stack = mmap((void*)(0x5b000000 - 0x1000), 0x2000,
    PROT_READ | PROT_WRITE | PROT_EXEC,
    MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, -1, 0);
unsigned offset = 0x1000 / 8;
fake_stack[0] = 0xdead;          // 坐实第一页，避免 double fault
fake_stack[offset++] = 0;        // pop r12
fake_stack[offset++] = 0;        // pop rbp
fake_stack[offset++] = pop_rdi_ret;
fake_stack[offset++] = 0;
fake_stack[offset++] = prepare_kernel_cred;
/* ... commit_creds、swapgs;iretq/KPTI trampoline 与 iret 帧 ... */

unsigned long payload[60];
unsigned long off = 0x80 / 8;
payload[off++] = cookie;
payload[off++] = 0; payload[off++] = 0; payload[off++] = 0;
payload[off++] = 0xffffffff8196f56a;  // mov esp, 0x5b000000 ; pop r12 ; pop rbp ; ret
write(global_fd, payload, sizeof(payload));
```

原文给出该方式完整代码但未单独展示提权输出（同文其他链已在该环境验证可取 root）；PoC 未在本机复跑，地址仅示意。

## 变体与关联

- **gadget 变体**：`mov esp, imm32` 最直接；也可用 `pop rsp; ret`（需要把目标地址放在栈上）、`xchg eax, esp; ret`（eax 可控时）等；关键是让 rsp 落到用户可控内存。
- **内核线程栈上的替代**：若不能映射固定用户地址，可考虑 physmap spray + ret2dir 把用户页当内核栈（见 [[binary-pwn-kernel-ret2dir-physmap-spray-rop-commit-creds]]），或 pt_regs 栈迁移（见 [[binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration]]）。
- **SMAP 边界**：SMAP 开启时本方式失效（内核访问用户页栈触发页错误）；应改用 [[binary-pwn-kernel-smep-bypass-kernel-rop-commit-creds]] 的纯内核 ROP 链，链尾按 [[binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline]] 返回。
- **用户态栈迁移对照**：用户态 `leave; ret` 迁 BSS 的方式见 [[binary-pwn-stack-pivot-leave-ret-bss]]；内核态因 gadget 丰富，直接改 esp/rsp 更常见。
- 边界：SMAP 开启、目标地址不可 mmap（低于 mmap_min_addr 或被占用）、第一页未坐实、payload 过长触发 stack guard 时失败。

## 检测与防御

- 检测：内核态 rsp 突然指向用户地址范围（栈回溯/异常时 rsp 高位不像内核栈）；double fault 与内核栈溢出崩溃；进程映射可疑固定低地址可执行页。
- 防御：开启 SMAP（直接阻断用户页作内核栈）与 SMEP/KPTI/KASLR；内核栈加 canary、修复栈溢出；限制 `mmap_min_addr`、监控固定地址 `MAP_FIXED` 映射；内核编译期减少可用改栈 gadget。
