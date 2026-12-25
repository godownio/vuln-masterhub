---
id: ctf-pwn-vm-index-only-check-raw-address-realloc-residue-leak-freehook
title: VM 只校验寄存器下标、把寄存器值当裸地址：无输出时用 realloc 旧栈残留指针取 libc/heap 基址并任意写 free_hook
type: scenario
domain: ctf
path: ctf/pwn
technique: vm-index-only-check-raw-address-heap-residue-leak-freehook
tags:
- ctf
- pwn
- vm
- out-of-bounds
- heap-residue
- largebin
- free-hook
- setcontext
- orw
- side-channel
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:02:46+08:00'
  notes: 已通读全文并逐张核对 28/28 图片（01/10/25 读缩小版）：seccomp 白名单仅 open/read/brk/close、check_num/check_2_num 只拒绝大于 7、mov 子类型 4 源下标 v25 漏检、子类型 8/16 把寄存器值当裸地址、realloc opcode 20 先 free 后 create_memory、registers 0x70/stack 0x510/shellcode 0x610 布局、largebin fd/bk 与 fd_nextsize 残留、新栈起始 r14/r16 可读 libc/heap 指针、0x151990 bridge gadget 与 setcontext+61 布局均与卡内一致；无比赛名与泄漏字段；原题 exp 未实际运行（偏移依赖目标环境），confidence 已为 medium
url: /docs/ctf/pwn/ctf-pwn-vm-index-only-check-raw-address-realloc-residue-leak-freehook/
draft: false
kb_aliases:
- VM 访存地址未校验
- 寄存器值当裸地址
- check_num 只查下标
- realloc 旧栈残留指针
- 无输出堆残留泄露 libc
- VM pwn 任意读写
---

## 一句话结论

自定义 VM 的访存指令只调用 `check_num`/`check_2_num` 校验寄存器**下标**（≤7），却把寄存器里的值当宿主裸地址直接解引用或写入，一条 `mov r[v15]=r[v25]` 还遗漏了源下标校验；于是 VM 获得越界读与任意读写。在完全没有输出函数的题目里，可先用 VM 自带的 realloc 操作释放旧栈，使 0x510 的旧栈进入 largebin/unsorted bin，在内存里留下 fd/bk（libc 主分配区指针）与 fd_nextsize（堆指针），再用漏检的越界读把这些残留指针取进寄存器、减去调试得到的偏移即得 libc/heap 基址；最后用任意写把 `__free_hook` 改成 bridge gadget，经 setcontext+61 与 ORW 链拿 flag（禁 write 时改走 strcmp 侧信道）。

## 原理

- **VM 内存模型**：`struct registers { int64 r[8]; int64 esp, ebp, eip; int stack_size, stack_hight; }`（0x60 字节）。`create_memory(size)` 校验 `0x100 < size ≤ 0x1000` 后 `malloc(size)` 作为 VM 栈：`r[8]=malloc`、`r[9]=r[8]+size`、`r[8]=r[9]`、`stack_size=size>>3`。堆布局为 registers(0x70) → stack(0x510) → vm_shellcode(0x610)，shellcode 在栈下方阻止其与 top chunk 合并。
- **校验缺口**：`check_num(a1)` 只拒绝 `a1>7`，`check_2_num` 只拒绝两下标任一 `>7`。mov 指令子类型 4 是 `memory->r[v15] = memory->r[v25]`，却只对 v15 调 `check_num`——v25 不受限，`r[14]/r[16]` 等下标直接越出 0x60 的结构体，读到相邻 stack 堆块里的残留数据（下标×8 即偏移，14/16 对应新栈起始附近）。
- **裸地址解引用**：子类型 8 `r[v16] = *(u64*)r[v26]`、子类型 16 `*(u64*)r[v17] = r[v27]` 虽然对两个下标都做了校验，但寄存器里的**值**被当成 64 位裸地址直接读写，不做任何区间限制——即任意读与任意写宿主进程内存。
- **realloc 制造残留**：VM 的 realloc 指令（opcode 20）执行 `free(memory->ebp - 8*stack_size); create_memory(memory, new_size)`——先 free 整个旧栈再分配新栈。旧栈请求大小 0x500（chunk 0x510）超出 tcache 范围，释放后进入 unsorted/largebin，glibc 会往其用户区写入 `fd/bk`（指向 main_arena 内的 libc 地址）以及 `fd_nextsize/bk_nextsize`（堆地址）；create_memory 不会清零新栈，这些残留指针随内存复用保留在新栈中。
- **无输出泄露**：realloc(0x800) 让旧栈进 largebin，再 realloc(0x180) 得到新栈；用漏检的 `mov r[r1], r[r2]` 读下标 14/16（即新栈起始的残留区）得到 libc 指针与 heap 指针，`sub` 减去 gdb 下确定的偏移即得 `libc_base`、`heap_base`，全程不需要程序有任何输出函数。
- **任意写触发**：寄存器里有 libc 基址后，把 `__free_hook` 与 bridge gadget（libc-2.31 的 `mov rdx,[rdi+8]; mov [rsp],rax; call [rdx+0x20]`，偏移 0x151990）算进 r2/r3，用 `mov [r2],r3` 写 `__free_hook`；随后的 realloc 调 `free(旧栈)`，被 free 的栈块指针进入 rdi，bridge gadget 从 `[rdi+8]` 取伪造 ucontext 指针到 rdx，再调用 `[rdx+0x20]`（setcontext+61），恢复寄存器并切栈到堆上已布置的 ROP 链。
- **收尾**：libc 2.31 有 free_hook 且 setcontext 走 rdx；ORW 链为 open("./flag")+read+write；本题沙箱只放行 open/read/brk/close，没有 write，所以用 strcmp 比较猜测前缀 + 程序存活状态作侧信道逐位爆破 flag（该手法与既有侧信道卡同族）。

## 触发条件

- 自定义 VM 的访存指令只校验寄存器下标、不校验寄存器值作为地址的范围；或某个操作数（源/目标）漏检下标。
- 程序没有输出函数（或被 seccomp 禁 write），无法常规泄露地址；但 VM 提供 realloc/扩缩栈一类"释放旧内存"的指令。
- 堆布局中 VM 栈位于寄存器数组之后、其下紧邻已分配块（阻止与 top 合并），free 后该块会进入 largebin/unsorted 并留下 libc/heap 指针。
- 目标 libc < 2.34 保留可写 `__free_hook`（或存在等效可劫持函数指针）；能找到 setcontext 的 rdx 过渡 gadget。
- 存在可读 stdin 的 read 或等价方式布置第二阶段 ROP；沙箱允许 open/read。

## 利用步骤

1. 逆向 VM 结构体、create_memory 与 do_shellcode 分发，确认寄存器数组与 VM 栈的 malloc 方式、尺寸限制。
2. 审计每条指令的校验调用：找到"只查下标不查地址"或"漏查一个操作数下标"的指令，确认寄存器值被当裸地址解引用。
3. 执行 realloc 到大于原栈的尺寸（如 0x800），free 旧栈使其进入 largebin；再 realloc 回较小尺寸（如 0x180），新栈复用含残留指针的内存。
4. 用漏检的越界读从新栈起始的已知下标（如 14/16）读出 fd/bk 的 libc 指针与 fd_nextsize 的堆指针；在 gdb 中比对本进程实际 libc_base/heap_base，得到两个固定偏移。
5. 用 sub 指令把偏移从寄存器值中减掉，得到 r0=libc_base、r1=heap_base（此后不再改这两个寄存器）。
6. 用 push 指令在堆上布置 fake chunk：chunk+8 指向伪 ucontext、ucontext+0x20 放 setcontext+61，并填好恢复出的 rdi/rsi/rdx/rsp 与 ROP 链（open/read 后 strcmp 侧信道或 write）。
7. 计算 `__free_hook` 与 bridge gadget 地址，用 `mov [addr_reg], val_reg` 写入 free_hook。
8. 再次 realloc 触发 free(旧栈)：free_hook → bridge gadget → setcontext+61 → 栈迁移 → ROP 执行。
9. 若沙箱无 write，用 strcmp+程序存活状态侧信道逐位爆破 flag；有 write 则直接输出。

## PoC

VM 字节码骨架（编码与偏移来自本题逆向；下标 14/16、libc_offset/heap_offset、gadget 偏移都必须在目标 libc/堆布局下调试确定）：

```python
from pwn import p8, p32, p64

def add_r(r, num):        return p8(0x61) + p8(1) + p8(r) + p64(num)
def sub_r(r, num):        return p8(0x63) + p8(1) + p8(r) + p64(num)
def mov_r2_t_r1(r1, r2):  return p8(0x12) + p8(4)  + p8(r1) + p8(r2)   # r[r1]=r[r2]，r2 下标未校验
def mov_r_to_memory(a, r):return p8(0x12) + p8(16) + p8(a)  + p8(r)    # *r[a] = r[r]，地址不校验
def realloc_op(size):     return p8(20) + p32(size)
def push(data):           return p8(0xb4) + p8(1) + p64(data)
def push_r(r):            return p8(0xb4) + p8(0) + p8(r)

sc  = realloc_op(0x800) + realloc_op(0x180)          # 旧栈入 largebin 留下 fd/bk、fd_nextsize
sc += mov_r2_t_r1(0, 14) + sub_r(0, libc_offset)     # 越界读残留 libc 指针 -> libc_base
sc += mov_r2_t_r1(1, 16) + sub_r(1, heap_offset)     # 越界读残留堆指针   -> heap_base
# ... push 布置 fake chunk / ucontext / ROP 链 ...
sc += mov_r2_t_r1(2, 0) + add_r(2, free_hook_off)    # r2 = __free_hook
sc += mov_r2_t_r1(3, 0) + add_r(3, magic_gadget_off) # r3 = bridge gadget
sc += mov_r_to_memory(2, 3)                          # __free_hook = bridge gadget
sc += realloc_op(0x800)                              # free(旧栈) 触发
```

本题实测（libc-2.31）：bridge gadget 为 `0x151990: mov rdx,[rdi+8]; mov [rsp],rax; call [rdx+0x20]`；realloc 尺寸必须落在 VM 的 0x100–0x1000 限制内；最终 ORW 链用 open/read 读 `./flag` 后以 strcmp 侧信道逐位爆破。PoC 仅为结构骨架，未在本机复跑。

## 变体与关联

- 变体：无 realloc 指令时，可改用 VM 的 alloc/free 原语、或越界读相邻堆块头/shellcode 区残留来获得堆基址；有 stdout/格式化输出时可直接泄露，无需残留手法。
- 变体：校验缺口可能是漏查源下标、漏查目标下标、或下标查了但地址不查；逐一审计每条指令的两个操作数。
- 关联：[[ctf-pwn-custom-vm-oob-register-index-handle-syscall-hijack]]（未校验寄存器下标直接命中控制字段/函数指针，与本篇不同 VM 与目标）。
- 关联：[[ctf-pwn-vm-signed-index-negative-oob-freehook]]（bss 数组负下标越界读 GOT、改 free_hook-8，非裸指针）。
- 关联：[[ctf-pwn-vm-operand-stack-index-unbounded-push-canary-leak-orw-rop]]（操作数栈 push 无上界越界读 canary/返回地址）。
- 关联：[[binary-pwn-heap-freehook-setcontext61-bridge-orw]]（同一 bridge gadget + setcontext+61 + ORW 链的细节）。
- 关联：[[binary-pwn-sandbox-escape-orw-flag-byte-bruteforce-time-clean-oracle]]（禁 write 时的比较侧信道逐位爆破）。
- 边界：glibc 2.34+ 移除 `__free_hook`；残留指针的相对偏移依赖具体堆布局与 libc 版本，必须实测；VM 栈尺寸限制会约束可释放 chunk 的大小范围。

## 检测与防御

- 防御：VM 解释器的每个操作数（源与目标）都要同时校验下标与**值**：寄存器里作为地址的值必须落在 VM 自己的内存区间内（base ≤ addr < base+size），不允许裸指针访问宿主地址空间；realloc/扩缩栈时清零或隔离旧数据，避免 bin 指针残留。
- 防御：VM 不应运行在可访问敏感全局（free_hook 等）的进程中；对解释器自身做 seccomp 降权；使用 glibc 2.34+ 或加固分配器。
- 检测：VM 指令流访问的下标/地址超出其声明内存区间；对堆块头部/bin 指针区域的读取；对 glibc 钩子地址的写操作。
