---
id: binary-pwn-stack-index-arbitrary-rw-main-frame-leak-ret2main-rop
title: 索引型任意地址读写打全保护 PIE：读 main 栈帧泄 libc/PIE 基址，改写返回地址重入 main 后任意写 ROP
type: scenario
domain: binary
path: binary/pwn/stack
technique: index-arbitrary-rw-main-frame-libc-pie-leak-ret2main-rop
tags:
- pwn
- pie
- aslr
- arbitrary-read
- arbitrary-write
- stack-frame-leak
- ret2main
- rop
- ret2libc
- libc-leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1238
  verified_at: '2026-12-14T09:12:19+08:00'
  notes: 已对照原文与图 03/04/05 核对：索引越界任意读写，读 main 栈帧 __libc_start_main+231（0x150+296）与 push r15 返回地址（0x150+288）分别回推 libc/PIE 基址，任意写 0x150+8 重入 main，第二轮写 pop rdi+/bin/sh+system ROP；偏移与原文 exp 一致。dedup 候选均为不同原语（格式化字符串/puts 越界/单字节覆盖），非重复。原文未给版本，未设 affected_versions。未实际复现。
url: /docs/binary/pwn/stack/binary-pwn-stack-index-arbitrary-rw-main-frame-leak-ret2main-rop/
draft: false
kb_aliases:
- 任意地址读写泄露 libc 与 PIE 基址
- 读 main 栈帧 __libc_start_main+231
- 改写返回地址重入 main
- 任意写部署 ROP 链
- 索引越界任意读写全保护利用
---

# 一句话结论

当程序提供按索引的任意地址字节读写（如数组下标未做边界检查的读/写菜单）且二进制开启 PIE 时，可从 main 栈帧的固定偏移读出 `__libc_start_main+231` 与 `__libc_start_main` 调用 main 时压栈的返回地址，分别回推 libc 基址与 PIE 基址；再用任意写把保存的返回地址改成 main 入口地址，main 返回后重新进入 main 获得第二轮输入；第二轮用任意写把 `pop rdi; /bin/sh; system` 写回返回地址槽，函数返回即执行 ROP 拿到 shell。

# 原理

- **main 栈帧中天然存在两类基址线索**：`__libc_start_main` 用 `call` 调用 main，返回地址（落在 `__libc_start_main+231` 附近）压在 main 栈帧上方；main 内部调用子函数时压入的返回地址（示例中指向 main 内 `push r15` 指令处）也保存在栈上。二者相对 main 局部缓冲区的偏移由编译结果决定、运行时不变（示例：`__libc_start_main+231` 位于 buf+0x150+296，`push r15` 返回地址位于 buf+0x150+288）。
- **任意读拼指针**：按字节读 8 次并移位拼接得到 64 位地址（x86-64 用户态地址高 16 位为 0，也可按 6 字节读）。
- **回推基址**：libc 基址 = 泄露的 `__libc_start_main+231` − 231 − `libc.symbols['__libc_start_main']`；二进制内地址的运行时值与静态偏移之差即 PIE 基址（示例直接用泄露的 `push r15` 返回地址 − 0x23b 得到 main 入口地址，再以该地址为基准加固定偏移取 gadget）。
- **重入 main**：把保存的返回地址 8 字节整体改写为 main 入口地址；main 正常 return 时直接回到 main 入口，重新执行完整流程，从而获得第二轮任意读写机会，不必重新起进程。
- **任意写部署 ROP**：第二轮把 `pop rdi; binsh; system` 依次写到返回地址槽（每次 8 字节，逐字节任意写），再次退出触发返回，ROP 链执行 `system("/bin/sh")`。
- **与栈溢出直接 ROP 的区别**：整条链没有任何溢出写原语，泄露与写入全部经"索引→任意地址"完成，因此必须先任意读拿到 libc/PIE 基址，再用任意写布局。

# 触发条件

- 程序存在按用户输入索引进行读/写的功能（菜单式"输入 index / 输入新值"最典型），且索引没有上下界校验，形成任意地址字节读写。
- 二进制开启 PIE（否则不需要泄露 PIE 基址）。
- 目标 libc 版本可获得（本地 libc 或 LibcSearcher 匹配）。
- main 有正常返回路径，可被重入。

# 利用步骤

1. gdb 断在 main 内，确认 main 栈帧布局，量出 `__libc_start_main+231`、返回地址、保存返回地址槽相对任意读写基准的偏移（原文例题为 0x150+296、0x150+288、0x150+8，需按目标重算）。
2. 通过任意读逐字节读 8 次，得到 `__libc_start_main+231` 与二进制内返回地址，分别回推 libc 基址与 PIE 基址。
3. 通过任意写把返回地址槽改成 main 入口地址，选择退出/让 main 返回，程序重新进入 main（重入）。
4. 第二轮输入后，计算 `pop rdi` gadget（PIE 基址 + 静态偏移）与 `system`、`/bin/sh`（libc 基址 + 偏移），把 24 字节 ROP 链写到返回地址槽。
5. 再次退出触发返回，执行 `system("/bin/sh")`。

# PoC

最小化脚本骨架（原文 exp 为 Python2 pwntools，偏移为原文例题值，需按目标重算）：

```python
def arb_read(off):                 # 任意地址逐字节读 8 字节
    val = 0
    for i in range(8):
        send_index(off + i)
        val |= recv_byte() << (8 * i)
    return val

libc_base = arb_read(0x150 + 296) - 231 - libc.sym['__libc_start_main']
main_addr = arb_read(0x150 + 288) - 0x23b          # 泄露的 push r15 返回地址回推 main

arb_write_qword(0x150 + 8, main_addr)              # 改写返回地址，重入 main

rop = p64(main_addr + pop_rdi_delta) + p64(binsh) + p64(system)
arb_write_bytes(0x150 + 8, rop)                    # 第二轮任意写部署 ROP
```

原文未展示最终 shell 回显，链条为完整 exp 代码；偏移必须按目标二进制重新计算。

# 变体与关联

- 若泄露手段换成 `puts`/`printf` 越界打印栈上返回地址，属于同一"栈上返回地址泄 PIE 基址"思路但触发原语不同（溢出越界读 vs 索引任意读）。
- 若只有任意读没有任意写，可结合栈溢出、格式化字符串写等其他写原语完成后续。
- ret2main 也可用部分覆盖返回地址低字节到 `__libc_start_call_main` 的 `call rax` 前置指令实现（无需任意写）；本卡是"用任意写整地址重入 main"的版本。
- 任意读泄露 libc 后也可不打 ROP，转而改写 GOT/hook 等目标（取决于 RELRO 与 glibc 版本）。

# 检测与防御

- 代码审计：所有用户可控索引在使用前做 `0 <= idx < len` 边界检查，菜单式读改功能尤其注意；避免把索引直接当指针偏移。
- 缓解：PIE + canary + Full RELRO 增加泄露与写原语的组合成本；静态链接/隐藏 libc 版本可降低泄露价值，但无法阻止任意读写本身的危害。
- 运行期：保持 ASLR 开启；高价值进程用 `-fstack-protector-all` 与进程内指针校验（如 safe-linking、CFI）提高利用门槛。
