---
id: binary-pwn-split-token-accumulated-offset-overflow
title: 分隔符拆分逐段追加且累计偏移不设上限：用多个空段推进写指针绕过单段长度检查的栈溢出
type: scenario
domain: binary
path: binary/pwn/stack
technique: split-token-accumulated-offset-stack-overflow
tags:
- binary
- pwn
- stack-overflow
- parser
- split
- offset-accumulation
- ctf
- rop
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:47:41+08:00'
  notes: 已对照原文全文与17张图片核对：exec 处理链 genSplit 按点拆分后 for 循环 v39[v20+1+j]=v36[j] 逐段拷贝、单段检查 v35>0x3f、v20+=v35+1 累计偏移不受限，空段每段推进1字节，payload 之以点前缀+短段绕过长度检查；前置分支 net_LookupIP 失败需先用 set dns 1.1.1.1 才进入循环；短空间 syscall_read 包装寄存器链 rcx→rdi→rdx、rbx→rcx→rsi、rax→rbx→rdi 与 gdb 现场一致（已补全 rsi），二段 read 到 bss+leave_ret 迁栈+mov rdi,rbx;syscall 执行 /bin/sh 与原文 exp 一致；exp 未本机复跑；无比赛名/来源泄漏
url: /docs/binary/pwn/stack/binary-pwn-split-token-accumulated-offset-overflow/
draft: false
kb_aliases:
- 累计偏移栈溢出
- 空段推进写指针
- 拆分循环 offset 未校验
- 单段长度检查绕过
- 分隔符填充溢出
- split 累计长度溢出
---

## 一句话结论

当程序把用户输入按分隔符（如 `.`）拆成多段并逐段拷贝到固定大小的栈缓冲区，写入位置用 `offset += 段长 + 1` 递增、且只校验单段长度（如 `≤ 0x3f`）而不校验累计偏移时，连续分隔符产生的空段会每段把 `offset` 推进 1 字节：先用大量空段把写指针推出缓冲区之外，再用一个不超过单段上限的段在指定栈偏移写入数据，即可绕过单段长度限制完成栈溢出并把返回地址劫持到 ROP/后门。

## 原理

- **拆分与追加的语义**：`genSplit` 一类函数把输入按分隔符切成 `N` 段（每段带指针与长度），随后循环 `for (i=0; i<N; i++) { if (len[i] > LIMIT) return; memcpy(dst + off + 1, ptr[i], len[i]); off += len[i] + 1; }`。每段长度被单独检查，但 `off` 是跨段累加的。
- **空段也推进偏移**：连续两个分隔符之间是长度 0 的空段；`off += 0 + 1` 仍递增 1。以 `.` 为例，发送 `'.' * 0x200` 即产生 0x200 个空段，把写指针从缓冲区起点推进到偏移 0x200 处（不受任何长度检查约束）。
- **为什么能溢出**：`dst` 是固定大小的栈数组，`off` 没有与 `sizeof(dst)` 比较；`memcpy` 的源是用户输入段内容、长度 ≤ LIMIT。于是“每段 ≤ 0x3f 字节”的限制只约束了单次写入量，累计写入位置却由空段数量控制，最终可覆盖 saved rbp/返回地址等栈上控制数据。
- **为什么还要“最后一段”而不是直接用空段**：空段不写数据，只能推进指针；需要至少一个非空段在目标偏移写入受控字节。单次写入上限（0x3f）决定了一次能覆盖的返回地址/短 ROP 长度，超过部分要靠多段拼接或二段式利用（先劫持到程序自带读函数，把完整 ROP 读到 .bss，再栈迁移执行）。
- **分隔符字节约束**：段内容不能包含分隔符本身——若 ROP 地址的字节序列中含 `.`（0x2e），该段会被再次拆分，需要换 gadget/换写法（如调整偏移让该字节落在分隔符位置或换等价 gadget）。
- **前置分支**：这类拷贝循环常位于某个命令处理函数内部；若进入循环前有网络解析（如 `net_LookupIP`）等可能失败的分支，需先用程序自身功能（示例为 `set dns` 配置 DNS 服务器）让解析成功，才进入拆分/拷贝逻辑。

## 触发条件

- 存在“按分隔符拆分 → 逐段拷贝到固定缓冲区”的解析代码，目标偏移按段长+1 累加。
- 单段长度有检查（如 ≤ 0x3f），但累计偏移/总长度未与目标缓冲区容量比较。
- 攻击者可控制完整输入串（命令参数、协议字段），且可发送连续分隔符。
- 到达循环前的前置条件可满足（例如先配置 DNS 使域名解析成功；或走某个已认证/已配置状态）。
- 单段写入上限已知，用于规划短 ROP / 二段式载荷；需要可用的可控内存（.bss）与 `read`/`syscall` 类 gadget 完成二次读入。

## 利用步骤

1. 审计/逆向定位解析函数：找 `split` 调用、逐段 `memcpy`、偏移累加 `off += len + 1`，确认单段长度检查与缓冲区大小。
2. 用 cyclic 等模式定位缓冲区到 saved rbp/返回地址的字节偏移 `off_target`。
3. 构造输入：`分隔符 * off_target`（每段空段推进 1 字节，若空段推进量不是 1 需按实际 `len+1` 计算段数）+ 一个 ≤ 单段上限的段，内容为覆盖 saved rbp/RIP 的字节。
4. 若 0x3f 字节放不下完整链：在舞台 1 中先跳转到程序自带的 `read`/`syscall` 包装（如 `syscall_read` 内部按 `rcx→rdi→rdx`、`rbx→rcx→rsi`、`rax→rbx→rdi` 重排寄存器），把第二段 ROP 读到 .bss，再用 `leave; ret` 把栈迁移到 .bss 执行第二段（execve 或 ORW）。
5. 满足前置分支：按程序命令先设置所需网络/文件状态（示例用 `set dns 1.1.1.1` 使后续 ping 的域名解析成功进入拷贝循环）。
6. 校验载荷中不出现分隔符字节；必要时调整 gadget 地址或分段布局，最后交互取 shell。

## PoC

```python
# 以 '.' 为分隔符、单段上限 0x3f 为例；off_target 为到 saved rbp 的偏移
p  = p64(pop_rbp) + p64(bss)                    # 用现成 gadget 把栈迁到 bss
p += p64(pop_rcx) + p64(0x200)                  # 程序自带 syscall_read 包装的寄存器约定
p += p64(pop_rbx) + p64(bss) + p64(sys_read) + p64(leave_ret)

payload = b'.' * (off_target - 1) + p           # 空段推进到返回地址附近
payload += b' ' + b'1.1.1.1'                    # 前置分支所需的合法参数
sendline(b'exec ping host ' + payload)          # 触发解析与溢出

# 二段：read(0, bss, 0x200) 后 leave;ret 迁栈，执行 execve("/bin/sh")
payload2 = p64(0) + p64(pop_rax_rbp) + p64(0x3b) + p64(0)
payload2 += p64(pop_rbx) + p64(bss + 0x100) + p64(mov_rdi_rbx_syscall)
sendline(payload2.ljust(0x100, b'\x00') + b'/bin/sh\x00')
```

（寄存器重排与 gadget 依具体二进制调整；`off_target` 需按实际空段推进量换算，示例中每个空段推进 1 字节。）

## 变体与关联

- **多段拼接**：单段上限小于所需写入量时，用多个非空段在连续偏移写入，等效拼接出更长的 ROP（注意每段之间被 `+1` 跳过的字节需填充为无害值）。
- **长度前缀替代分隔符**：若解析器用长度字段推进偏移而字段本身受控（有符号/截断/累加不校验），可归入 `ctf-pwn-signed-length-huge-read-rbp-reentry-format-leak-rop` 一类符号/长度类 bug。
- **利用手法**：短溢出 + 程序自带 `read`/syscall 包装 + BSS 迁移 + 二段 ROP 与 `binary-pwn-stack-short-overflow-bss-pivot-3stage-srop-orw-syscall-wrapper`、`binary-pwn-stack-lea-rax-rbp-buf-short-read-bss-migration-orw` 记录的通用手法一致；本卡专注“如何用空段把写指针推到目标偏移并绕过单段长度检查”。
- **审计变体**：循环里 `dst[off++] = ...`、`sprintf(buf + off, ...)`、`snprintf(buf + off, len, ...)`（off 未校验）都是同族；关键在于偏移是累计量且没有与容量比较。

## 检测与防御

- 修复：在循环内维护 `remaining = sizeof(dst) - off`，每段拷贝前检查 `len + 1 > remaining` 则拒绝；或先计算总长度（含分隔符）再一次性分配/校验。
- 代码审计/代码扫描规则：匹配“split/字符串切分 + 循环 memcpy/strcpy 到栈数组 + 偏移累加”的组合；重点看 `off += len + 1`、`off += strlen(p) + 1` 之类语句是否与缓冲区容量比较。
- 测试：向解析入口发送超长连续分隔符（如 4KB 的 `.`）观察是否崩溃；结合 ASan/stack canary 版本定位。
- 编译加固：开启 stack canary（`-fstack-protector-strong`）、PIE、Full RELRO、`_FORTIFY_SOURCE`，可显著提高该 bug 的利用门槛；对暴露在网络的解析服务限制单条输入总长度。
- 运行时：若前置分支依赖 DNS 解析，限制/审计 `set dns` 等配置命令的使用，避免攻击者把本不可达的解析路径打开。
