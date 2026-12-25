---
id: binary-pwn-prctl-seccomp-rule-stack-overflow-open-bypass-orw
title: prctl 设置 seccomp 时栈溢出覆写 BPF 规则：让 open(urandom) 返回 0 绕过限制，再 ROP ORW 读 flag
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: prctl-seccomp-rule-stack-overflow-bypass
tags:
- pwn
- seccomp
- prctl
- bpf
- sandbox-escape
- rop
- orw
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:35:11+08:00'
  notes: 已对照原文核对并修正：原文称栈溢出修改 prctl 规则使 open(urandom) 返回 0 绕过限制，PoC 末条 BPF 指令字节 k=0x00050000 应为 SECCOMP_RET_ERRNO|0（原注释误写 ERRNO(5)，已改）；标题与原理同步改为返回 0 表述；原文未给版本，已 clear
url: /docs/binary/pwn/sandbox-escape/binary-pwn-prctl-seccomp-rule-stack-overflow-open-bypass-orw/
draft: false
kb_aliases:
- seccomp 规则栈溢出
- prctl BPF 覆写
- 沙箱规则篡改
- open 绕过 seccomp
- ORW ROP
---

## 一句话结论

程序在设置 seccomp 沙箱时把用户可控的“名字”写到栈上存放 BPF 过滤器规则的区域，栈溢出可以覆写 `sock_filter` 数组；攻击者构造 BPF 指令改写规则（`openat` 直接放行、其余 syscall 以 `SECCOMP_RET_ERRNO|0` 返回 0，原文称使 open(/dev/urandom) 返回 0），绕过沙箱限制后再利用堆漏洞与 ROP 完成 ORW（open/read/write）读出 flag。

## 原理

- **seccomp 过滤器在栈上**：程序用 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` 安装 BPF 过滤器，`prog.filter` 指向一组 `struct sock_filter { code, jt, jf, k }` 规则；若这组规则/`prog` 结构位于栈上，且设置前的输入（如“tell us your name”）会写到同一栈区域，就存在覆写风险。
- **栈溢出覆写规则**：原文的 `disable_sandbox` 发送 0x20 字节填充 + 若干 8 字节 BPF 指令，覆盖过滤器规则；其中 `0x15 ... k=0x101` 比较 syscall 号是否为 openat，`0x06 ... 0x7fff0000` 是 `BPF_RET|BPF_K` 返回 `SECCOMP_RET_ALLOW`，最后一条 `0x06 ... 0x00050000` 是 `SECCOMP_RET_ERRNO|0`（其余 syscall 返回 0，对应原文“open(/dev/urandom) 返回 0 从而绕过限制”）。
- **绕过效果**：原规则对 `open` 有限制（原文未展开程序对 open(`/dev/urandom`) 的具体校验）；规则被改写后 `openat` 放行、其余 syscall 返回 0，程序的限制检查被绕过，得以继续走到堆漏洞与 ROP 利用。
- **后续利用**：程序还存在堆漏洞（add/delete/edit 造成 UAF/溢出），攻击者先泄露 libc 与栈地址，再通过任意写布置 ROP 链（pop rdi/rsi/rdx/rax + syscall），最后触发 `leave; ret` 或函数返回执行 ORW。
- **为什么成立**：BPF 规则是纯数据，seccomp 安装时不会再次校验其来源；只要攻击者能在安装前改写这组数据，过滤器语义就由攻击者决定，沙箱形同虚设。

## 触发条件

- 程序在栈上构造 seccomp BPF 规则/`sock_fprog`，且安装前的用户输入可溢出到该区域。
- 程序允许用户触发设置沙箱的功能（如输入名字、配置项）。
- 沙箱只拦截部分 syscall（open/execve 等），未使用多层/硬件隔离。
- 存在后续可利用的堆/栈漏洞用于 ROP。

## 利用步骤

1. 逆程序，定位 seccomp 安装逻辑与用户输入缓冲区，确认二者在栈上的相对偏移。
2. 构造覆盖 BPF 规则的 payload：保留必要规则，把目标 syscall 的处理改为 `SECCOMP_RET_ALLOW` 或 `SECCOMP_RET_ERRNO|0`（原文让 open(/dev/urandom) 返回 0）。
3. 触发设置沙箱功能，发送 payload，使过滤器规则被改写。
4. 利用堆漏洞泄露 libc/栈地址，布置 ROP 链。
5. 触发 ROP 执行 `open("/flag")`、`read(fd, buf, n)`、`write(1, buf, n)`，输出 flag。

## PoC

```python
def disable_sandbox(p):
    payload = '\x00' * 0x20
    payload += '\x20\x00\x00\x00\x00\x00\x00\x00'   # BPF_LD|BPF_W|BPF_ABS：A = sys_number
    payload += '\x15\x00\x01\x00\x01\x01\x00\x00'   # BPF_JMP|BPF_JEQ k=0x101(openat)：命中走 ALLOW，否则跳下一条
    payload += '\x06\x00\x00\x00\x00\x00\xFF\x7F'   # BPF_RET|BPF_K k=0x7FFF0000 -> SECCOMP_RET_ALLOW
    payload += '\x06\x00\x00\x00\x00\x00\x05\x00'   # BPF_RET|BPF_K k=0x00050000 -> SECCOMP_RET_ERRNO|0（返回 0）
    p.sendlineafter('Your choice: ', str(6))
    p.sendafter('please tell us your name: \n', payload)
```

```text
# 之后：堆漏洞泄露 libc/栈 -> ROP ORW
# rop = open("/flag") -> read(3, buf, 0x100) -> puts(buf)
```

说明：原文用上述 payload 覆写 seccomp 规则（使 open(/dev/urandom) 返回 0 绕过限制）后，结合堆漏洞与 ORW ROP 读出 flag；BPF 指令语义按字节与 seccomp 常量解读，未在本地复跑，confidence medium。

## 变体与关联

- 变体：规则区可能在全局 `.bss`/堆上，需用相应溢出/任意写覆盖；也可改 `sock_fprog.len` 让过滤器只执行前几条规则。
- 变体：若沙箱拦截 execve 但允许 open/read/write，ORW 即可；若连 open 也被拦，可尝试 `openat`、`open_by_handle_at` 或已打开的 fd。
- 关联：[[binary-pwn-sandbox-escape-prctl-mdwe-refuse-exec-mmap-fail-shm-execve]]（另一类 prctl 沙箱绕过）；[[binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw]]（seccomp 下 ORW）；[[binary-pwn-sandbox-escape-ifunc-resolver-before-constructor-seccomp]]。
- 边界：规则不在可写栈上、安装前无法溢出、BPF 规则在安装时被复制到只读内存、或多层沙箱/容器隔离时失效。

## 检测与防御

- 检测：程序在安装 seccomp 前读取大量用户输入并写入栈；运行时 seccomp 规则与预期不一致（可通过 `/proc/<pid>/status` 的 Seccomp 字段与审计对比）；异常 open/read/write 序列。
- 防御：BPF 规则使用只读常量/独立页，安装前不允许任何写操作；用户输入与规则区隔离；使用 seccomp 库（libseccomp）生成规则并校验长度；配合 Full RELRO/ASLR/CFI 提高后续利用难度。
- 加固：沙箱安装后立即降权/进入 chroot，限制可读文件；对敏感 flag 做权限隔离。
