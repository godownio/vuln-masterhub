---
id: binary-pwn-format-string-blind-dump-64bit-page-limit-strlen-got
title: 盲打格式化字符串 dump 工程细节：64 位单页限制、printf GOT 不可用改打 strlen、地址后置 payload 覆盖 GOT
type: scenario
domain: binary
path: binary/pwn/format-string
technique: blind-format-string-dump-64bit-page-limit-strlen-got-antitone-payload
tags:
- pwn
- format-string
- blind
- binary-dump
- got-hijack
- strlen-got
- x64
- x86
- libc-leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1238
  verified_at: '2026-12-14T09:14:59+08:00'
  notes: 已对照原文与图 14-25、27 核对：FmtStr 偏移 8、32 位 Repeater 前缀与 NUL 补位、64 位 dump 到 0x1000 页边界中断、printf GOT 被启动解析污染改用 strlen GOT(0x601020)、antitone 地址后置 payload 覆盖 strlen GOT 为 system、发送 ;/bin/sh，均与原文一致；dedup_review 与既有盲打 dump+GOT 卡对比理由成立（补充三个工程细节，属 append_scenario）。原文未给 CVE/版本，未设 affected_versions。未实际复现。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-blind-dump-64bit-page-limit-strlen-got/
draft: false
kb_aliases:
- 盲打格式化字符串 64 位
- dump 二进制单页限制
- printf GOT 不可用
- strlen GOT 覆盖 system
- 地址后置格式化字符串 payload
- Repeater 前缀 dump
---

# 一句话结论

在只有远程端口、没有二进制的盲打场景，格式化字符串漏洞可先用 `FmtStr`/`%n$p` 定位参数偏移，再用 `%n$s`+地址逐段 dump 内存并分析出 GOT 与函数偏移；工程上有三个关键细节：32 位从 `0x8048000` 开始 dump 时要处理程序固定输出前缀（如 `Repeater:`）与 NUL 截断；64 位从 `0x400000` 起 dump 会在页边界（一页 0x1000）中断，需按 ELF 头记录偏移另行 dump；`printf@GOT` 常被启动时解析污染，泄露 libc 应改用 `strlen@GOT`/`puts@GOT`，覆盖时用地址后置的自定义格式化 payload 把目标 GOT 改为 `system`，再输入 `;/bin/sh`。

# 原理

- **盲打任意读**：`%n$s` 把第 n 个参数当作 `char *` 输出。把目标地址按参数槽对齐放在 payload 末尾即可读该地址；读到 NUL 会截断，脚本对空结果补 `\x00` 并把地址 +1 继续，直到拼出完整段。
- **前缀与尾部处理**：程序常把输入包在固定前缀里（如 `sprintf(format,"Repeater:%s\n",buf)` 后 `printf(format)`），dump 脚本用带标记的 payload（如 `x%10$saaa`）配合 `recvuntil` 截掉固定前缀，并用 `recvrepeat` 清掉尾部垃圾，否则拼接会错位——这是很多公开 dump 脚本失败的原因。
- **64 位单页限制**：dump 到 0x1000 页边界后继续读会失败/断开（分页机制，一页 512*8=4096 字节），后续 `.got/.got.plt` 等段需要解析 ELF 头里记录的偏移，按地址单独 dump；拿到的残缺 ELF 仍可用 IDA 分析汇编。
- **GOT 选择**：`printf` 在程序启动时会被 `scanf`/`printf` 解析自身格式串等操作触及，`printf@GOT` 可能已被解析/污染，泄露值不能直接减 libc 偏移；改用 `strlen@GOT`、`puts@GOT` 等稳定项泄露 libc 基址。
- **地址后置 payload**：程序对输入做 `strlen(format)>270` 之类的长度检查，且地址含 NUL 会截断字符串；自定义 payload 把目标地址参数全部放在格式串末尾，按 8 字节对齐计算 `%c` 填充量（"antitone"/反序写法），保证格式串长度与地址槽对齐、写入值正确。
- **GOT 覆盖 getshell**：把 `strlen@GOT`（或 `puts@GOT`）覆盖为 `system` 后，程序下一次调用该函数时执行 `system(user_input)`；`system` 支持分号分隔多命令，输入 `;/bin/sh` 即起 shell。

# 触发条件

- 远程服务存在 `printf(user_input)` 类格式化字符串漏洞，且循环读取、连接保持。
- 没有二进制附件或无法获取（盲打），只能靠泄露 dump。
- GOT 可写（No/Partial RELRO）；`%n` 未被过滤。
- 32 位或 64 位均可，dump 基址分别为 `0x8048000` / `0x400000`（No PIE）。

# 利用步骤

1. 用 pwntools `FmtStr(exec_fmt)` 自动测出格式化字符串参数偏移（示例偏移为 8，前面需加 1 字节对齐字符）。
2. 从基址逐段 dump：发送 `%n$s`+地址，按标记截取输出，空结果补 `\x00` 并地址 +1；32 位处理固定前缀，64 位在 0x1000 页边界中断后按 ELF 头偏移补 dump。
3. 用 IDA 分析 dump（残缺也可）：从 `_start` 的调用/跳转定位 main，还原程序逻辑与 GOT 地址。
4. 泄露稳定 GOT 项（32 位可用 `printf@GOT`；64 位优先 `strlen@GOT`/`puts@GOT`），用 LibcSearcher 或已知 libc 算 `system` 地址。
5. 用地址后置的自定义格式化 payload 把 GOT 项覆盖为 `system`，再发送 `;/bin/sh` 触发。

# PoC

最小化脚本骨架（偏移与 GOT 地址需按目标调整）：

```python
# 偏移
auto = FmtStr(exec_fmt); off = auto.offset

# dump（64 位，处理空结果）
def leak(addr):
    io.send(b"%10$saabbccddeef" + p64(addr))
    data = io.recvuntil(b"aabbccddeef", drop=True)[9:]
    io.recvrepeat(0.2)
    return data

# 泄露 strlen@GOT -> libc -> system
io.send(b"%9$sSEND" + p64(strlen_got))
libc_strlen = u64(io.recvuntil(b"SEND", drop=True).ljust(8, b"\x00"))
libc = LibcSearcher("strlen", libc_strlen)
system = libc_strlen - libc.dump("strlen") + libc.dump("system")

# 地址后置 payload：目标地址放末尾，按对齐算填充，覆盖 strlen@GOT 为 system
io.sendline(antitone_fmt_payload(8, {strlen_got: system}, write_size="short", numbwritten=9))
io.sendline(b";/bin/sh")
```

`antitone_fmt_payload` 为原文自定义函数：把所有地址参数拼在 payload 末尾，按 `len1/8+1` 与 8 字节对齐迭代调整 `%c` 填充，保证格式串部分与地址槽对齐。

# 变体与关联

- 与既有"盲打格式化字符串 dump + GOT 劫持"卡是同一类原语的不同题目：本卡补充 64 位单页 dump 限制、`printf@GOT` 不可用改打 `strlen@GOT`、地址后置自定义 payload 三个工程细节；核心 dump/写 GOT 流程一致。
- 若连接会断开或地址每次变化，改用 DynELF 只泄露不 dump；若 GOT 不可写（Full RELRO），改打栈返回地址、`exit_funcs`、`_IO_2_1_stdout_` 等。
- 64 位 dump 到页边界后，也可通过 `%s` 直接读 GOT 区域验证地址，而不必完整 dump。

# 检测与防御

- 禁止把用户输入直接作为格式化字符串，使用 `printf("%s", input)` 或 `-Wformat-security`。
- 开启 Full RELRO、PIE、Canary；对 `%n` 做过滤不能替代正确用法。
- 检测：请求中出现 `%p`/`%s`/`%n` 组合、同一连接高频枚举偏移、GOT 被改写导致函数跳转异常。
