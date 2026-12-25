---
id: ctf-pwn-base64-decode-length-mismatch-memcpy-overflow
title: Base64 解码长度错配栈溢出：memcpy 用原始输入长度拷贝解码缓冲，OOB 读污染后接 ret2backdoor
type: scenario
domain: ctf
path: ctf/pwn
technique: base64-decode-length-mismatch-memcpy-stack-overflow
tags:
- pwn
- base64
- memcpy
- stack-overflow
- oob-read
- ret2text
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T04:03:59+08:00'
  notes: 已对照原文核对：scanf 读 base64 输入、sub_401320 解码、memcpy(dest,src,strlen(s)+1) 长度用编码长度导致堆 OOB read+栈溢出、dest 在 rbp-60h 偏移 104、ret gadget 0x40101a、后门 sub_40141D、payload=b"A"*104+p64(0x40101a)+p64(0x40141D) 经 base64 发送，均与原文一致；复杂链因高位垃圾失败、极简 ret2backdoor 成功的说明也与原文相符。未验证点：实际偏移/地址未在本地复现（未运行 PoC）；卡内对 OOB read 不破坏极简链的解释为推断。confidence medium 合理。CTF 题无组件版本，未设 affected_versions。
url: /docs/ctf/pwn/ctf-pwn-base64-decode-length-mismatch-memcpy-overflow/
draft: false
kb_aliases:
- base64 解码长度错配
- memcpy 用编码长度
- 解码缓冲 OOB read
- base64 编码 ROP 载荷
- ret2backdoor base64
---

## 一句话结论

程序先 `scanf` 读入 Base64 字符串 `s`，解码到堆缓冲 `src` 后执行 `memcpy(dest, src, strlen(s) + 1)`：拷贝长度用的是「编码后输入长度」而非「解码后数据长度」，导致从堆上越界读（OOB read）并把解码数据连同垃圾一起写入栈缓冲；攻击者发送 Base64 编码的 ROP 载荷即可覆盖返回地址，本题用 104 字节填充 + `ret` 对齐 + 后门函数地址成功 getshell。

## 原理

- **长度语义错配**：Base64 编码后长度约为解码后长度的 4/3（含 padding），`strlen(s) + 1`（原文字符数）必然大于解码结果 `v4`（解码字节数）。`memcpy(dest, src, strlen(s)+1)` 会读超出解码缓冲的部分（堆上相邻数据），并把超出部分写到 `dest+解码长度` 之后。
- **双重后果**：一方面 OOB read 可能读到堆元数据/垃圾（通常不崩溃，除非跨页）；另一方面拷贝长度由攻击者控制（输入足够长时），`dest` 是栈缓冲，可溢出覆盖返回地址——溢出字节中前 3/4 来自解码后的攻击者数据，后 1/4 左右是越界读到的垃圾，落在返回地址之后的高地址栈区。
- **为什么要发送 Base64 编码的 ROP 载荷**：程序只有在解码函数返回非 NULL（即输入能被当作合法 Base64 解码）时才进入 `memcpy` 分支，因此载荷必须先 Base64 编码；解码后恢复为二进制 ROP 链。若直接发送长串非 Base64 字符尝试触发 scanf 溢出，`src` 指针会被覆盖/置空或解码返回 NULL，走不到 memcpy。
- **OOB read 垃圾为什么不一定破坏利用**：垃圾写在 ROP 链之后的高地址方向；对于极简链 `ret → 后门函数`（不依赖高地址栈环境），只需要返回地址正确即可执行，因此能成功。若换成依赖栈对齐/栈上参数的复杂链（ret2libc/system 参数、多段 ROP），高位垃圾可能破坏 `movaps` 对齐或参数区导致失败——本题作者正是先用复杂链失败、后改用 `ret + 后门` 成功。
- **偏移与对齐**：`dest` 位于 `rbp-0x60`，返回地址位于 `rbp+8`，偏移 `0x60+0x8=104`；额外放一个 `ret` gadget（如 `0x40101a`）用于 16 字节栈对齐，再跳后门 `0x40141D`（内部直接 `system("/bin/sh")`）。

## 触发条件

- 二进制存在「Base64 解码 + 以原始输入长度做 memcpy/strcpy 到栈缓冲」的代码模式；
- 解码函数在输入为合法 Base64 时返回非 NULL（有的实现即使解码失败也返回堆块，需要测试）；
- 无 canary/PIE（本题保护较弱），存在可跳转的后门函数或可用 ROP gadget；
- 拷贝长度足够覆盖返回地址，且 OOB read 不跨未映射页导致提前崩溃。

## 利用步骤

1. 反编译定位输入与拷贝：确认 `memcpy(dest, src, strlen(input)+1)` 的长度来源是编码前字符串，`dest` 为栈缓冲。
2. 计算 `dest` 到返回地址的偏移（本题 104），构造二进制载荷：填充 + `ret` 对齐 + 后门/ROP 链首地址。
3. 对二进制载荷做 Base64 编码后发送（保证解码分支非 NULL）；如程序按行读，`sendlineafter` 发送。
4. 若复杂链失败，先降级为 `ret -> 后门` 验证可控性，再逐步增加链长度；必要时在载荷尾部预留填充，抵消 OOB read 垃圾的影响。
5. 进入交互 shell 后读 flag。

## PoC

```python
from pwn import *
import base64

# 偏移 104 = dest(rbp-0x60) -> 返回地址(rbp+8)
payload = b'A' * 104 + p64(0x40101a) + p64(0x40141D)   # ret 对齐 + 后门 system("/bin/sh")
p = remote('challenge.example', 32348)
p.sendlineafter(b'now?\n', base64.b64encode(payload))
p.interactive()
```

```text
# 若 scanf 直接读输入，可先本地验证：
# python -c "import base64;print(base64.b64encode(b'A'*104+p64(0x40101a)+p64(0x40141D)).decode())"
```

## 变体与关联

- [[ctf-pwn-base64-decode-len-rounding-chunk-overlap-freehook]] 是 Base64 解码长度取整导致的「堆」多写 1–3 字节（分配 `len/4*3` 未计补全），本卡是「拷贝长度使用编码长度」导致的栈溢出 + 堆 OOB read，错误的计算点与溢出位置均不同。
- [[ctf-pwn-aarch64-openwrt-ubus-base64-decode-stack-overflow]] 是解码循环写入固定栈缓冲的边界缺失；[[ctf-pwn-http-post-memcpy-overflow-csu-gadget-orw]] 是通用 memcpy 栈溢出，可对照。
- 变体：若 `memcpy` 目标是堆块，则变成堆溢出/OOB read 信息泄露；若解码结果长度可控（padding 处理错误），可用 `=` 数量微调实际写入长度。
- 边界：OOB read 跨越页边界会 SIGSEGV；高地址垃圾可能破坏复杂 ROP 的栈环境；Base64 合法字符集与换行处理随实现不同。

## 检测与防御

- 代码审计：搜索 `base64_decode`/`EVP_DecodeBlock` 等解码调用后紧跟 `memcpy/strcpy/strncpy` 的代码，检查长度参数是否误用编码前长度；解码结果应单独保存返回长度并用该长度拷贝。
- 编译加固：栈保护（canary）、PIE、FORTIFY_SOURCE 可显著提高利用难度；避免在栈上放解码缓冲，改为按解码长度分配。
- 运行时：对异常长的 Base64 输入与随后的崩溃做告警；服务端限制输入长度。
