---
id: iot-tplink-tl-r600vpn-httpd-toupper-filter-bypass-memcpy-stub
title: TP-Link TL-R600VPN httpd 栈溢出 payload 的 toUpper 过滤绕过：用允许字符集写 MIPS stub 调 memcpy，把堆上未变形的原始请求数据搬到栈上再跳转执行
type: scenario
domain: iot
path: iot
technique: tplink-r600vpn-httpd-toupper-filter-bypass-memcpy-stub
tags:
- iot
- router
- tplink
- httpd
- stack-overflow
- filter-bypass
- toupper
- memcpy
- stub
- mips
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
affected_versions: TL-R600VPN 固件 < 1.3.0（原文：TP-Link 在 1.3.0 版本修补了这三个漏洞）
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:30:02+08:00'
  notes: 已对照原文 stub 指令（$a0=$t9+0x12C、$a1=$s5+0x198、$a2=0x374、memcpy 0x2AB01E20、跳到 $sp+0x14C、move $t8,$t3 延迟槽）与坏字节 0x00/0x61-0x7a 核对；affected_versions 依原文 1.3.0 修补保留；dedup 仅自身重复
url: /docs/iot/iot-tplink-tl-r600vpn-httpd-toupper-filter-bypass-memcpy-stub/
draft: false
kb_aliases:
- toUpper 过滤绕过
- 大写过滤绕过
- 受限字符集 memcpy stub
- toUpper 大小写过滤绕过
- 原样数据 memcpy stub
---

## 一句话结论

在 TL-R600VPN 的 `httpGetMimeTypeByFileName` 溢出路径上，被复制到栈的「扩展名」字符串会逐字节被 `toUpper()` 转成大写且不能含 0x00（坏字节 `0x00`、`0x61-0x7a`），无法直接放普通 shellcode；绕过方法是不编码 payload，而是用只含允许字节的 MIPS 指令写一段 stub——先经 uClibc gadget 跳到它，stub 调 `memcpy` 把**堆上仍保持原样的原始 GET 请求数据**（`$s5+0x198`）复制到栈上较高地址（`stub+0x12C`），再 `jalr` 跳到 `$sp+0x14C` 执行任意字节的 payload（原文放的是 connect-back shellcode）。

## 原理

- **过滤从哪来**：写入栈缓冲的副本由 `loc_425D20` 循环 `lbu -> jalr toUpper -> sb` 生成，所有小写字母被转成大写（GDB 中请求里的 'a'(0x61) 在栈/寄存器里变成 'A'(0x41)，`$ra=0x41414141`）；字符串还按 C 字符串处理（`strlen`/`strcmp`），遇到 0x00 截断。因此坏字节 = `0x00` 与 `0x61-0x7a`。
- **原样数据仍在**：`toUpper` 改的是写入栈的副本，堆上的原始请求保持原字节（GDB `x/32s $s5+0x64` 在 0x679960 看到原始 `/fs/help` 与小写 a 串）；`$s5` 不被该函数尾声恢复、仍指向请求缓冲区。这就给了「第二份未变形的数据」可复制。
- **stub（原文代码，需用不含坏字节的指令编码）**：

```
move    $a0, $t9        # 进入 stub 时 $t9 等于 stub 自身的栈上地址
addiu   $a0, 0x12C      # 目标 = stub + 0x12C，跳过 stub 自身不覆盖
addiu   $a1, $s5, 0x198 # 源 = 堆上原始请求头数据
li      $a2, 0x374      # 拷贝长度
li      $t9, 0x2AB01E20 # memcpy 地址（该进程中 libuClibc 的 memcpy）
jalr    $t9
move    $t8, $t3        # 延迟槽占位（选无空字节指令）
move    $t9, $sp
addiu   $t9, 0x14C      # 跳到刚复制到栈上的原始数据入口
jalr    $t9
move    $t8, $t3
```

- **为什么可行**：先导 gadget 的 `move $t9,$a1; jr $t9` 使进入 stub 时 `$t9` 就是 stub 的栈上地址，所以 `$a0=$t9+0x12C` 是相对定位的栈目标；`$s5` 是 httpd 未被该函数破坏的寄存器，仍指向请求数据缓冲，`$s5+0x198` 即原始头数据；延迟槽用 `move $t8,$t3` 这类无空字节指令占位。汇编时要注意 `move` 的编码方向（`addu rd,rs,$zero` 才不会产生 0x00 字节）。
- **之后执行的是未变形数据**：`memcpy` 回来的原始请求数据可含小写字母与任意字节，原文在其中放 connect-back shellcode。
- **前提**：栈可执行（该设备 `[stack]`、`[heap]` 均 rwxp），且能先通过 uClibc gadget 链把控制流带到栈上 stub 并把 `$a1` 算成栈地址（见关联卡）。

## 触发条件

- 与主漏洞相同：认证后可触发 `/fs/` 无扩展名溢出，且溢出字节要穿过 `toUpper` 过滤（只能由大写/非小写字节组成）。
- 堆上原始请求数据仍可读且未被覆盖；`$s5` 等寄存器仍指向请求缓冲（或能找到等价指针）。
- 栈可执行（或可先 mprotect）；能算出 stub 的栈相对地址（由 gadget 相对计算）。

## 利用步骤

1. 确认坏字节 `0x00`、`0x61-0x7a`（toUpper 把 0x61-0x7a 变 0x41-0x5a；NUL 截断）。
2. 写 stub（原文 8 条指令），编译后用 objdump 确认机器码无坏字节；必要时改寄存器/立即数拆分。
3. 按目标调整：memcpy 地址（原文 0x2AB01E20 为当时进程内 libuClibc 的 memcpy）、`$s5+0x198` 偏移、目标 `stub+0x12C` 与跳转 `$sp+0x14C`。
4. 用 uClibc gadget 链把 `$a1` 算为栈地址后跳入 stub；stub 复制完成后直接进入栈上原始数据执行 payload。
5. 把真正的 payload（无空字节 connect-back shellcode）放进原始请求头中未被 toUpper 处理的那一份。

## PoC

无完整脚本；原文给出的 stub 即上一节代码，配合 gadget 链（见 [[binary-pwn-rop-mips-uclibc-gadget-stack-address-a1-jump]]）的栈布局：

```
# stub 位于 gadget2 算出的 $a1 = S1+0x18（S1 为 gadget2 入口时 $sp）
# 进入 stub 时 $t9 = stub 地址：
#   memcpy(dst = stub+0x12C, src = $s5+0x198, len = 0x374)
#   jr   $sp+0x14C   → 执行复制到栈上的原始请求数据
```

## 变体与关联

- 主漏洞与完整链：[[iot-tplink-tl-r600vpn-httpd-fs-mimetype-backward-scan-stack-overflow-rce]]。
- 先导 gadget 链：[[binary-pwn-rop-mips-uclibc-gadget-stack-address-a1-jump]]。
- 最终 payload：[[binary-pwn-mips-lexra-null-free-connectback-shellcode]]。
- 同类思路：过滤只作用于副本时，从另一份未变形的副本（堆上原始请求/文件/栈上原数据）memcpy 回来再跳转；也可用只含允许字符的编码器改写 payload，或改用 `$a0`/`$t9` 相对寻址的目标偏移。

## 检测与防御

- 防御：修复漏洞（1.3.0）；字符过滤不能当安全边界——开 NX/ASLR、不要把用户串就地大写后写栈；堆上保留的原始请求副本应尽早释放/清零。
- 检测：同主卡（异常超长请求 + httpd 崩溃/回连）；也可对含 `memcpy`+`jalr` 的无空字节 MIPS 指令序列做固件/内存特征扫描。
