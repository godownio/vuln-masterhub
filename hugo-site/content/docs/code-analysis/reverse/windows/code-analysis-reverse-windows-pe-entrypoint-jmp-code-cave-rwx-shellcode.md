---
id: code-analysis-reverse-windows-pe-entrypoint-jmp-code-cave-rwx-shellcode
title: cave_miner 定位代码空洞 + LordPE 改区段 RWX + 入口点 JMP：文件大小不变的 shellcode 注入
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pe-entrypoint-jmp-code-cave-rwx-shellcode
tags:
- pe
- windows
- code-cave
- binary-patch
- entrypoint
- shellcode
- cave-miner
- lordpe
- size-invariant
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:48:13+08:00'
  notes: 已对照原文与15张图片核对；cave_miner 得 .text 488字节与 .rsrc 899字节(0041123d)、.rsrc 改 E00000E0、E9 0CBF0000 jmp 0041123D、恢复序列与修改前后均 29184 字节均与原文一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pe-entrypoint-jmp-code-cave-rwx-shellcode/
draft: false
kb_aliases:
- 代码空洞注入
- cave_miner
- 入口点跳转空洞
- 文件大小不变后门
- PE code cave
---

## 一句话结论

用 cave_miner 在合法 PE 中找出足够大的代码空洞（如 `.rsrc` 中 899 字节的空洞，虚拟地址 `0041123d`），用 LordPE 把该节权限改为可读可写可执行，再把入口点改成 `JMP <空洞虚拟地址>` 并粘贴 msfvenom shellcode，末尾恢复寄存器与原始指令后跳回原入口，即可在不改变文件大小的情况下让白程序先执行 shellcode。

## 原理

- **代码空洞**：PE 节因对齐、编译填充存在未使用的连续字节（code cave）；只要空洞大于 shellcode 且不覆盖实际执行路径，就能直接放入载荷，无需新增节，文件大小不变（原文修改前后均为 29,184 字节）。
- **空洞发现**：`cave_miner search <file>` 扫描可执行文件，输出每个空洞的所在节、起止偏移、大小与虚拟地址；原文在 `.text` 找到 488 字节空洞（`0x0040570c`）、在 `.rsrc` 找到 899 字节空洞（`0x0041123d`），选择后者。
- **权限问题**：`.rsrc` 默认只有读权限（"Readable, Contain Initialized data"），直接执行会失败；需用 LordPE 把该节 Characteristics 改为可读可写可执行（`E00000E0`）。
- **入口点劫持与恢复**：把 `AddressOfEntryPoint` 处的指令改为 `JMP <空洞虚拟地址>`（原文 `JMP 0041123d`），粘贴 shellcode；执行完 `popfd`/`popad` 恢复寄存器，复制原入口前几条指令后 `JMP` 回原入口后续地址，程序功能不受影响。
- **前提**：原文目标 `ASLR=False`，绝对地址 `JMP` 才稳定；开启 ASLR 时需相对跳转或处理重定位。
- 与新增节方法相比，本方法不改变文件体积、隐蔽性更好，但受空洞大小限制，shellcode 必须足够小。

## 触发条件

- 目标 PE 中存在大于 shellcode 的代码空洞，且攻击者可修改文件。
- 目标 ASLR 关闭（或用相对跳转处理）。
- 可修改节表权限（LordPE）并用 OllyDbg 粘贴 shellcode。
- 修改后的程序可投递给受害者执行。

## 利用步骤

1. `Get-PESecurity -file target.exe` 确认 ASLR=False。
2. `cave_miner search /path/target.exe`（可用 `--size` 过滤）列出代码空洞，记录足够大的空洞虚拟地址。
3. LordPE 打开目标，把空洞所在节（如 `.rsrc`）的 Characteristics 改为可读可写可执行（`E00000E0`），保存。
4. OllyDbg 加载，在入口处改为 `JMP <空洞虚拟地址>`（原文 `JMP 0041123d`），保存。
5. 在 OllyDbg 中跟随 JMP 进入空洞，`右键 > 复制到可执行文件 > 选择`，再 `右键 > 二进制 > 二进制粘贴` 粘贴 msfvenom shellcode。
6. shellcode 末尾改 `nop`，加 `popfd`/`popad` 恢复寄存器，复制原入口指令，最后 `JMP` 回原入口后续地址，保存。
7. 运行验证 shellcode 执行且原功能正常；文件大小保持不变。

## PoC

```text
cave_miner search /root/target.exe
# [*] New cave detected !
#   section_name: .rsrc
#   cave_size: 0x383 (899 bytes)
#   vaddress: 0x0041123d

# 入口点（OllyDbg）
0040532C  E9 0CBF0000   jmp 0041123D    ; 跳入 .rsrc 空洞

# 空洞尾部恢复序列
...        call eax
31C0       xor eax,eax
50         push eax
90         nop
9D         popfd
61         popad
55         push ebp
8BEC       mov ebp,esp
6A FF      push -1
E9 ...     jmp 00405331              ; 跳回原入口
```

## 变体与关联

- 同篇新增节方法（文件变大、可放任意大小 shellcode）：[[code-analysis-reverse-windows-pe-new-section-entrypoint-jmp-shellcode-backdoor]]。
- `.text` 代码空洞 + `E8 call rel32` 改写（DLL 场景、处理 ASLR 重定位）：[[code-analysis-reverse-windows-pe-text-code-cave-call-rel32-patch]]；节尾空隙注入：[[code-analysis-reverse-windows-pe-section-squeeze-entrypoint-shellcode-patch]]。
- 边界：空洞太小、ASLR 开启、节权限不可改、文件完整性/签名校验会使本方法失效。

## 检测与防御

- **检测**：节 Characteristics 被改为 RWX（尤其 `.rsrc` 等数据节）；入口点指向非代码节或非预期 RVA；空洞区域出现可执行载荷特征；文件哈希与官方版本不一致（大小可能相同，需按内容/签名校验）。
- **防御**：校验数字签名与哈希；开启 ASLR/DEP/CFG；EDR 监控入口点异常执行与 RWX 数据节；对白程序做完整性监控。
