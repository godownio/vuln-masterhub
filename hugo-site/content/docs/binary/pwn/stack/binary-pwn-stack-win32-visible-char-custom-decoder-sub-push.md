---
id: binary-pwn-stack-win32-visible-char-custom-decoder-sub-push
title: Win32 坏字符受限 shellcode 的可见字符 custom decoder：0 减目标 DWORD 拆成三个可见立即数，sub eax/push eax 在栈上生成任意 opcode
type: scenario
domain: binary
path: binary/pwn/stack
technique: win32-visible-char-custom-decoder-sub-push
tags:
- pwn
- stack
- windows
- win32
- shellcode
- encoder
- badchars
- seh
- egghunter
- exploit-dev
cve: []
severity: high
confidence: medium
status: verified
affected_versions: QuickZip 4.60.019
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:12:22+08:00'
  notes: 已对照原文脚本输出与栈截图核对 0-目标DWORD 拆分、and/sub/push 序列与 SEH 衔接；原文未给出 egg hunter 最终 getshell 截图，保持 medium 置信度；affected_versions 按原文目标 QuickZip 4.60.019 保留
url: /docs/binary/pwn/stack/binary-pwn-stack-win32-visible-char-custom-decoder-sub-push/
draft: false
kb_aliases:
- custom decoder
- 可见字符 shellcode 编码
- sub eax 立即数生成 opcode
- 坏字符 shellcode 变形
- SEH 溢出寄存器调整 stub
---

## 一句话结论

当溢出 payload 受坏字符或字符集限制（如作为 zip 文件名送入）时，可把任意 4 字节目标机器码 DWORD 取相反数后拆成 3 个“每个字节都落在可见字符范围”的 DWORD，用 `and eax,imm32` 清零、连续三次 `sub eax,imm32`、再 `push eax`，在栈上生成原始 opcode；文章用它生成含坏字符的寄存器调整 stub（`sub ebp,0x4e3; push ebp; pop edx; jmp edx`），在 SEH 溢出里调整 edx 指向 egg hunter 并平滑衔接执行。

## 原理

- **只编码小 stub，不编码整段 shellcode**：custom decoder 的思路是“用计算生成一小段包含坏字符的代码并压栈执行”，真正的 shellcode 仍由 egg hunter 在内存中寻找，因此解码器本身可以保持很短，全部字节落在可见字符集内。
- **数学构造**：对目标 DWORD `d`，取 `re = (0 - d) mod 2^32`；找三个 DWORD `a + b + c = re`，且 a、b、c 的每个字节都落在可见字符范围（数字 `0x30-0x39`，大写 `0x41-0x5a`，小写 `0x61-0x7a`）。eax 清零后依次 `sub eax,a`、`sub eax,b`、`sub eax,c`，结果 `eax = 0 - re = d`（模 2^32），`push eax` 即把 `d` 以小端字节序写到栈上，得到目标 opcode。
- **为什么用 sub 而不是 add**：`sub eax, imm32` 的 opcode 是单字节 `2d`，而 `add eax, imm32` 是 `81 c0` 两字节；单字节 opcode 更容易让整条指令的字节都落在可见字符集里。
- **清零指令**：`and eax, 0x554e4d4a`（`25 4a 4d 4e 55`）与 `and eax, 0x2a313235`（`25 35 32 31 2a`）的立即数字节均为可见字符，两条 and 后 eax 为 0。
- **拆分算法**：从低字节开始把 `re` 的每个字节除以 3，商要落在可见字符范围；商不足时向高字节借 1 再除（注意借位传递），余数用于微调第三个 DWORD。文章脚本用该思路自动生成 `and/sub/sub/sub/push` 序列。
- **SEH 场景中的衔接**：SEH 溢出后 nSEH 空间有限且 `jmp esp` 字节是坏字符；文章先用 `popad` 把 nSEH 附近地址取到 ebx，`push ebx; pop esp` 调整栈，再让 custom decoder 执行。解码器把生成的 adjust_edx 代码压到自身下方，执行完解码器后自然向下走到生成代码，无需跳转指令。
- **成立边界**：32 位 Windows；栈可执行或已有可执行落点；字符集限制只作用于输入通道，栈上执行不受限；借位/拆分计算正确，否则生成的 DWORD 不等于目标 opcode。

## 触发条件

- 32 位 Windows 程序存在栈/SEH 溢出，溢出数据经过字符限制或坏字符变换（例如作为文件名的一部分）。
- 需要执行的小段代码（寄存器调整、跳转等）本身包含坏字符，不能直接放入 payload。
- 栈可执行（DEP 关闭）或已有可执行内存落点；nSEH/SEH 等控制流劫持点可控。

## 利用步骤

1. 确认坏字符集与可用字符集，确定需要生成的机器码 DWORD 序列。
2. 用脚本对每个 DWORD 计算 `re = 0 - d`，按字节除以 3 拆成三个可见字符 DWORD（不足借位），生成 `and eax,imm; sub eax,imm; sub eax,imm; sub eax,imm; push eax` 序列。
3. 将解码器放到可执行落点；SEH 场景下先用 `POP POP RET` 取得 nSEH 执行权，再用短跳/栈调整进入解码器。
4. 解码器执行后，目标 opcode 已压栈；用 `popad`/`push ebx`/`pop esp` 等把 esp 调整到生成代码处，顺序执行。
5. 生成的 stub 调整目标寄存器（文章为 edx 指向 egg hunter），交由 egg hunter 搜索并执行真正的 shellcode。

## PoC

文章脚本对目标 opcode `\x00\x00\xff\xe2` 的输出（可见字符编码序列）：

```text
\x25\x55\x4e\x4d\x4a
\x25\x2a\x31\x32\x35
\x2d\x55\x55\x55\x5e
\x2d\x55\x55\x55\x5e
\x2d\x56\x55\x55\x60
\x50
```

前两行清零 eax，中间三行减去三个可见字符立即数，最后 `\x50` 为 `push eax`；执行后栈上出现目标 DWORD 对应的小端机器码。

## 变体与关联

- msfvenom `x86/alpha_mixed` 是整段 shellcode 的字母数字编码（带解码器 stub、可指定 BufferRegister），适合 shellcode 整体受限；custom decoder 适合只编码一小段含坏字符的 stub，二者互补。
- alpha2/3 以指定寄存器为基址生成特定字符集编码，原理同样是把编码数据与解码器绑定到寄存器。
- 生成的 stub 常与 egg hunter、SEH 短跳、栈迁移（popad/push/pop esp）组合，解决空间不足与坏字符问题。
- 该技巧本质是“在受限字符集内用算术指令合成任意字节”，同一思路可扩展到 `xor`、`lea`、`push/pop` 等指令组合。

## 检测与防御

- 检测：二进制利用防护关注 SEH 链异常、栈上出现大量可见字符的 and/sub/push 序列、以及随后跳入栈的可疑执行流；EDR 可监控异常处理后的栈执行。
- 防御：启用 DEP、ASLR 与 SafeSEH；对文件名等输入通道做长度与字符集校验只能提高门槛；及时修复缓冲区溢出漏洞。
