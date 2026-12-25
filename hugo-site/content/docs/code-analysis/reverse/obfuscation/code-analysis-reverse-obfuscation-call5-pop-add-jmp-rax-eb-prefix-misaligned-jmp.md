---
id: code-analysis-reverse-obfuscation-call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp
title: x64 花指令 call $+5; pop rax; add rax,8; jmp rax 精确落点 + jmp short 前加 EB 字节：EB EB 10 解成跳往指令中间的 jmp，IDA 判数据 dd/db、F5 丢失后续 puts
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp
tags:
- reverse
- obfuscation
- anti-disassembly
- junk-code
- x64
- ida
- call5
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1337
  verified_at: '2026-12-16T23:45:17+08:00'
  notes: 已对照原文全文与 9 张截图核对：0x140001030 call $+5（压入 0x140001035）、pop rax、add rax,8、jmp rax，调试截图 RAX=00007FF61EFA103D main+3D（原文正文写 0x14000103C 系笔误，卡已注明）；0x103D jmp short loc_14000104F（EB 10）；Keypatch Patch Bytes 0x14000103C 由 90 EB 10 90… 改 EB EB 10 90…；patched3 IDA 显示 dd 9010EBEBh、db 0Fh dup(90h)、F5 丢失后续 puts，均与截图一致；已修正：call cs:puts 为 6 字节、lea rcx, Str 为 7 字节（原误写 5/6 字节，系误读 Keypatch padded NOP 注释），knowledge 与 staging 同步修改。dedup 重跑 self duplicate + likely_duplicate 为 4353 的 EB EB 13 retn 落位移字节卡（本卡为 jmp rax 直接落在 0x103D 跳过脏字节，动态路径与现象均不同），非同链；原文无版本信息，未设 affected_versions；未独立复现。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp/
draft: false
kb_aliases:
- call $+5 pop rax add rax 8 jmp rax
- jmp short 前加 EB 花指令
- EB EB 10 花指令
- 反-反汇编 patch 学习
- 反汇编 patch 花指令入门
---

## 一句话结论

在 x64 程序的 NOP 区写入 `call $+5; pop rax; add rax, 8; jmp rax`（call 压入下一条指令地址 0x…1035，pop 取出加 8 得 0x…103D 再寄存器间接跳转），即可跳过中间字节精确落到 0x…103D；在落点放 `jmp short loc_…104F` 回原流程后，把该 jmp 前一个字节 0x…103C 从 0x90 改成 0xEB，字节变成 `EB EB 10`：静态反汇编从 0x103C 解出 `jmp short -0x15` 跳到 0x1029（前一条指令中间），IDA 便把 0x103C 起整片判为数据（`dd 9010EBEBh`、`db 0Fh dup(90h)`），F5 反编译也看不到原本的 `puts("nop me")`；去花靠动态调试求 `jmp rax` 的真实目标后 NOP 掉花指令并直接 jmp，配合 `U`/`D`/`C` 重建代码/数据。

## 原理

- **测试程序**：MSVC（VS2019 preview x64 Release）编译，`system("pause"); a=getchar(); puts("nop me");` ×7 `putchar(a); system("pause");`，便于在 `puts` 附近腾出 NOP 空间。
- **腾空间**：IDA 中按字符串定位，把若干 `call cs:puts`（6 字节）和 `lea rcx, Str`（7 字节）Keypatch 成 NOP（Keypatch 注释 padded NOP to next boundary 为补足的 NOP 字节数，另加首字节 nop），在 NOP 区写花指令。
- **call/pop/add 取地址 + 寄存器间接跳转**：在 0x140001030 写 5 字节 `call $+5`，其后 `pop rax`、`add rax, 8`、`jmp rax`：
  - `call $+5` 把下一条指令地址 0x140001035 压栈；`pop rax` 后 `rax = 0x140001035`；`add rax, 8` → 0x14000103D；`jmp rax` 跳到 0x103D（动态调试截图 `RAX=00007FF61EFA103D main+3D`；原文正文写作 0x14000103C，与计算和截图不符，应为笔误）。
  - 与 `call $+5; add [esp], Δ; retn` / `pop reg; add reg,Δ; mov [rsp+var],reg; retn` 不同，这里直接 `jmp rax`，不需要回写返回地址槽和 retn。
- **落地跳转**：动态调试确认 `jmp rax` 会落到 0x…103D 后，把 0x103D 处（原 nop）写成 `jmp short loc_…104F`（`EB 10`）跳到原程序的 `lea rcx, Str; call __imp_puts`（0x104F）→ patched2，程序可正常运行；IDA 反汇编“识别得不错”但 F5 效果差。
- **前置 EB 字节（核心花招）**：把 0x…103C（jmp short 前的一个 0x90）改成 0xEB（Keypatch Patch Bytes：Address 0x14000103C，Original value `90 EB 10 90…` → Values `EB EB 10 90…`）→ patched3：
  - 静态视图从 0x103C 起是 `EB EB`：`jmp short` 位移 0xEB（-0x15）→ 目标 0x103E − 0x15 = 0x1029，落在前一条指令（0x1028 的 `lea rcx, Str`）中间；
  - IDA 因为跳到指令中间而把这整片当作数据：`dd 9010EBEBh`、`db 0Fh dup(90h)`，后面的 `lea rcx, Str; call puts` 不再被识别为代码，F5 后看不到原本的 `puts("nop me")`；
  - 动态执行时 `jmp rax` 直接落到 0x103D 执行正常的 `jmp short 0x104F`，0x103C 那个垃圾 EB 字节从不执行——静态与动态路径不一致。
- **为什么成立**：x86-64 变长指令 + 线性/递归反汇编按顺序从 0x103C 解码，`EB EB` 吞掉了真正要执行的 `jmp short` 操作码（第二个 EB 被当位移），并把解码流导向指令中间；静态分析器不知道运行期由 `call/pop/add/jmp rax` 计算出的真实落点是 0x103D。
- **去花与修复 IDA 分析**：动态调试找到 `jmp rax` 的目的地址后，从 `call $+5` 开始把花指令整段 NOP 掉，并直接 `jmp` 到该去地址（0x104F）；用 IDA 的 `U`（undefine）、`D`（data）、`C`（code）快捷键帮助区分数据与代码。

## 触发条件

- x86-64 PE/ELF，IDA 等静态反汇编器分析；
- 代码中出现 `call $+5`（E8 00000000）后接 `pop reg; add reg, imm; jmp reg` 的计算跳转，且其落点在前方字节序列中；
- jmp 前一个字节被改为 0xEB（形成 `EB EB xx`）使静态解码跳向指令中间；IDA 显示 `dd`/`db` 数据、F5 丢失后续代码。

## 利用步骤

（混淆/样本构造视角）

1. 在目标程序中定位可 NOP 化的等长指令（如 puts 调用/参数加载）以腾出空间。
2. 在 NOP 区写 `call $+5; pop rax; add rax, 8; jmp rax`（本轮 0x140001030–0x14000103B，add 立即数按落点距离调整）。
3. 动态调试单步确认 `jmp rax` 的真实落点（本例 0x…103D）。
4. 在落点写 `jmp short <原流程>`（EB 10 → 0x104F）。
5. 把该 jmp 前一个字节改成 0xEB（0x103C: 90 → EB），形成 `EB EB 10…` → 保存重新打开 IDA，可见这片被判为 `dd 9010EBEBh`/`db …dup(90h)`，F5 看不到后续 puts。
6. 分析者去花：动态单步 / 在 `jmp rax` 处看寄存器目标；或静态按 `add rax, imm` 算出 0x103D，对 0x103C 按 `U`/`D`、对 0x103D 按 `C` 重建代码，或把 call $+5 起整段 NOP 后写 `jmp 0x104F`。

## PoC

```asm
; 静态地址（image base 0x140000000）
; 原：0x140001030.. 若干 nop（原为 puts / lea 调用，Keypatch 成 NOP）
0x140001030  call    $+5              ; 压入 0x140001035
0x140001035  pop     rax              ; rax = 0x140001035
0x140001036  add     rax, 8           ; rax = 0x14000103D
0x14000103A  jmp     rax              ; 跳到 0x14000103D（跳过 0x103C 的 EB）
0x14000103C  db 0EBh                  ; patched3: 90 -> EB；静态 0x103C 起 EB EB 10 = jmp short -0x15 → 0x1029
0x14000103D  jmp     short loc_14000104F   ; EB 10，动态执行路径
0x14000103F  db 0Fh dup(90h)
0x14000104F  lea     rcx, Str          ; "nop me" 原流程
0x140001056  call    cs:puts
```

```text
patched2（0x103C 仍为 90）：IDA 识别 0x103D jmp short loc_14000104F，F5 效果较差
patched3（0x103C 改 EB）：IDA 显示
  0x14000103C  dd 9010EBEBh
  0x140001040  db 0Fh dup(90h)
  0x14000104F  lea rcx, Str ; "nop me"
F5 看不到原本的 puts("nop me")
```

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]（call $+5 + retn 型 jmp 花指令及 E9/EB 重建）、[[ctf-reverse-oep-junk-code-call-add-retn]]（call $+5; add [esp],7; retn）、[[code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb]]（EB FF 与 mov ax,5EBh 立即数）、[[code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout]]（EB EB 13，retn 落到 jmp 位移字节）、[[code-analysis-reverse-obfuscation-jz-skip-e8-junk-ida-repair]]、[[code-analysis-reverse-obfuscation-broken-code-alignment-opcode-swallow]]、[[code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk]]。
- 同系列第 2 篇用「子函数改写父函数返回地址 + 0x19 落到 jmp 位移字节」的变体，见 [[code-analysis-reverse-obfuscation-x64-callee-pop-retaddr-add-push-retn-hijack-caller]]。
- 变体：`pop` 换成任意寄存器、`add` 立即数按落点调整；也可用 `call $+5; pop; add reg, Δ; push reg; retn` 等改返回地址方式跳到同一落点。
- 边界：IDA 若能动态追上 `jmp rax` 或手工在落点按 `C`，静态错位立即被纠正；此花指令不含 anti-debug，动态单步即可看清。

## 检测与防御

- 分析侧：注意 `call $+5` 后接 `pop reg; add reg, imm; jmp reg` 的计算跳转模式（一般接着一段 `90` 里的 `jmp short`）；出现 `dd`/`db` 数据夹在函数中间、F5 丢失后续调用时，动态单步看 `jmp reg` 目标或按 `add` 立即数算出落点，`C` 重建代码、`U`/`D` 修数据。
- 检测侧（样本）：`E8 00 00 00 00` 后跟 `58/5B…` + `48 83 C0/C3 imm` + `FF E0/E3` 序列，以及这片区域前 1 字节为 `EB` 的 `EB EB xx` 模式。
- 防御（开发侧）：花指令只提高静态阅读成本，不能作为安全边界。
