---
id: ctf-reverse-smc-selfdecode-dynamic-call-register-follow
title: SMC 自解码逆向：静态看到函数地址处是加密数据，OllyDbg 单步到 call 寄存器（解密后的函数指针）处跟入，多层逐层跟进或全部解码后 dump
type: scenario
domain: ctf
path: ctf/reverse
technique: smc-selfdecode-dynamic-call-register-follow
tags:
- ctf
- reverse
- smc
- self-modifying-code
- anti-static
- ollydbg
- dynamic-debugging
- xor
- function-pointer
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1295
  verified_at: '2026-12-15T07:11:27+08:00'
  notes: 已对照原文全文与 15 张图核对：图 02 IDA 伪代码（strlen(v5)==28、byte_403020[v3]^=0x7Du 循环 67 字节后作为函数指针调用）、图 03 加密数据、图 04-07 OllyDbg 单步/解密后函数 cmp 比较与内部再一层 SMC、图 08-15 MOV 混淆部分与卡片所述一致；卡片为通用分析流程卡，未写具体比赛名与开头比较字符。dedup 仅自身 duplicate，related 候选均为特定算法 SMC 题，非同一场景。无 sources 字段，domain=ctf 与 path 首段一致（ctf/reverse）；原文教学向无 exp/flag，confidence=medium 合理；MOV 混淆场景已有卡覆盖未另建卡，skipped 理由成立。
url: /docs/ctf/reverse/ctf-reverse-smc-selfdecode-dynamic-call-register-follow/
draft: false
kb_aliases:
- SMC 自解码
- SMC 反静态调试
- 自修改代码动态跟进
- call eax 跟入解密函数
- 静态看到数据动态解密
- SMC 解码后 dump
- 间接调用跟入
---

## 一句话结论

CTF 逆向里若某“函数”的静态反汇编是一串数据（上层先用异或/解密循环处理一个数组，再把这个地址当函数指针间接调用），就是 SMC 自解码：代码以加密形式存放、运行时才解密，静态分析到此为止；改走动态——在 OllyDbg 里单步到解密完成后的 `call eax`（eax=解密后函数指针）处 step into 跟入已解码的函数继续分析，若函数内还有一层 SMC 就继续逐层跟进，或等全部解码后 dump 出内存再静态分析。

## 原理

- SMC（Self-Modifying Code）自解码：程序把一段代码以加密形式保存在可执行文件的“数据”里，运行到它之前用循环（如逐字节 XOR，加密和解密是同一操作）把密文还原成合法指令，再调用；静态反汇编/反编译看到的是密文数据，因此阻断静态分析。
- 静态侧的识别特征：
  1. 上层函数有对某个数组的异或（或其它）解密循环，处理对象不是输入缓冲区而是另一个数组；
  2. 该数组随后被当作函数地址传参/间接调用（`call reg`），而不是普通数据处理；
  3. 顺着地址跟进去，看到的不是合法函数指令而是一大段数据。
- 动态侧成立的原因：CPU 实际执行的是解密后的内存；断在解密完成后的间接调用点处，目标函数体已是明文指令，此时可直接反汇编/step into/下断。
- 多层 SMC：解密后的函数体里可能又嵌一层（再解密、再间接调用），需要重复“断到间接调用→跟入”的流程。
- 也可以在“全部 SMC 都完成解码”之后把解密后的内存 dump 出来，用 IDA 静态分析还原函数体（等价于给 SMC 拍快照，避免逐层的动态往返）。

## 触发条件

- 二进制为 SMC 自解码结构（CTF 常见 32 位 PE + OllyDbg；x64dbg/gdb 同理），静态看到的“函数”是数据。
- 可上动态调试器：能载入、单步、对间接调用下断。
- 程序能执行到解密完成之后（解密由程序自身完成、不依赖输入）。
- 有交叉引用/字符串提示可辅助定位关键校验段（可选）。

## 利用步骤

1. **静态定位**：IDA 看 main，记录输入长度等约束；找到对“数组”的异或/解密循环，以及该地址被当函数指针传参/调用的位置；跟到该地址确认是一串数据 → 判定 SMC。
2. **动态跟进**：OllyDbg 载入并找到主函数，单步执行到解密循环结束之后。
3. **断在间接调用**：在函数结束前（解密完成后）的 `call eax` 之类的间接调用处停下；此时 eax 指向解密后的函数，内存里已是明文代码。
4. **Step Into 跟入**：进入后即可正常看到比较指令（如比较输入前几个字符），据此继续分析校验逻辑。
5. **多层 SMC**：若跟入后又出现“数据 + 解密循环 + 间接调用”，重复步骤 3-4 逐层跟进。
6. **替代做法**：让程序运行到 SMC 全部解码后，dump 解密后的代码段/内存镜像，交给 IDA 静态分析。

## PoC

无 PoC 代码（原文为教学型题解，未给出脚本或 final flag）。原文实例：输入长度 28；main 中异或解密一个数组后将其作为函数指针调用；跟入解密后的函数看到比较输入开头若干字符的指令，且内部又是一层 SMC，需继续跟进。

## 变体与关联

- **Windows VirtualProtect 运行时解密**：在调试器里让解密 stub 跑完、断在解密后函数入口，用 IDA U/C/P 重建函数（库内 `code-analysis-dynamic-debugging-virtualprotect-runtime-decrypt-ida`）。
- **SMC 函数级单字节 XOR 密钥恢复**：用反汇编合法性约束爆破密钥（库内 `code-analysis-reverse-obfuscation-smc-xor-function-decrypt-disasm-filter`）。
- **两层 SMC 具体题**：动调改 eax 绕反调试 + NOP 花指令 + TEA/Caesar（库内 `ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar`）；SMC 运行时 attach 取真代码（库内 `ctf-reverse-smc-runtime-attach-xxtea-same-var-double-shift-mix`）。
- **同系列反静态分析手法**：栈指针平衡、花指令（另文讲解）；OLLVM、MOV 混淆见后续。
- **变体**：解密算法除 XOR 外可为加法/移位/TEA 等；间接调用可为 `call eax`/`call [ptr]`/`jmp reg`；Dump 时机可选在第一次解密后或全部解码后。

## 检测与防御

- 分析者：识别“数组被当函数调用”的结构后直接上动态；字符串/错误提示的交叉引用可帮助定位关键校验块；多层时逐层跟进或 dump 快照。
- 保护方：SMC 只提高逆向成本，不构成安全边界；关键校验逻辑应放服务端或依赖签名/密码学。
- 检测（静态特征）：代码段/数据段熵异常、数据区被当代码引用、间接 call 的目标落在数据段、存在写可执行内存（W^X 违例）的解密循环。
