---
id: ctf-reverse-self-decrypt-tf-flag-table-index-bruteforce
title: 自解密 ELF + TF 位决定解密表索引的反调试：pushfd 取 EFLAGS.TF 经 ror/xor/popfd+cmove 在 0x40 与 5 间选 j，静态枚举 j 用 enc[i]^table[j+i*5] 还原明文
type: scenario
domain: ctf
path: ctf/reverse
technique: self-decrypt-tf-flag-selects-table-index-bruteforce
tags:
- ctf/reverse
- self-decrypt
- smc
- anti-debug
- trap-flag
- eflags
- cmove
- bruteforce
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:44:13+08:00'
  notes: 已对照原文题解与反汇编核对：/proc/self/exe vs /proc/self/maps 取自加载基址并原地解密、校验函数 0x2190、pushfd/pop edx/mov ecx/and 0x100/xor/ror 2/xor/push/popfd/cmove 选 j（被调试 TF=1→0x40，正常→eax=5）、enc[i]^table[j+i*5] 0x3a 字节还原及 range(0x40) 枚举均与原文一致；PoC 为脚本按原文重写，未复跑。
url: /docs/ctf/reverse/ctf-reverse-self-decrypt-tf-flag-table-index-bruteforce/
draft: false
kb_aliases:
- TF 标志选解密索引
- pushfd popfd cmove 反调试
- 自解密 ELF /proc/self/maps
- 解密表索引爆破
- trap flag 决定解密参数
---

## 一句话结论

ELF 入口用 `/proc/self/exe` 与 `/proc/self/maps` 求出自身加载基址后原地解密代码再执行；校验函数的逐字节解密为 `enc[i] ^ table[j + i*5]`，表索引 `j` 由一段 `pushfd/popfd` 读 `EFLAGS.TF` 的代码决定：`and ecx,0x100; ror ecx,2` 把 TF 位（0x100）旋成 ZF 位（0x40），再 `xor/push edx/mov edx,eax/popfd` 写回 EFLAGS 并 `cmove edx, ecx`——单步调试时 CPU 的 TF=1，选到 `j=0x40`（解出垃圾）；正常运行时 TF=0，`j=eax=5`（正确）。反调试只把解密"软失败"到错误索引，静态把 `j` 从 0 枚举到 0x40、按公式打印 0x3a 字节候选明文即可识别正确 `j=5` 得到 flag 串。

## 原理

- **自解密入口**：程序入口比较 `/proc/self/exe` 与 `/proc/self/maps`（解析映射行）得到自己被映射到的基址，随后对加密代码段原地解密并跳入执行；静态看到的是密文，需要动调到解密完成点（或直接用算法解）。
- **反调试选择 j 的指令序列**（0x2222 附近）：

```asm
pushfd
pop edx            ; edx = EFLAGS
mov ecx, edx
and ecx, 0x100     ; ecx = TF 位（0x100 或 0）
xor edx, ecx       ; 清掉 EFLAGS 副本里的 TF
ror ecx, 2         ; 0x100 -> 0x40（ZF 位）
xor edx, ecx       ; TF=1 时翻转副本的 ZF 位
push edx
mov edx, eax       ; 缺省 j = eax
popfd              ; 写回修改后的 EFLAGS
cmove edx, ecx     ; ZF=1 则 edx = ecx (=0x40)
```

  - 被调试器**单步**执行时，`pushfd` 压入的 EFLAGS 带 TF=1：`ecx=0x40` 且副本 ZF 被翻转成 1 → `cmove` 成立 → `j=0x40`，后面解密出错误内容（程序流程不崩，只是结果不对）。
  - 正常运行时 TF=0：`ecx=0`、EFLAGS 副本不变、ZF=0 → `cmove` 不成立 → `j=eax=5`（正确）。
- **解密公式**：对 `i in 0..0x3a`（0x3a=58 字节）：`res[i] = enc[i] ^ table[j + i*5]`；`enc` 与完整 `table` 都可在文件/内存中找到（`j=0x40` 时表偏移越过正常区）。
- **为什么能静态爆破**：反调试只是换错表索引（数据级误导，不触发异常），`j` 取值空间极小（0..0x40，实际 5 或 0x40），对每个 j 打印 0x3a 字节明文，人眼/可打印性一眼认出正确 j=5 的 flag 明文。

## 触发条件

- 样本入口先自解密（`/proc/self/exe`、`/proc/self/maps` 取基址）再执行被解密的校验逻辑；
- 校验函数把"是否被调试"体现为题给解密表/密钥的索引（TF 位派生参数），被调试时走错误索引而非退出；
- 密文 `enc` 与完整 `table` 可静态获得，候选 j 空间小。

## 利用步骤

1. 动调或静态定位校验函数（原文偏移 0x2190）及其前面的 `pushfd/.../cmove` 序列；确认 `j` 与 TF 位的关系。
2. 从文件/内存提取 `enc`（0x3a 字节）与 `table`；确认解密循环为 `enc[i] ^ table[j + i*5]`。
3. 写脚本对 `j=0..0x40` 逐字节异或打印候选，按可打印性/flag 格式挑出可读明文（对应 `j=5`）。
4. 也可在调试器里跳转/改 `cmove` 使 `j=5` 后 dump 内存验证。

## PoC

```python
enc   = b"\xdf\x98\xe2\x08\xcc\xbb\xeb..."   # 0x3a 字节密文（原文完整给出，此处从略）
table = b"O\xb0\xab6\x1e\xb9Y..."            # 完整表（原文完整给出，此处从略）

for j in range(0x41):                        # 正常 5，被调试 0x40
    res = bytes(enc[i] ^ table[j + i * 5] for i in range(0x3a))
    if sum(32 <= c < 127 for c in res) > 0x30:
        print(hex(j), res)
```

```asm
; 反调试选择 j 的原始序列（文件偏移 0x2222）
pushfd
pop edx
mov ecx, edx
and ecx, 0x100
xor edx, ecx
ror ecx, 2
xor edx, ecx
push edx
mov edx, eax
popfd
cmove edx, ecx        ; j
```

说明：PoC 按原文脚本思路重写（原文脚本对 `range(0x40)` 直接打印全部候选），未在本机复跑。

## 变体与关联

- [[code-analysis-reverse-anti-debug-trap-flag-pushfd-single-step-check-bypass]]：同样利用 EFLAGS.TF 的反调试，但那张靠"单步异常是否被调试器吞掉"（__try/__except）判断调试器；本卡是读 TF 位来**选择解密参数**，检测结果不触发异常。
- [[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]：ptrace 反调试 + 自解密 dump 明文。
- [[ctf-reverse-smc-runtime-attach-xxtea-same-var-double-shift-mix]]、[[ctf-reverse-elf-rwx-selfdecrypt-staged-transform]]、[[ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar]]：自修改/自解密家族。
- 变体：若 j 空间更大，可用明文可打印性或已知前缀（`flag{`）剪枝；若 nop 掉反调试要走正确分支，需让 TF=0（在 popfd 之后下断而不是单步）或 patch `cmove`；若解密后还会校验，则需在解密完成后 dump。

## 检测与防御

- **样本侧**：反调试结果不要只影响解密参数而不告警（可加校验和/时间/多信号交叉）；表索引由多源派生并校验解密结果自身合法性。
- **分析侧**：看到 `pushfd/popfd` + `and ...,0x100` + `cmove` 组合直接怀疑 TF 检；对读取到的密文与表做参数枚举还原。
- **边界**：不同编译/优化下 `cmove` 的寄存器分配会变，但"TF 位 → 解密索引"的模式一致。
