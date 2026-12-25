---
id: ctf-reverse-patch-binary-encrypt-oracle-prefix-compare-brute
title: 把校验程序 patch 成输出密文的加密 oracle：输入=已知前缀+候选字符+填充，按输出是否与目标密文前缀相同逐字符（或每两字符）爆破 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: patch-binary-encrypt-oracle-prefix-compare-brute
tags:
- ctf
- reverse
- patch
- oracle
- brute-force
- pwntools
- prefix-compare
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:51+08:00'
  notes: 已对照原文两题补丁地址与 pwntools 前缀爆破脚本核对；已将原文题名改为题一/题二并同步 staging；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-patch-binary-encrypt-oracle-prefix-compare-brute/
draft: false
kb_aliases:
- patch 改加密 oracle
- 输出前缀比较爆破
- 逐字符前缀 oracle
- 每两字符一组爆破
- pwntools 进程爆破 flag
- 补丁绕过比较
---

## 一句话结论

对「输入 flag → 加密 → 与内置密文逐位比较」的程序，不改算法而是打补丁（把比较/跳转 nop 掉、让程序把加密结果直接输出），把它变成一个「输入任意串即回显该串密文」的 oracle；只要加密满足前缀性质（前 k 个字符的密文只由这 k 个字符决定），就能固定已还原的前缀、在当前位置枚举候选字符、把输入用 `'A'` 补齐到定长，再看输出是否以目标密文的前 k 个字符开头——开头匹配即该字符正确，逐位推进（原文一题按单字符步进、另一题按两字符一组 `secret[:i+2]` 步进）还原整串。

## 原理

- **原始程序**：读一行输入（`sendline` / `sendlineafter("Input your Flag:\n", ...)`），加密后与内置 `secret` 比较；直接爆破要面对「加密结果不可见」的问题。
- **patch 成 oracle**：原文两题都是「改 bin 使之输出加密的结果」——用十六进制编辑器把比较/条件跳转处的字节改为 `jmp`/`nop`（题一在 `0x559A22B498A0` 处写入 `48 89 FE 48 C7 C0 0F 00 00 00` + 一串 `90`；题二在 `0x55C60F62A568` 写 `75 F8` + `90`，并在 `0x55C60F62A8A8` 铺 16 个 `90`），使程序跳过「比对失败」分支或直接把中间密文打印出来。
- **前缀 oracle**：加密是前向逐字符/流式处理（第 i 位密文只依赖前 i 个明文字符），把输入写成 `已确认前缀 + 候选字符 + 'A' 填充`，观察输出密文是否与 `secret` 的前缀对齐；对齐长度随候选正确而增加。
  - 原文题一：`secret` 长 16，外层 `for i in range(len(secret))`，内层枚举 `A-Z`，输入 `(flag + ch).ljust(15, "A")`，条件 `t.startswith(secret[:i+1])`。
  - 原文题二：`secret` 长 48，按两字符一组 `for i in range(0, len(secret), 2)`，内层枚举 `0x20..0x7E` 可打印字符，输入 `(flag + ch).ljust(24, "A")`，条件 `t.startswith(secret[:i+2])`（说明该题密文以两字符为一组、一组对上一组输入）。
- **为何省事**：无需逆加密算法；每次只跑一个进程、比一次前缀，复杂度约为 字符集大小 × 密文长度 次进程启动。

## 触发条件

- 校验程序为「读入 → 加密 → 与内置密文比较」结构，且可以在本地改二进制并运行；
- 加密具有前缀/逐组独立性质（某位置的密文只依赖到此为止的输入前缀）；
- 输出可被观察到（patch 后打印密文，或原本就打印中间结果）。

## 利用步骤

1. 反汇编定位比较与输出调用，确定如何让程序把加密结果/加密后的输入输出出来（原文：patch 成输出加密结果）。
2. 用十六进制编辑器或 pwntools 打补丁（记录偏移与原始字节；静态 PIE 偏移如 `0x559A22B498A0` 需按装载基址核对）。
3. 写 pwntools 爆破脚本：循环位置 i；固定 `flag` 前缀，构造 `(flag + ch).ljust(N, "A")` 送入进程，读回一行，判断是否 `startswith(secret[:步进])`；命中则 `flag += ch` 并继续。
4. 跑完得到完整输入（flag）；用原程序验证。

## PoC

```python
from pwn import *
context.log_level = "warn"

# 变体一：单字符步进，枚举大写字母，输入补齐到 15
secret = "DQYHTONIJLYNDLA"
flag = ""
for i in range(len(secret)):
    for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        p = process("./patched_single")
        p.sendline((flag + ch).ljust(15, "A"))
        t = p.recvline(False)
        p.close()
        if t.startswith(secret[:i + 1]):
            flag += ch
            break
    print(flag)
```

```python
# 变体二：每两字符一组，枚举 0x20..0x7E，输入补齐到 24
secret = "IQURUEURYEU#WRTYIPUYRTI!WTYTE!WOR%Y$W#RPUEYQQ^EE"
flag = ""
for i in range(0, len(secret), 2):
    for j in range(0x20, 0x7F):
        ch = chr(j)
        p = process("./patched_pair")
        p.sendlineafter("Input your Flag:\n", (flag + ch).ljust(24, "A"))
        t = p.recvline(False)
        p.close()
        if t.startswith(secret[:i + 2]):
            flag += ch
            break
    print(flag)
```

## 变体与关联

- 关联：[[ctf-reverse-per-char-hex-ciphertext-argv-prefix-brute]]（逐位 hex 密文 + 前缀比较爆破的另一题）、[[ctf-reverse-gdb-blackbox-bytewise-plaintext-brute]]（gdb 断点读中间值逐字节爆破）、[[ctf-reverse-branch-counter-fingerprint-oracle-char-brute]]。
- 变体：等价思路还有「不 patch 二进制，改用 angr/unicorn 直接调用加密函数」；步进粒度取决于密文分组（逐字节 / 两字节 / 分组密码块）。
- 边界：若加密是链式且输出不满足前缀对齐（如分组密码整块输出 + 全局校验），需要改为断点读中间值或逆算法。

## 检测与防御

- **出题/防护**：校验程序里先取完整输入做整体哈希/签名再比较（无前缀可观测），或把比较放在服务端、不暴露可跑的本地产物；使用分组密码 + 随机 IV 使密文前缀与明文前缀无关。
- **分析侧**：patch 后先确认输出确实是密文且前缀对齐；记录 patch 偏移与原始字节以便还原。
