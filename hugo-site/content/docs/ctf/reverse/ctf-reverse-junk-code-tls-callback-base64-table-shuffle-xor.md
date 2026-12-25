---
id: ctf-reverse-junk-code-tls-callback-base64-table-shuffle-xor
title: 花指令修复 + TLS 回调重排 Base64 码表 + 输出异或 0x18 的换表 Base64 逆向
type: scenario
domain: ctf
path: ctf/reverse
technique: junk-code-tls-base64-table-shuffle-xor18
tags:
- ctf
- reverse
- junk-code
- tls-callback
- anti-debug
- base64
- custom-alphabet
- xor
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:27:30+08:00'
  notes: 已对照原文全文与30张图核对：jz/jnz loc+1与call $+5/add[esp],6/retn两类花、TLS回调置换公式((i>>2)+5*i)%64、IsDebuggerPresent弹窗exit、sub_411D60末尾输出异或0x18、main长度0x38 memcmp均与图文一致；用该公式对标准alphabet模拟得到运行表HElRNYGmBOM...t8wzAa0，与截图dumP表完全一致，CyberChef XOR0x18+自定义表解出flag；卡内无比赛名；未在本机执行样本
url: /docs/ctf/reverse/ctf-reverse-junk-code-tls-callback-base64-table-shuffle-xor/
draft: false
kb_aliases:
- 永真跳转花修复
- call $+5 栈平衡花
- TLS 回调重排码表
- IsDebuggerPresent 绕过
- 换表 Base64 异或 0x18
- 断点 dump base64 表
---

## 一句话结论

样本用两类花指令扰乱反汇编（`jz/jnz` 同跳 `loc+1` 的永真跳转、`call $+5; add byte ptr [esp],6; retn` 的栈平衡花），真正的逻辑藏在 TLS 回调里：回调在 main 之前用固定置换公式重排 64 字节 Base64 码表，并带 `IsDebuggerPresent` 反调试；编码函数使用重排后的码表、并在末尾把每个输出字节异或 `0x18`。逆向时先剥花、绕过反调试，在码表重排完成后断点 dump 64 字节表，再对密文先异或 `0x18`、按该表做 Base64 解码。

## 原理

- **花指令一：永真跳转落点错位**：`jz loc_XXXX+1; jnz loc_XXXX+1` 两条跳转都指向目标指令的第二个字节（+1），后面字节被解释成 `mov eax, ebp` 等看似正常的指令，导致反汇编错乱；IDA 中在目标处按 `U` 取消定义、把首个字节 `0x89` 改成 `0x90`（NOP），再按 `C` 重新分析即可恢复。
- **花指令二：call $+5 栈平衡**：`call $+5; add byte ptr [esp], 6; retn` 用 call 压入的返回地址加 6 作为真实跳转目标，绕过静态控制流并破坏栈帧分析（区域里还会点缀 `push ebp` 等假指令）。把从 `call` 到 `retn` 的整段 NOP 后，在函数头按 `P` 重新定义函数。花指令不会影响真实执行逻辑，只是让反编译视图不可信。
- **TLS 回调先于 main**：PE 的 TLS callback 在入口点之前执行，适合藏初始化与反调试。回调内同样有花，剥掉后可见两段关键逻辑：
  1. **码表重排**：`while (i < 64) { j = ((i >> 2) + 5 * i) % 64; if (i != j) swap(base64[i], base64[j]); ++i; }`——对 `.data` 中的 64 字节 Base64 表做固定双射置换。不要假设初始表就是标准 alphabet（样本静态表本身可能已被换过），应以运行时最终表为准。
  2. **反调试**：`IsDebuggerPresent()` 为真时弹窗（如 "hi~y"）并 `exit(1)`。动调时把断点下在 TLS 回调入口，修改 ZF 寄存器，或把校验后的 `jz`/`jnz` 对调，让分支跳过退出逻辑。
- **编码函数**：反编译可见 `sub_411D60` 按 `base64[]` 表做 Base64 编码，循环末尾还有一个 `for (i = 0; i < len; ++i) out[i] ^= 0x18`，即密文 = 换表 Base64(明文) 逐字节异或 `0x18`。main 对长度 0x38 的密文做 `memcmp`。
- **解密顺序**：先异或 `0x18`（自逆），再用重排后的码表做 Base64 解码。码表可在回调完成重排后设断点直接 dump；也可用同一置换公式对已知初始表离线计算。
- **容易出错的地方**：① 从 IDA 复制密文字符串时转义字符被双重转义（`\\` 应为 `\`），直接使用会解码失败；② 忘记先异或再解码（顺序反了会解出乱码）；③ 用标准 alphabet 解码换表 Base64 必然失败；④ 调试时未绕过 `IsDebuggerPresent`，程序在 TLS 阶段就退出。

## 触发条件

- 样本为 PE，入口点附近函数反编译异常（跳转落点错位、调用栈分析失败），存在 TLS 目录/回调。
- `.data` 中存在 64 字节字符表，TLS 回调里有交换/置换该表的循环。
- 编码函数末尾对输出逐字节异或常量，main 用定长 `memcmp` 比较密文。
- 反调试仅使用 `IsDebuggerPresent` 等用户态 API（可通过改 ZF/跳转绕过）。

## 利用步骤

1. 定位并修复两类花：`jz/jnz loc+1` 处按 `U`→NOP 首字节→`C`；`call $+5 ... retn` 整段 NOP 后在函数头按 `P`。
2. 查看 PE TLS 目录找到回调，断点下在回调入口；执行到 `IsDebuggerPresent` 校验处，改 ZF 或对调 `jz/jnz` 绕过退出。
3. 在码表重排循环结束后下断点，dump 64 字节 `base64[]` 表；同时从 main 的 `memcmp` 处提取长度 0x38 的密文（注意转义字符还原）。
4. 写脚本/用 CyberChef：密文逐字节异或 `0x18`，再把自定义 alphabet 映射回标准 Base64 表进行解码。
5. 用样本自身的成功分支复核（输入解出的 flag 应走到正确提示）。

## PoC

```python
import base64

# 1) 运行中 dump 的 64 字节码表（示例按样本置换公式）+ 密文（从 main 的 qmemcpy 提取，注意 \\ 还原为 \）
custom = "<dump 出的 64 字节表>"
cipher = rb"<main 中长度 0x38 的密文字符串>"

# 2) 反向映射：自定义表 -> 标准表
std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
data = bytes(c ^ 0x18 for c in cipher)          # 先异或 0x18
b64 = data.decode("latin1").translate(str.maketrans(custom, std))
print(base64.b64decode(b64))
```

```text
CyberChef 等价配方：XOR (key=18, HEX) -> From Base64 (Alphabet = 运行中 dump 的码表)
```

码表初始值若为标准 alphabet，也可离线按公式复现重排结果：

```python
def shuffle(table, n=64):
    a = list(table)
    for i in range(n):
        j = ((i >> 2) + 5 * i) % n
        if i != j:
            a[i], a[j] = a[j], a[i]
    return "".join(a)
```

## 变体与关联

- 花指令变体：`jmp db`、`call $+5 改返回地址`、`push/pop` 抵消式等，见 [[ctf-reverse-cccha-flower-patch-chacha20]]、[[ctf-reverse-wordy-jmp-db-patch-putchar-extract]]。
- TLS 回调变体：TLS 里做 SMC 解密、旋转码表、位重排，见 [[ctf-reverse-tls-smc-rotating-base64-bit-permutation]]、[[ctf-reverse-tls-callback-pre-main-key-data-transform]]；本卡是"固定置换公式重排码表 + 输出异或常量"的组合。
- 换表 Base64 变体：自定义 alphabet、索引变换、输出异或/加减，见 [[ctf-reverse-base64-custom-table-then-repeating-xor]]、[[ctf-reverse-base64-table-index-mutation]]。
- 反调试变体：`IsDebuggerPresent` 可用改 ZF、对调 `jz/jnz`、NOP 退出分支或 hook API 绕过；更强反调试需处理 PEB/`CheckRemoteDebuggerPresent` 等。
- 边界：码表若在编码过程中按位置变化（轮换表）或编码含位置相关变换，单张固定表不成立，需按位置还原多张表。

## 检测与防御

- 检测（分析视角）：入口点前存在 TLS 回调、`.data` 有 64 字节字符表、回调中含交换循环与反调试 API，优先怀疑"TLS 改码表"。
- 防御（实现视角）：不要用"换表 Base64 + 异或常量"作为校验；至少使用带密钥的 MAC/签名，并让码表依赖运行时密钥。
- 安全注意：分析带反调试的样本时，在隔离环境调试，避免样本检测到调试器后执行破坏性逻辑。
