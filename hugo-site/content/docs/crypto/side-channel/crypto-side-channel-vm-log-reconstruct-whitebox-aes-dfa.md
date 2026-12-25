---
id: crypto-side-channel-vm-log-reconstruct-whitebox-aes-dfa
title: VM/白盒 AES 逆向：条件断点记录 VM 写字节/写双字日志识别 ShiftRows 与 9 轮 T 表结构，按 IDA 表数据在 Python 复现并注入第 8 轮故障做 DFA 恢复主密钥
type: scenario
domain: crypto
path: crypto/side-channel
technique: vm-log-whitebox-aes-reconstruct-py-dfa
tags:
- crypto
- aes
- whitebox
- dfa
- fault-injection
- reverse
- vm
- table-lookup
- phoenixaes
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1131
  verified_at: '2026-12-13T07:53:28+08:00'
  notes: 已对照原文全文与23张图片核对：img20 x64dbg条件断点README/写字节/写双字日志、img21写字节新值序列00 05 0A 0F...即ShiftRows、img22写双字日志计数1 of 72(共72=9轮x4列x2)、img23末轮SubBytes与tracefile首行f9f5e4a2...一致；已修正卡片将72误写为每轮、移位示例序列漏05两处事实错误，并删除正文CTF字样；IDA表偏移0x140011000/0x140013000+0x1000*round与原文还原脚本一致；标题/别名/正文无比赛名
url: /docs/crypto/side-channel/crypto-side-channel-vm-log-reconstruct-whitebox-aes-dfa/
draft: false
kb_aliases:
- 白盒 AES VM 逆向
- 写字节日志识别 ShiftRows
- 72 次查表识别轮结构
- T 表 XOR 白盒
- phoenixAES tracefile
- aes_keyschedule 逆扩展
- 差分故障分析
---

## 一句话结论

当白盒 AES 被藏在"字节码→x64 "的 VM 里时，不必静态还原全部虚拟机：在 VM 读写状态内存的指令处下条件断点，把"写字节"日志的索引-值映射直接读成 ShiftRows、把"写双字"日志中 72（=9×4×2，每轮 4 列 × 2 次表读、共 9 轮）次查表确认 9 轮 T 表结构、并注意末轮只有一次不一样的 SubBytes（无列混淆）；随后按 IDA 中的表数据在 Python 里复现该白盒 AES，在第 8 轮注入单字节故障生成 16 组故障密文，用 phoenixAES 做差分故障分析恢复末轮密钥，`aes_keyschedule` 逆扩展得到主密钥后解密目标密文。

## 原理

- **白盒 AES 的识别**：标准 AES 的字节替换、行移位、列混淆、轮密钥加被折进查表后，仍保留"9 个含列混淆轮 + 1 个末轮"的结构；末轮没有列混淆，因此故障注入在倒数第二轮之后会经末轮扩散为密文中固定的 4 字节差异，这是 DFA 的数学前提。
- **VM 日志指纹**：VM JIT 执行时，状态缓冲区按"逐字节写"和"逐 4 字节写"两类指令更新。逐字节写日志（地址、旧值、新值）在开头呈现固定置换，例如写字节的新值序列为 `00 05 0A 0F 04 09 0E 03 08 0D 02 07 0C 01 06 0B`（即 ShiftRows 的行移位模式）；逐 4 字节写日志整段共 72 次查表（9 轮 × 4 列 × 2 次表读，每轮 8 次），可以把"含列混淆的轮数 = 9"和"按列分组"直接数出来；全部 9 轮结束后出现与前面形态不同的逐字节 SubBytes，说明这是末轮（无列混淆）。
- **表结构与复现**：结合 IDA 在固定偏移处读表（本例 SubBytes 表位于 `0x140011000 + 0x100*i + byte`，T 表位宽 0x400/列、轮基址间隔 0x1000，即 `dword[0x140013000 + 0x1000*round + 0x400*col + byte*4]`），把"shift_rows → 9 轮 T 表异或 → 末轮 SubBytes/AddRoundKey"的查表序列用 Python 复现，即可在不运行原 VM 的情况下得到任意输入与中间状态，包括人为篡改后的状态。
- **故障注入与 DFA**：复现代码中在倒数第二轮（含列混淆的最后一次迭代，本例 `i==7`）对状态某一字节清零/改值，依次对 16 个位置各注入一次，收集 1 个正常密文 + 16 个故障密文写入 phoenixAES tracefile；phoenixAES 按 R9 故障模型恢复最后一轮轮密钥。
- **主密钥恢复**：AES 密钥扩展可逆，`aes_keyschedule <K10> 10` 输出 K00..K10，K00 即主密钥；再用 AES-ECB/NoPadding 解密目标密文。
- **为什么成立**：白盒只是把密钥折进表，不改变 AES 的代数结构；DFA 只依赖最后一轮前的故障扩散模式。VM/JIT 只增加识别成本——用内存访问日志做结构指纹，比逐条逆向虚拟机指令便宜得多。
- **版本**：原文未标注版本，按 x64 VM/IDA 偏移与 phoenixAES 流程通用；不同实现的表基址、轮数分组和故障注入点需按日志重新定位。

## 触发条件

- 目标是 VM 保护的白盒 AES（字节码解释或 JIT 到 x64），保留 10 轮 AES 结构，未叠加输入/输出非线性编码（若有固定异或掩码需先剥除）。
- 能动态调试（x64dbg/IDA），可在 VM 的"写字节/写双字"内存访问指令处下条件断点并记录日志。
- 能从二进制/IDA 中按日志指示的偏移 dump 出 SubBytes/T 表数据。
- 能复现加密过程并任意注入单字节故障；可获得同一明文的正常密文与 16 组不同位置的故障密文。
- 有 phoenixAES 与 Stark 的 `aes_keyschedule`（或等价逆密钥扩展）。

## 利用步骤

1. **打日志**：在 VM 架构读取状态数据的位置下条件断点，分别记录写字节（地址/旧值/新值）与写双字日志（值、地址、轮/列上下文）。
2. **识别 ShiftRows**：看写字节日志开头的索引→值置换，与标准 ShiftRows 移位模式对照。
3. **数轮结构**：写双字日志共 72 次查表（9×4×2，每轮 8 次），确认 9 个含列混淆轮；末尾出现形态不同的逐字节 SubBytes，确认末轮无列混淆。
4. **定位表**：按日志中的地址基址在 IDA 中 dump SubBytes 与 T 表（每列 0x400 字节、每轮 0x1000 间隔等规律由日志确认）。
5. **Python 复现**：实现 `shift_rows`、9 轮 T 表异或、末轮 SubBytes 的查表序列，先生成正常密文与程序输出对齐验证。
6. **注入故障**：在倒数第二轮（本例循环 `i==7`）对 16 个位置分别改一个字节，生成 17 组密文写入 tracefile（每行 16 字节十六进制）。
7. **DFA 恢复密钥**：`phoenixAES.crack_file('tracefile')` 得到末轮密钥；`aes_keyschedule <K10> 10` 逆扩展得 K00 主密钥。
8. **解密**：`AES.new(K00, AES.MODE_ECB).decrypt(目标密文)` 得到明文。

## PoC

```python
# 1) 白盒复现骨架（表数据由 IDA 按日志地址 dump 后替换为数组/文件读取）
def shift_rows(s):
    perm = [0x00,0x05,0x0A,0x0F,0x04,0x09,0x0E,0x03,
            0x08,0x0D,0x02,0x07,0x0C,0x01,0x06,0x0B]
    t = list(s)
    for i in range(16): s[i] = t[perm[i]]

def sub_bytes(s):            # 0x140011000 + 0x100*i + byte
    for i in range(16): s[i] = SUB_BYTES[i][s[i]]

def encrypt_whitebox(s, fault=None):
    shift_rows(s)
    for r in range(9):       # 9 个含列混淆轮
        for c in range(4):
            a = T0[0x400*0 + s[4*c+0]*4]; b = T0[0x400*1 + s[4*c+1]*4]
            c_ = T0[0x400*2 + s[4*c+2]*4]; d = T0[0x400*3 + s[4*c+3]*4]
            s[4*c:4*c+4] = xor_bytes(a, b, c_, d)
        shift_rows(s)
        if r == 7 and fault is not None:   # 第 8 轮注入单字节故障
            s[fault] = 0
    sub_bytes(s)              # 末轮无列混淆，最后按轮密钥异或（表已融合）
    return s

# 2) bug 注入采集：1 个正常 + 16 组故障密文写入 tracefile
lines = []
lines.append(bytes(encrypt_whitebox(list(plain))).hex())
for pos in range(16):
    lines.append(bytes(encrypt_whitebox(list(plain), fault=pos)).hex())
open('tracefile','w').write("\n".join(lines))

# 3) DFA 与主密钥
import phoenixAES
phoenixAES.crack_file('tracefile')          # 输出末轮密钥
# shell: ./aes_keyschedule <末轮密钥> 10     # K00 即主密钥
from Crypto.Cipher import AES
pt = AES.new(K00, AES.MODE_ECB).decrypt(target_ciphertext)
print(pt)
```

说明：`SUB_BYTES`/`T0` 等表来自目标二进制（原文用 IDA 按地址读取），正常密文需先与程序输出对齐再注入故障；原文 phoenixAES 实际输出末轮密钥、`aes_keyschedule` 得到 K00 主密钥后用 AES-ECB 解密，卡片未复跑。

## 变体与关联

- **同大链的其它取故障路径**：`[[crypto-side-channel-whitebox-aes-dfa-round8-fault]]`（动态调试在第 8 轮列混淆后直接注入）、`[[crypto-side-channel-whitebox-aes-dfa-python-table-replay]]`（按查表源码在 Python 复现，无需调试器）、`[[crypto-side-channel-whitebox-aes-table-fingerprint-frida-dfa]]`（按表尺寸指纹识别 + Frida 自动采样）。本卡的特点是"白盒藏在 VM/JIT 里，用内存访问日志做结构指纹、从 IDA dump 表后复现"。
- **识别变体**：白盒可能调换 ShiftRows/SubBytes 顺序、把 AddRoundKey 折进首/末表、输出叠加固定字节异或掩码；掩码需先剥除，否则 DFA 无解。
- **故障模型变体**：注入点在第 8 轮（末轮前一轮）对应 phoenixAES 的 R9 模型；注入在第 9 轮则是另一套模型；注入方式可为改内存（Frida/调试器）或复现代码里改状态。
- **关联**：`[[crypto-side-channel-aes-cpa-hamming-weight]]`（CPA 侧信道）、`[[crypto-implementation-single-round-spn-chosen-plaintext-key-recovery]]`（结构化 SPN 分析）。

## 检测与防御

- **白盒设计**：加入外部输入/输出编码（非线性双射）并在样板间混入随机化，可让 DFA 需要先还原编码；但增加实现复杂度且无法对抗所有差分故障模型。
- **反调试**：检测调试器/硬件断点、校验自身代码与内存状态能提高动态日志采集成本；VM 指令加多态混淆可增加结构识别难度。
- **检测信号**：进程在轮函数/查表区间被频繁断点或内存写；同一明文附近出现 16 组"仅 4 字节不同"的密文样本；phoenixAES 类工具的特征 tracefile 行为属离线分析，不在目标侧。
- **安全注意**：本手法面向授权测试与赛题复现；对真实设备做故障注入属于硬件攻击范畴，需物理访问与专门设备。
