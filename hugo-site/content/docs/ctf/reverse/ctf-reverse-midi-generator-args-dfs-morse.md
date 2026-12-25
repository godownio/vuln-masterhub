---
id: ctf-reverse-midi-generator-args-dfs-morse
title: MIDI 生成器参数反推：用静态查找表 DFS 匹配输出音符序列，再按 -j/-m/-r 摩斯解码拿 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: midi-generator-args-dfs-morse
tags:
- ctf
- reverse
- midi
- state-machine
- dfs
- morse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1029
  verified_at: '2026-12-10T06:25:55+08:00'
  notes: 已对照原文与图01-05核对：main仅接受-m/-j/-r、从argv[2]起处理、v4游标取v14[v4%22]/v13[v4%10]、-r写v14[0]并置v4=1，与反编译一致；22字节MIDI头+每参数4字节+4字节尾部与图01-02的hex一致；DFS恢复参数后重生成文件MD5一致(图04)，-j/-m/-r→点/划/空格摩斯解出flag(图05，首字母I按语义修正为S)；原文DFS脚本-j分支误写v13[v4%22]，卡内PoC按反编译修正为v13[v4%10]；CTF题无受影响版本，PoC未在仓库执行。
url: /docs/ctf/reverse/ctf-reverse-midi-generator-args-dfs-morse/
draft: false
kb_aliases:
- Midi Melody 逆向
- 生成器输入参数反推
- DFS 匹配 4 字节音符表
- -j -m -r 摩斯
- 从生成物恢复 flag 参数
---

## 一句话结论

当 MIDI 生成器把命令行参数序列（`-m`/`-j`/`-r` 等）按静态查找表映射为 4 字节音符写入文件时，可解析生成的 MIDI 数据区，用 DFS 逐个参数尝试 `-m`/`-j`/`-r` 并比对对应 4 字节音符（`-r` 会重置索引并写固定值），恢复出题人输入的完整参数序列；该序列再按 `-j`=点、`-m`=划、`-r`=空格映射为摩斯码，即可解出 flag。

## 原理

- 生成器逻辑（原文 main）：接受的参数只有 `-m`（Mario）、`-j`（Jurassic Park）、`-r`（reset），从 `argv[2]` 开始处理；维护游标 `v4`：
  - `-m`：取 `v14[v4 % 22]` 作为 4 字节音符，`v4++`；
  - `-j`：取 `v13[v4 % 10]`，`v4++`；
  - `-r`：写固定 `v14[0]`，并把 `v4` 重置为 1。
- 生成文件结构：先写 22 字节 MIDI 头（`ptr`/`v17` 拼出的 `MThd` 等）+ 每参数 4 字节数据 + 4 字节尾部；因此数据区可按 4 字节切片。
- 因为每个参数产生的 4 字节完全由静态表与游标决定，恢复输入等价于在状态机上做路径搜索：DFS 每步尝试 `-m`/`-j`/`-r`，用对应表值扩展已生成序列，只要与目标数据的前缀一致就继续；剪枝后很快收敛到唯一序列。
- 得到的参数序列本身承载信息：`-j` 对应短（`.`）、`-m` 对应长（`-`）、`-r` 对应空格，转换后得到摩斯串（如 `.. .-- .- -- .--. -.-. - ..-. ...`），按单词/字母解码；原文首个字母解出 I/S 歧义，按 flag 语义修正为 `M1D1-WASNT-THAT-H@RD`。

## 触发条件

- 题目给出生成物（MIDI/WAV/文本等）与生成器二进制，flag 或关键信息来自"生成器的输入参数"而非直接输出。
- 参数表是静态常量（查找表/状态机），每个参数对应固定输出片段，游标推进规则可逆。
- 生成文件格式可识别（头部/尾部固定，数据区可按固定宽度切片）。

## 利用步骤

1. 逆向 main：确认参数集合与每个参数写出的 4 字节表值、游标规则（含 reset 语义）。
2. 解析生成文件：跳过固定头（如 22 字节）与尾部（如 4 字节），按 4 字节切片得到目标序列。
3. 写 DFS：每步尝试 `-m`/`-j`/`-r`，生成 4 字节片段并与目标对应位置比对，不一致即回溯；命中全长即得到参数序列。
4. 用恢复出的参数重新运行生成器，确认输出与题目文件逐字节/哈希一致。
5. 将 `-j/-m/-r` 映射为 `.`/`-`/空格，按摩斯解码得到 flag。

## PoC

```python
import struct

v13 = [0x604A9000, 0x60489054, 0x604A9054, 0x6045907F, 0x6043907F,
       0x604A9000, 0x60489054, 0x604A9054, 0x6045907F, 0x6043907F]
v14 = [0x60409000, 0x6040905A, 0x60408010, 0x6040905A, 0x603C907A, 0x6040905A,
       0x6043907A, 0x6043807A, 0x6037907A, 0x6043807A, 0x6048907A, 0x6043805A,
       0x6037907A, 0x6043805A, 0x6034907A, 0x6043805A, 0x6039907A, 0x603B907A,
       0x603A907A, 0x6039904A, 0x6043805A, 0x7BB07A]

with open("audio.midi", "rb") as f:
    data = f.read()[22:-4]                        # 跳过 MIDI 头与尾部
data = [struct.unpack("<I", data[i:i+4])[0] for i in range(0, len(data), 4)]

def dfs(params, seq, v4):
    if seq == data:
        print(" ".join(params)); exit(0)
    if seq != data[:len(seq)]:
        return
    for p in ("-m", "-j", "-r"):
        if p == "-m":
            dfs(params + [p], seq + [v14[v4 % 22]], v4 + 1)
        elif p == "-j":
            dfs(params + [p], seq + [v13[v4 % 10]], v4 + 1)
        else:
            dfs(params + [p], seq + [v14[0]], 1)   # reset：写 v14[0] 且游标归 1

dfs([], [], 0)
```

```python
# 得到参数序列后转摩斯（j=点, m=划, r=空格）
seq = "-j -j -r -j -m -m -r -j -m -r ..."          # 省略
print(seq.replace("-j", ".").replace("-m", "-").replace(" -r ", " ").replace("-r", " "))
```

说明：原文用该 DFS 恢复参数并重新生成 MIDI，哈希与题目文件一致；随后摩斯解码得到 flag。PoC 未在本仓库环境执行，`v13/v14` 表值来自原文二进制。

## 变体与关联

- 搜索策略变体：表值有重复时可出现多解，需要结合 MIDI 哈希/语义（摩斯/flag 格式）消歧（原文 I/S 歧义即此类）。
- 生成器变体：同类思路适用于任意"短字母表参数 → 固定查表输出"的生成器（文本/图像/音频），本质是带剪枝的状态机逆推。
- 题源说明：原文同时提醒，IDA 动态调试带参数程序时要在 Debugger 选项里填写 parameters；先输入少量参数观察生成文件，是确定程序行为的最快方式。
- 关联：[[ctf-reverse-obfuscated-state-machine-per-round-byte-enumeration]]（状态机逐字节枚举还原目标字节表）、[[ctf-reverse-euler-path-dfs-graph-constraints]]（DFS/图搜索还原序列）。

## 检测与防御

- 本题为逆向题型，不涉及目标系统漏洞。出题/防护视角：如果生成器是确定性的且输入空间小，生成物会泄露输入（"生成即泄密"）；需要保密时应使用单向/带密钥的变换，而不是仅靠参数编码。
- 分析侧要点：先少量输入做差分观察、确认头部/尾部与数据切片宽度，再写 DFS。
