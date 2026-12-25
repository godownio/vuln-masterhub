---
id: ctf-reverse-branch-counter-fingerprint-oracle-char-brute
title: 分支计数表当指纹 oracle：随机差分 payload 区分相邻字符，按签名查表逐位爆破 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: branch-counter-fingerprint-oracle-char-brute
tags:
- ctf
- reverse
- brute-force
- oracle
- side-channel
- branch-counter
- coverage
- black-box
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1343
  verified_at: '2026-12-17T02:54:55+08:00'
  notes: 已对照原文全文核对：程序流程、0x6030B8 分支计数表、tt[38]/39/42 分段（e/f、k/l）、5 字符随机 payload 与 94 组相邻字符区分器、签名查表逐位求解及 PoC 协议（5 字符 s + \n3\n5\n1\n0\n，下标 8 为 flag 下标）均与原文一致；原文未标注受影响版本；标题/别名/正文无赛事名与来源信息。
url: /docs/ctf/reverse/ctf-reverse-branch-counter-fingerprint-oracle-char-brute/
draft: false
kb_aliases:
- 分支计数 oracle
- 分支命中计数表爆破
- 分支覆盖指纹
- 差分 payload 区分字符
- 黑盒分支计数爆破
- 签名查表爆破
---

## 一句话结论

当校验程序不输出常量比较结果、也不逐字节 early-exit，而是在结束时把每个 if/else 分支的进入次数（分支命中计数表）打出来时，这张计数表本身就是指纹 oracle：用随机构造的 payload 搜索出「能区分相邻字符 c 与 c+1」的输入集，预存每个 payload 对应的计数表，再把候选字符的「通过模式」当作签名查表，即可逐位还原 flag，无需理解被校验的算法。

## 原理

- **输出是执行路径的计数向量**：目标程序维护一个按数据大小平衡的树/图结构，插入结点时经过大量 if/else 分支，并在固定数组（案例中为 `0x6030B8` 起的数组）里按分支累加进入次数；程序结束后由一个函数把整张表按 qword 输出（案例约 82 项，脚本每轮读 657 字节）。这张表等价于「本次执行路径的分支命中向量」。
- **只有候选字符影响输出**：插入顺序固定——先按序插入玩家输入的短串 s 的字符，再按玩家给的整数数组 num 依次插入 `flag[num[i]]`。固定 s 与其余输入后，更换 flag 中某一位字符，只有与该字符比较相关的分支计数会变，于是计数表成为该字符的函数：`表 = F(payload, 候选字符)`。
- **单个 payload 只能粗分字符集**：案例中固定 payload 扫 0x20..0x7e，只有三项计数（tt[38]/39/42）随字符变化，且把字符集切成 3 段（分界点约在 e/f 与 k/l）。原因是树按「字符大小」比较走不同的平衡分支，同一个 s 只产生有限个比较基准，只能把字符集分段。
- **换 payload 移动分界点：构造区分相邻字符的测试**。不同 s 插入的结点不同，平衡过程的比较基准不同，分界点随之移动。于是随机生成 5 字符 s，分别以 c 与 c+1 作为待测字符运行，输出不同就保留该 payload 及其 check（字符 c 的计数表）。对 0x20..0x7e 的每对相邻字符各找到 1 个这样的 payload，得到约 94 组「(payload, check)」区分器族：字符 c 使 `F(payload[c], c) == check[c]`，相邻字符不会同时命中。
- **签名查表**：对未知字符枚举候选 ii，用全部 payload 计算同一条件下的命中集合作为签名，并按 ii 预存成签名表；对目标字符用同样办法算签名后查表即可确定字符（整串签名几乎一一对应，偶有 2–3 个碰撞由整串签名消除）。
- **为什么用「相邻对区分」而不是直接比常量**：程序没有常量可比，输出随 payload 变化；只有「相对某个 payload，c 与 c+1 的行为是否不同」是稳定的，把 94 个相邻边界都打上标记，等价于把字符集从若干个粗区间细分成单点。
- **成本**：每个字符位置约 94×2 次进程启动（payload j 与 j+1 各一次），本地秒级跑完，远程也可在数分钟内完成。

## 触发条件

- 程序输入协议允许分别控制「一段明文串 s」与「一个 flag 下标数组 num」，并按固定顺序把二者的字符插入同一数据结构；
- 程序结束时把分支命中计数/覆盖表（或任何与执行路径相关的计数向量，如调用次数、指令数、错误计数）直接返回给玩家，且未哈希/加密；
- 校验不像常规密码题那样存在可对比的常量，算法复杂（类似平衡树/图），不逆向也能做；
- 候选字符集已知（如可打印 ASCII），输出格式已知（可按 qword 等定长解析）。

## 利用步骤

1. 动态跟踪摸清协议：s 的长度范围、n 与 num 数组（对 flag 长度取模、不重复）、插入顺序（先 s 的字符，再 `flag[num[i]]`）、计数表的输出位置与长度。
2. 敏感度实验：固定 s 和一个待测位置，把 flag 该位置依次换成 0x20..0x7e，观察计数表哪些项在变（案例中 tt[38]/39/42），确认输出对候选字符敏感并呈分段变化。
3. 随机搜索区分 payload：对每个相邻字符对 (c, c+1)，随机生成 s（案例取 5 个可打印字符），分别以 c、c+1 作为候选字符运行，输出不同则保存该 payload 与 `check[c]`（字符 c 的输出）。注意 payload 里填入的 flag 下标必须指向候选字符所在位置。
4. 预计算签名表：对每个候选字符 ii，把 flag 设为只含该字符（同位置），用全部 payload 算出「命中条件」的签名串（哪些 payload 的输出与 check 相等/相邻成立），按 ii 存表。
5. 逐位求解：把 payload 中的 flag 下标改为当前待求位置 i，对每对 payload 跑两次，按同一条件生成签名串，在签名表里查对应字符并拼接；重复到整串 flag。
6. 本地用 `process`、远程把地址换成 `remote`，同一套脚本即可复用。

## PoC

```python
from pwn import *
context.log_level = 'error'

def run(payload, flag_bytes):
    open('flag', 'wb').write(flag_bytes)
    p = process('./target'); p.send(payload); out = p.recv(); p.close()
    return out

# Phase 1: 对每个相邻字符对 (c, c+1) 随机找能区分二者的 payload
# payload 示例协议：5 字符 s + "\n3\n5\n1\n0\n"（下标 8 处为待测 flag 下标）
payloads, checks = [], []
for c in range(0x20, 0x7f - 1):
    while True:
        s = bytes(randint(0x20, 0x7e) for _ in range(5))
        payload = s + b'\n3\n5\n1\n0\n'
        if run(payload, b'flag{' + bytes([c]) + b'a' * 20) != \
           run(payload, b'flag{' + bytes([c + 1]) + b'a' * 20):
            payloads.append(payload)
            checks.append(run(payload, b'flag{' + bytes([c]) + b'a' * 20))
            break

# Phase 2: 对未知位置 pos，用相邻 payload 对生成签名串，再查按候选字符预计算的签名表
def signature(flag_bytes, pos):
    hits = []
    for j in range(len(payloads) - 1):
        p1 = payloads[j][:8] + str(pos).encode() + payloads[j][9:]
        p2 = payloads[j + 1][:8] + str(pos).encode() + payloads[j + 1][9:]
        s, r = run(p1, flag_bytes), run(p2, flag_bytes)
        if s != checks[j] and r == checks[j + 1]:
            hits.append(chr(0x21 + j))        # 命中条件成立，记入签名字符集
    return ''.join(hits)

# 预算 sig_table[chr(ii)] = signature(b'flag{' + bytes([ii]), 5)
# 求解: 对真实 flag 的 pos 算 signature(real_flag, pos)，在 sig_table 里反查字符
```

## 变体与关联

- 变体：输出不是分支计数而是函数调用次数/指令数/错误计数时，同一套「差分 payload + 签名查表」思路成立；计数维度多时也可直接用整张向量做「逐位枚举 → 取唯一匹配」。
- 变体：字符集大或单 payload 分段粗糙时，先用固定 payload 粗分（3 段），再用多组随机 payload 的交叉分区逐级细分。
- 关联：[[ctf-reverse-vm-instrumentation-instruction-count-bruteforce]]、[[ctf-reverse-frida-global-error-counter-oracle-paired-sextet-brute]]、[[ctf-reverse-output-prefix-oracle-byte-brute]]、[[ctf-reverse-exit-code-index-oracle-byte-brute]]——都是「把程序可观测的侧信道输出当 oracle，逐位爆破」的同类场景。
- 边界：需要程序主动把计数表返回给玩家；随机搜索依赖「换 payload 必能移动分界点」的假设（案例作者未证明算法原理，属经验方法）；若输出对字符完全不敏感或每次运行带噪声则失效。

## 检测与防御

- 出题侧：不要把分支计数/覆盖数组输出给玩家；若必须输出，先哈希/加噪；或让校验对所有输入走相同控制流（先把输入全部读入再做一次性比较），使计数不泄露「哪个字符走到哪条分支」。
- 分析侧：先跑单字符敏感度扫描（固定 payload 扫字符集）判断输出是否随字符分段；能分段即可尝试随机构造区分 payload。
- 防护思路：一次性常量比较 + 哈希使程序不产生「与输入局部相关」的可观测中间量；加入与输入无关的随机填充分支破坏计数与字符的对应关系。
