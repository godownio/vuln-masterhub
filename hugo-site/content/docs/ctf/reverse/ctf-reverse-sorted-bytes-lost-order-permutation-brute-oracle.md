---
id: ctf-reverse-sorted-bytes-lost-order-permutation-brute-oracle
title: 输入字节与常量分别排序后再比对：排序抹掉顺序导致任意排列都过校验，7 字节全排列 + 程序输出格式作 oracle 还原原序
type: scenario
domain: ctf
path: ctf/reverse
technique: sorted-bytes-lost-order-permutation-brute-oracle
tags:
- ctf
- reverse
- brute-force
- permutation
- sorting
- oracle
- vector
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:36+08:00'
  notes: 已对照原文全文核对：sub_F37 对两个 vector 排序后比较、堆 dump 候选字节 0C/0D/AD/BE/DE/ED/EF、7! 全排列 itertools 爆破并以输出作 oracle 均与原文一致（原文特定 flag 前缀已改写为通用 flag 前缀）；无比赛名/题目名/来源 URL；无版本信息；dedup 复核仅 related 候选非同链。
url: /docs/ctf/reverse/ctf-reverse-sorted-bytes-lost-order-permutation-brute-oracle/
draft: false
kb_aliases:
- 排序后比较丢顺序
- 7! 全排列爆破
- vector sort 校验
- 字节多重集合校验
- flag 输出作 oracle
---

## 一句话结论

程序把输入的 64 位十六进制数拆成字节放入 vector，同时把 7 个常量字节放入另一个 vector，用排序函数（样本 `sub_F37`）把两个 vector 分别排序后再比较——排序抹掉了元素顺序，因此候选字节的任意排列都能通过 check；但后续 flag 输出依赖原始顺序（直接输入排序后的值虽提示通过、输出却是乱码），于是对 7 个候选字节做 7! = 5040 次全排列逐个喂给程序，以输出是否为正确 flag 格式作 oracle，即可还原唯一正确顺序。

## 原理

- **排序后比较只验证多重集合**：若比较发生在 `sort(a)` 与 `sort(b)` 之后，程序只能确认两边元素相同，不能确认顺序；这解释了“显示通过了 check 但输出的 flag 不对”。
- **输出仍依赖原序**：通过 check 后的 flag 生成/解密使用未排序的原始输入 vector（如逐字节解密），所以错误排列会产出乱码，只有正确排列能得到可读 flag。
- **可枚举性**：候选元素只有 7 个 → 7! = 5040 次尝试，每次启动子进程开销可接受；若用同一进程内多次调用或复用快照会更快。
- **oracle 选择**：程序在通过 check 后打印 flag，可以用格式前缀（如 `flag{`）、全可打印、或长度一致来判断；样本中直接以正确 flag 前缀过滤一次命中。
- **动态定位排序点**：在 `sub_F37`（排序/比较函数）处观察两个 vector 排好序后的堆内容即可拿到候选字节集合（样本堆 dump 为 0x0c、0x0d、0xad、0xbe、0xde、0xed、0xef）。

## 触发条件

- 程序对输入和常量分别做排序（`std::sort`/`qsort`/手写排序）后再比较，比较前顺序信息丢失。
- 比较通过后仍有依赖输入顺序的输出/解密逻辑（否则任意排列都有效，无需还原）。
- 候选元素个数少（一般 ≤ 10），可全排列枚举；有可判断的输出格式或性质作为 oracle。
- 输入格式可构造（如每字节两位十六进制拼接，需要按程序的 hex 解析格式输出）。

## 利用步骤

1. 动态调试在比较/排序函数（样本 `sub_F37`）处观察，确认两个 vector 被排序后逐元素比较。
2. 从堆 dump / 常量区恢复候选字节多重集合（样本 7 个字节）。
3. 按程序输入格式把排列拼成 hex 串（注意一位数需补 0，以及大小写解析习惯）。
4. 用 `itertools.permutations` 枚举全部排列，逐个启动进程输入并读取输出。
5. 用输出匹配 flag 格式（前缀 `flag`/`flag{` 等）或其他可读性判据筛选，命中即原序；退出。
6. 若排列数更大，可先利用已知前缀约束、内存快照/进程复用，或观察是否可从错误输出获得顺序线索来剪枝。

## PoC

```python
from itertools import permutations
from pwn import process, context

context.log_level = 'error'
cand = [0xad, 0xef, 0xbe, 0xde, 0x0c, 0xed, 0x0d]   # 从排序前常量/堆 dump 恢复的 7 个候选字节

for perm in permutations(cand):
    payload = ''.join(f'{b:02x}' for b in perm).encode()
    p = process('./bin')
    p.recv()
    p.sendline(payload)
    p.recvuntil(b'FLAG:')
    out = p.recv()
    if out.startswith(b'flag'):       # 用正确 flag 格式做 oracle（按实际前缀调整）
        print(out)
        break
    p.close()
```

## 变体与关联

- 变体：候选元素不是单字节而是 dword（排序 `int` vector）时，按程序要求的 16/64 位十六进制宽度拼接排列。
- 变体：若程序一次比较多个独立排序组，各组可分别枚举再组合。
- 变体：若无法以输出判断，可用“输入错误时提前退出/正确时继续执行”的退出码或运行时差异作 oracle（配合 profiling）。
- 关联：[[ctf-reverse-output-prefix-oracle-byte-brute]]（用输出回显当 oracle 的逐字节爆破）。
- 关联：[[ctf-reverse-md5-prefix-crack-byte-permute-xor-dfs]]（排列 + 哈希过滤的爆破思路）。
- 关联：[[ctf-reverse-xorshift-fisher-yates-inverse-permutation-38byte-transform]]（置换变换的逆向还原）。
- 边界：排序比较通过后若输出与顺序无关（如只打印固定消息），则全排列无意义；需要找其他顺序相关点。

## 检测与防御

- 对分析方：看到比较前调用 sort/qsort/自定义排序，先判断“排序后比较”是否丢信息，再看后续逻辑是否依赖原序；依赖则用排列爆破。
- 对防护方（反分析）：不要在排序后比较中输入可控顺序；若要校验多重集合又需顺序相关输出，应把顺序纳入校验（如排序前先做带位置密钥的变换），避免可枚举 oracle。
- 检测特征：样本在比较前调用排序且两个待比较 vector 长度相同；通过校验后仍用原输入计算输出。
