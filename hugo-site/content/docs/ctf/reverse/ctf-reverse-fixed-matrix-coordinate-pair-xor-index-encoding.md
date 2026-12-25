---
id: ctf-reverse-fixed-matrix-coordinate-pair-xor-index-encoding
title: 5×5 步长 6 固定矩阵把字符编码为「行+65、列+49」双字符，再按位异或 n%4：逆异或后查矩阵还原 14 字节输入
type: scenario
domain: ctf
path: ctf/reverse
technique: fixed-matrix-coordinate-pair-xor-index-encoding
tags:
- ctf
- reverse
- matrix
- encoding
- xor
- lookup-table
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:30+08:00'
  notes: 已对照原文全文核对：strlen==14、matrix[m+6*l] 查找、输出 l+65 与 m+49 双字符、s2[n]=n%4^s1[n] 后与常量 s3 比较、t1 5x6 矩阵（A-Z 去 J 行尾 0）与解密脚本均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核候选 verdict=new 非同链。
url: /docs/ctf/reverse/ctf-reverse-fixed-matrix-coordinate-pair-xor-index-encoding/
draft: false
kb_aliases:
- 矩阵坐标双字符编码
- 行加 65 列加 49
- 5x6 矩阵 stride 6
- n%4 异或校验
- 固定矩阵字符编码逆推
---

## 一句话结论

输入长度固定为 14；程序用固定 5×5 字母矩阵（25 个字母、按 stride 6 存储于 30 字节数组，每行第 6 字节为 0）为每个输入字符查找坐标 (l, m)，并输出两字符 `l+65`（'A'+行号）与 `m+49`（'1'+列号）得到 28 字符中间串；随后对中间串每位做 `s2[n] = n % 4 ^ s1[n]` 后与常量串比较。逆向只需先把常量串逐位异或回 `n % 4`，再按 `t1[m + 6*l]` 查矩阵还原 14 字符输入。

## 原理

- **矩阵布局**：`matrix[m + 6*l]`（l 为行 0..4，m 为列 0..4）说明每行占 6 字节、只用前 5 个；样本矩阵 `t1 = [A B C D E 00, F G H I K 00, L M N O P 00, Q R S T U 00, V W X Y Z 00]`，即 A–Z 去掉 J，行尾补 0。
- **坐标编码**：对输入每个字符 s[k]，遍历 l,m 找 `matrix[m + 6*l] == s[k]`，找到后依次写入 `s1[v16] = l + 65`、`s1[v16+1] = m + 49`。因为 l、m 范围 0..4，所以结果是可打印字符 'A'..'E' 与 '1'..'5'，每个输入字符展开成 2 字节。
- **位置异或**：`for n in range(len(s1)): s2[n] = n % 4 ^ s1[n]`，n%4 只影响低 2 位；随后 `strcmp(s3, s2)`，s3 为 28 字符常量（如 `B0C2A2C6A3A7C5@6B5F0A4G2B5A2`）。
- **可逆性**：异或是自反的（再异或一次同一 `n % 4` 即还原 s1）；坐标 (l, m) 通过 `t1[m + 6*l]` 单射回原字符，因此整个变换无损可逆。
- 若输入含矩阵外字符（如 J），查找循环不会写入对应 s1 位置，长度不匹配将导致比较失败——这也侧面约束输入字符集。

## 触发条件

- 输入长度固定（本题 14），编译器伪代码中出现“固定常量表查找 + 写入两个派生字符”的循环。
- 中间串随后经过与位置相关的小范围异或（如 `i % k`）再与常量比较。
- 可从反汇编/数据段取出完整矩阵表与比较常量。

## 利用步骤

1. 反汇编确认输入长度检查（14）与矩阵查找循环，记下 `matrix[m + 6*l]` 的步长 6 及完整 t1 数组。
2. 找出位置异或公式（`s2[n] = n % 4 ^ s1[n]`）与最终比较常量串 s3。
3. 先把 s3 每个字符异或 `n % 4` 还原 s1（长度应为 28）。
4. 每两位一组：`l = s1[2i] - 65`、`m = s1[2i+1] - 49`，取 `t1[m + 6*l]` 拼出 14 字节输入。
5. 提交验证；若某对坐标越界，说明异或位宽/取模或常量取反有误。

## PoC

```python
t1 = [0x41, 0x42, 0x43, 0x44, 0x45, 0x00, 0x46, 0x47, 0x48, 0x49, 0x4B, 0x00,
      0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x00, 0x51, 0x52, 0x53, 0x54, 0x55, 0x00,
      0x56, 0x57, 0x58, 0x59, 0x5A, 0x00]
s3 = 'B0C2A2C6A3A7C5@6B5F0A4G2B5A2'
s1 = [ord(c) ^ (i % 4) for i, c in enumerate(s3)]
pswd = ''.join(chr(t1[(s1[2*i+1] - 49) + 6 * (s1[2*i] - 65)]) for i in range(len(s1) // 2))
print(pswd)
```

## 变体与关联

- 变体：若矩阵是 5×5 紧凑数组（stride 5）或无 padding，公式改为 `t1[m + 5*l]`；若坐标写成 `+48`（'0'..'4'）或 `+97`（'a'..'e'），按实际常量调整。
- 变体：位置异或可能换成 `n % k` 加法或轮换；先用已知明文前缀（如 `flag{`）验证方向。
- 关联：[[ctf-reverse-base64-table-index-mutation]]（查表索引类编码逆推）。
- 关联：[[ctf-reverse-identity-mix-layer-adjacent-difference-inverse]]（位置相关逐字节变换逆推）。
- 边界：若坐标映射有碰撞或矩阵含重复字符，需要按顺序/字符集约束消歧。

## 检测与防御

- 对分析方：抓“固定表查找→写两字节偏移字符→按位置异或→strcmp”的结构，从最终常量逆推。
- 对防护方（出题/反分析）：把查表与编码拆到多轮、或把常量表运行时初始化，能提高静态还原成本。
- 检测特征：数据段出现 25 个连续字母（含跳字母）且行间有 0 填充；比较前出现 `i % 4` 之类的位置异或。
