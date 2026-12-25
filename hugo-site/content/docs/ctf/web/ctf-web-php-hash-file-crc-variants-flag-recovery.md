---
id: ctf-web-php-hash-file-crc-variants-flag-recovery
title: PHP hash_file 支持多 CRC 变体且错误信息泄露摘要：收集 crc32/crc32b/crc32c 三组校验码对 15 未知字节做 2²⁴ 爆破恢复文件内容
type: scenario
domain: ctf
path: ctf/web
technique: php-hash-file-crc-variants-content-recovery
tags:
- php
- hash-file
- crc32
- oracle
- content-recovery
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:11:11+08:00'
  notes: 已对照原文 Misc/哈基游 核对：?c=int$c&algo=crc32&file=/flag&h=1 错误信息泄露 hash_file 结果、hash_algos 含 crc32/crc32b/crc32c、CRC 线性可逆、flag 未知 15 字节、3 组 CRC 需 2^(3*8) 爆破、gist PoC 链接均与原文一致。
url: /docs/ctf/web/ctf-web-php-hash-file-crc-variants-flag-recovery/
draft: false
kb_aliases:
- 哈基游
- hash_file 错误泄露
- CRC 逆推文件内容
- crc32b crc32c 差异
- PHP 哈希预言机
---

## 一句话结论

PHP 的 `hash_file()` 支持的算法列表里包含 `crc32`/`crc32b`/`crc32c` 等多个 CRC 变体；题目接口把 `hash_file(algo, file)` 的结果经错误信息回显泄露（如 `?c=int$c&algo=crc32&file=/flag&h=1` 的参数触发警告带出哈希）。CRC 不是密码学哈希、对内容线性：收集同一文件在三种 CRC 算法下的校验码后，对 flag 中 15 个未知字节做约 2²⁴ 次枚举（每字节 256 候选 × 三组约束剪枝）即可恢复全文。

## 原理

- **算法面**：`hash_algos()` 含 `crc32`、`crc32b`、`crc32c`（不同多项式/反射），彼此对同一内容的输出不同但都由内容线性决定。
- **预言机**：接口把 `hash_file` 的返回值经错误/警告信息带出（例如类型错误/参数错误分支回显 `$h`），攻击者可为任意已存在文件获取其 CRC。
- **CRC 可逆性**：CRC32 是 GF(2) 上的线性校验，已知前缀（flag 格式头、已知字符）后未知 15 字节只有 2¹²⁰ 种可能，但三组不同的 CRC 提供 3×32 位约束；按字节逐位/逐段扩展并用当前 CRC 状态剪枝，实际约 2²⁴ 次即可完成（文章口径“3 组 CRC 需 2^(3*8) 爆破”）。
- **同类思路**：任意“文件哈希预言机 + 短未知内容”都可用多算法交叉约束恢复；MD5/SHA 则不可行（非线性），CRC 家族是唯一线性可利用集合。

## 触发条件

- Web/PHP 接口允许对任意路径文件调用 `hash_file`（或等价函数），算法参数可控且结果经任何通道（错误页、debug、时序）泄露。
- 目标文件内容大部分已知（flag 头尾格式确定），未知字节数小（如 15）。
- 可多次请求获取不同算法的摘要。

## 利用步骤

1. 探测接口：`?c=int$c&algo=crc32&file=/flag&h=1` 触发错误信息，确认回显 `hash_file` 结果。
2. 分别取 `algo=crc32`、`crc32b`、`crc32c` 三组校验码（必要时再取组合文件如已知前缀拼接对照）。
3. 按 CRC 线性/状态机编写恢复：固定已知前缀，对 15 个未知字节做深度优先枚举，用三组目标 CRC 剪枝（每字节 256 分支 × 逐步校验）。
4. 恢复出完整 flag 内容并验证三组 CRC 全部吻合。

## PoC

```text
GET /?c=int$c&algo=crc32&file=/flag&h=1  -> 错误页泄露 hash_file 结果
GET /?c=int$c&algo=crc32b&file=/flag&h=1
GET /?c=int$c&algo=crc32c&file=/flag&h=1
# 三组 CRC 作为约束：对 15 个未知字节 DFS，逐步用 CRC 状态剪枝
# 参考实现：gist.github.com/marche147/abc48861e1d75cb15553c80bd5a915a8
```

## 变体与关联

- 变体：`crc32`/`crc32b`/`crc32c`/adler32 等线性校验同族；`hash_hmac_file` 用可控 key 时也可构造线性预言机（key 固定）。
- 关联：任意“哈希结果侧信道”（错误回显、布尔回显、时序）与短未知内容的组合。
- 边界：原文为 CTF Web（confidence medium）；未知字节数与算法组决定复杂度。

## 检测与防御

- 应用：不要在错误信息/调试信息中回显任何文件哈希；禁止对任意路径的文件哈希调用（路径白名单）；对低强度算法（CRC 家族）不用于安全场景。
- 检测：同一文件短时间内被多种 CRC 算法查询的请求模式；错误页中泄露摘要字段。
