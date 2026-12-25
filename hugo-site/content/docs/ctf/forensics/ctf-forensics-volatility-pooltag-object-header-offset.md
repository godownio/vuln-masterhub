---
id: ctf-forensics-volatility-pooltag-object-header-offset
title: Volatility volshell 恢复进程 PoolTag：psxview 取物理偏移后按 _OBJECT_HEADER/可选头/对齐偏移回溯 _POOL_HEADER
type: scenario
domain: ctf
path: ctf/forensics
technique: volatility-pooltag-object-header-offset-recovery
tags:
- ctf
- forensics
- memory
- volatility
- volshell
- pooltag
- windows
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1053
  verified_at: '2026-12-10T21:49:25+08:00'
  notes: 已对照原文及18张图片核对：psxview得mal.exe物理偏移0x7fca3820、直接dt _POOL_HEADER得PoolTag 0、_OBJECT_HEADER InfoMask=8对应Quota Info 0x20、再减0x10对齐共-0x60、PoolTag 3815731792转0xe36f7250小端反转得Pro\xe3，与原文逐步骤一致
url: /docs/ctf/forensics/ctf-forensics-volatility-pooltag-object-header-offset/
draft: false
kb_aliases:
- PoolTag 取证
- volshell _POOL_HEADER
- _OBJECT_HEADER 偏移
- psxview 物理偏移
- 进程 PoolTag 恢复
---

## 一句话结论

问「某进程的 PoolTag」时，先用 `psxview` 取进程对象的物理偏移（`Offset(P)`），再在 volshell 里从这个地址回溯：减去 `_OBJECT_HEADER` 的 0x30、按 `InfoMask` 减去对应可选头的 0x20（如 `_OBJECT_HEADER_QUOTA_INFO`）、再减 0x10 对齐，共 -0x60 处才是 `_POOL_HEADER`；读出 `PoolTag` 整数后按小端序转 ASCII（如 `0xe36f7250` → `Pro\xe3`）。

## 原理

- **对象地址不是分配起点**：Windows 内核对象由 `ExAllocatePoolWithTag` 分配，内存布局为 `_POOL_HEADER`（0x10）+ 可选头（0/0x10/0x20/…）+ `_OBJECT_HEADER`（0x30）+ 对象体。`psxview` 给出的 `Offset(P)` 指向对象体（`_EPROCESS`）起点，直接 `dt("_POOL_HEADER", addr)` 会把对象体开头误当 Pool Header，`PoolTag` 显示 0。
- **InfoMask 决定可选头**：`_OBJECT_HEADER.InfoMask` 的位掩码对应可选头：Creator Info 0x1（32 字节）、Name Info 0x2（32）、Handle Info 0x4（16）、Quota Info 0x8（32）、Process Info 0x10（16）。本例 InfoMask=0x8，需减去 `_OBJECT_HEADER_QUOTA_INFO` 的 0x20。
- **对齐再减 0x10**：可选头与 Pool Header 之间还有 0x10 的内核元数据/对齐填充，所以总回溯量为 0x30（对象头）+ 可选头大小 + 0x10。
- **PoolTag 编码**：`PoolTag` 字段是 4 字节整数，按小端序存储；读出十进制/十六进制后反转字节即得 ASCII（不可打印字节保留原样，如 `\xe3`）。

## 触发条件

- 已有 Windows 内存镜像，且知道目标进程名（可用 `pslist` 导出进程列表，借助 AI/经验筛出可疑进程）。
- 使用 Volatility 2 的 `volshell`（或能读内核结构偏移的等价工具）与正确 profile。
- 目标是进程对象（`_EPROCESS`）这类带对象头的内核对象；文件对象等同样适用。

## 利用步骤

1. `pslist` 取进程列表（虚拟地址），筛出可疑进程（如 `mal.exe`）。
2. `psxview | grep <进程名>` 取 `Offset(P)` 物理偏移——问题问物理偏移时用它，而不是 `pslist` 的虚拟地址。
3. 进入 `volshell`，先验证：`dt("_POOL_HEADER", addr, space=addrspace().base)` 若 `PoolTag=0` 说明地址不是分配起点。
4. 减 0x30 读 `_OBJECT_HEADER`：`dt("_OBJECT_HEADER", addr-0x30, ...)`，记录 `InfoMask`。
5. 按 InfoMask 查可选头大小（0x8→Quota Info 0x20；0x1/0x2→0x20；0x4/0x10→0x10），再减 0x10 对齐。
6. `dt("_POOL_HEADER", addr-0x30-可选头-0x10, ...)` 读 `PoolTag`，转 hex 后小端反转得 ASCII。

## PoC

```python
# volshell（Volatility 2）
>>> dt("_POOL_HEADER", 0x000000007fca3820, space=addrspace().base)
PoolTag 0            # 地址指向对象体，不是分配起点
>>> dt("_OBJECT_HEADER", 0x000000007fca3820-0x30, space=addrspace().base)
InfoMask 8           # => _OBJECT_HEADER_QUOTA_INFO, 0x20 字节
>>> dt("_POOL_HEADER", 0x000000007fca3820-0x30-0x20-0x10, space=addrspace().base)
PoolTag 3815731792
>>> import binascii
>>> hex(3815731792)
'0xe36f7250'
>>> binascii.unhexlify('e36f7250')[::-1]
b'Pro\xe3'
```

```text
# 取物理偏移
vol.py -f chall.raw --profile=Win7SP1x64 psxview | grep mal.exe
0x000000007fca3820  mal.exe  ...
```

## 变体与关联

- **可选头组合**：InfoMask 可多位组合（如 0x1|0x8），回溯量需累加各可选头大小；Handle/Process Info 为 0x10，其余常见为 0x20。
- **其他对象**：`_FILE_OBJECT`、`_DRIVER_OBJECT` 等同样按「对象体地址 → 对象头 → 可选头 → Pool Header」回溯；结构图与可选头表可对照 Windows 内核文档。
- **相关插件**：`userassist` 可查程序运行次数/焦点时间（[[defense-forensics-volatility2-userassist-execution-history]]）；`psxview` 同时用于发现隐藏进程（pslist 与 psscan 不一致）。
- **边界**：Volatility 版本/ profile 不匹配会导致结构偏移错误；内存页被换出或对象已释放时 Pool Header 可能不可读。

## 检测与防御

- **性质**：本卡是 CTF 内存取证的分析手法，不构成攻击。
- **取证要点**：先确认 profile 与对象地址来源（物理 vs 虚拟）；每一步 `dt` 输出留档，InfoMask 与可选头大小要有依据，避免硬编码 -0x60 套用到所有对象。
- **防御视角**：攻击者可通过伪造/清除 PoolTag 增加归因难度；防守方可结合 `psscan`、`malfind`、驱动对象与网络连接做交叉验证。
