---
id: code-analysis-reverse-firmware-vxworks-base-myfirmware-header-dword
title: VxWorks 固件加载基址定位：MyFirmware 标记段起始 +0x18 处的双 4 字节 RAM_LOW/RAM_HIGH 地址
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: vxworks-base-myfirmware-marker-header-dwords
tags:
- reverse
- firmware
- vxworks
- base-address
- myfirmware
- ida
- tplink
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1074
  verified_at: '2026-12-11T20:29:43+08:00'
  notes: 已对照原文全文与关键图核对（13 HxD：MyFirmware@0x102C0，0x101F0 行 FF 填充至 0x101FF 结尾，段起始应为 0x10200，+0x18=0x10218 与 +0x1C=0x1021C 两处均 40 20 50 00；19/20 IDA 入口：0x04 LDR R0,=0x40205000、0x08 BIC、0x0C SUB、0x10 MOV SP,R0、0x14 MOV R0,#0、0x18 B sub_BE274；24/25 rebase 前后 ROM start 0->0x40205000；30 符号表 0x51B29/0x34E4/8 字节条目；31 符号恢复；32/34 MmtAtePrase 半链例证）。核对中修正两处硬错误：段起始 0x10204→0x10200、双字偏移 0x1021C/0x10220→0x10218/0x1021C；并按图 19 修正入口代码地址链（0x04 LDR、0x08 BIC、0x0C SUB、0x10 MOV SP、0x14 MOV R0,#0、0x18 B），KB 卡与 staging 已同步。方法本身（MyFirmware 标记段 +0x18/+0x1C 双 dword 读 RAM_LOW/RAM_HIGH，示例 0x40205000）成立且与 IDA rebase 交叉验证一致；与符号表法卡为不同数据源/不同步骤（append_scenario），--force 合理。文章目标 TL-WDR7660 2.0.30 为测试目标，未写 affected_versions 正确。未执行固件提取/脚本。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-vxworks-base-myfirmware-header-dword/
draft: false
kb_aliases:
- MyFirmware 指纹
- VxWorks 加载地址定位
- RAM_LOW_ADRS 双字
- 1075859456
- VxWorks 固件 rebase
- TL-WDR7660 固件
---

## 一句话结论

在 VxWorks 设备固件（如 TP-Link TL-WDR7660）中，系统映像附近常保留 `MyFirmware` 等厂商标记文本；定位该标记所在段的起始（前一段通常以 `0xFF`/`0x00` 补齐结尾），读取段起始 +0x18 处的两个 4 字节小端整数，即系统映像的加载地址（示例两值均为 `0x40205000`）；在 IDA 中以该地址 rebase 即可正确反汇编，并与入口代码 `LDR R0,=0x40205000; MOV SP,R0; B usrInit` 互相印证。

## 原理

- VxWorks 系统映像头部在固定偏移保存内存布局常量（RAM_LOW_ADRS/RAM_HIGH_ADRS 等加载/运行地址）；厂商打包时会在镜像前附加 `MyFirmware` 之类的版本/标识文本，标记通常紧邻镜像头部。
- 因此“标记所在段的起始 +0x18（与 +0x1C）”两个 dword 就是镜像的加载地址：本例段起始 0x10200（前一段 0x101F0 行以 FF 填充至 0x101FF 结尾），0x10218/0x1021C 处均为 `40 20 50 00`（小端 0x40205000）。
- VxWorks 启动时 `sysInit` 会按该地址设置初始栈并跳转 `usrInit`；IDA 先把固件按 0 偏移加载时，绝对地址全部错位，按读出的加载地址 rebase 后跳转/字符串引用才落到正确位置。
- 判定段边界：VxWorks 固件各存储段之间常用 `0xFF` 或 `0x00` 填充，`MyFirmware` 段之前出现一长串填充即可确认段起始；结合 binwalk/文件头部信息确认架构（ARM）与小端。
- 该方法的可靠性来自厂商打包脚本的固定布局；不同固件标记文本可能不同（MyFirmware、厂商名等），偏移也可能随头部结构变化，需用入口代码或跳转表交叉验证。

## 触发条件

- 目标为 VxWorks 固件，且镜像保留 `MyFirmware` 或类似厂商标记文本（常见于未加密的 flash 全镜像/升级包解包产物）。
- 能定位标记所在段的起始（前一段以 0xFF/0x00 填充结尾），并已知架构/字节序。
- 需要在 IDA（或 Ghidra）中对固件镜像做 rebase 才能继续分析。

## 利用步骤

1. `binwalk`/`file` 确认固件为 VxWorks 映像、目标架构（ARM）与小端。
2. 在原始固件中搜索 `MyFirmware` 字符串，记录其文件偏移（本例 0x102C0）。
3. 向前回退到标记所在段的起始（本例 0x10200），确认前一段以 `FF`/`00` 填充结尾（0x101F0 行为 FF，至 0x101FF 结束）。
4. 读取段起始 +0x18 与 +0x1C 的两个 dword，得到加载地址（本例均为 0x40205000）。
5. 以该地址在 IDA 中 rebase 固件；可先在 0 偏移处查看入口代码交叉验证：`LDR R0,=0x40205000; BIC/SUB; MOV SP,R0; B sub_XXX(usrInit)`。
6. rebase 后继续定位符号表/字符串表恢复函数名，进入漏洞挖掘。

## PoC（十六进制定位）

```text
搜索 MyFirmware -> 0x102C0
段起始 0x10200（前一段 0x101F0 行以 FF 填充至 0x101FF 结尾）
0x10218: 40 20 50 00   (LE 0x40205000)   ; 段起始 +0x18
0x1021C: 40 20 50 00   (LE 0x40205000)   ; 段起始 +0x1C
=> VxWorks 加载地址/RAM_LOW_ADRS = 0x40205000
```

```text
# 入口代码交叉验证（IDA，按 0 偏移加载）
ROM:00000004  LDR  R0, =0x40205000
ROM:00000008  BIC  R0, R0, #3
ROM:0000000C  SUB  R0, R0, #4
ROM:00000010  MOV  SP, R0
ROM:00000014  MOV  R0, #0
ROM:00000018  B    sub_BE274      ; usrInit
```

## 变体与关联

- 同族基址恢复方法（可互相验证）：`_sysInit` 初始栈指针/BSS 清零法见 [[code-analysis-reverse-firmware-vxworks-base-sp-bss]]；switch 跳转表差值法见 [[code-analysis-reverse-firmware-vxworks-base-jump-table]]；符号表/字符串表法见 [[code-analysis-reverse-firmware-vxworks-symbol-table-base]]。
- 变体：无 `MyFirmware` 标记时搜索其它厂商标识/版本串；偏移不固定时结合 RAM_LOW/RAM_HIGH 常为同值的特征扫描两个连续相同 dword 候选。
- 后续步骤：rebase 后用符号表脚本恢复 `usrInit` 等函数名，再审计网络解析函数（如 recvfrom→解析器的长度处理）。

## 检测与防御

- 逆向方法论记录。对厂商/防御方：固件发布时去除调试标记与符号表、加密或签名固件、随机化加载布局，可提高分析成本；对分析方：单一方法算出基址后用入口代码/跳转表/符号表多路交叉验证，避免 rebase 错误导致误判。
