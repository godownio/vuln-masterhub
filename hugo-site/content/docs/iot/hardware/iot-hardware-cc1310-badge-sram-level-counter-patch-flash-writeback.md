---
id: iot-hardware-cc1310-badge-sram-level-counter-patch-flash-writeback
title: 嵌入式解谜设备的进度篡改：flash 0xe000 状态区（0xe2 字节）运行时载入 SRAM 0x20001060，把偏移 0x14 的关卡计数改成 9 后经「ID 设置」触发 update_flash 写回 0xe014 即通关
type: scenario
domain: iot
path: iot/hardware
technique: cc1310-badge-sram-level-counter-patch-flash-writeback
tags:
- iot
- hardware
- memory-patch
- sram
- flash
- state-tamper
- debugger
- cc1310
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T15:03:52+08:00'
  notes: '已对照正文与图片核对：flash 0xe000 起 0xe2 字节状态区、SRAM 0x20001060 副本、0xe014 关卡计数（图13 起始 DCB 6）、答案表 0xe048 起每项 0x11 字节（图13/15）、IDA 校验代码 LDR R6,=0x20001060 / LDRB R4,[R6,#0x14] / ADD.W R1,R4,R4,LSL#4 / ADDS #0x48 / strcmp / ADDS R4,#1 / STRB R4,[R6,#0x14] / BL update_flash / Right! 与 Congratulations!（图16/17）均一致；已修正答案地址公式为 level*0x11+0x48（R4+R4<<4=17×level，与每项 0x11 字节一致）。会议名未入卡。dedup 排除自身后无 likely_duplicate。未实机操作。'
url: /docs/iot/hardware/iot-hardware-cc1310-badge-sram-level-counter-patch-flash-writeback/
draft: false
kb_aliases:
- 胸牌 关卡数 修改 SRAM 写回 flash
- 嵌入式 通关状态 篡改
- 0x20001060 0x14 关卡
- flash 0xe000 状态区
- SRAM 副本 写回 flash update_flash
- 解谜设备 进度 内存补丁
---

## 一句话结论

会议胸牌的 9 道题进度/答案存在 flash 0xe000 起 0xe2 字节的状态区，运行时整块拷到 SRAM 0x20001060 操作、变更后写回 flash；在调试器里把 SRAM 0x20001060+0x14（当前关卡计数）改成 9，再触发「设置用户 ID」这条会调用 update_flash 的路径，9 被写回 flash 0xe014，重启后仍生效——直接通关。

## 原理

- **状态区**：flash 0xe000 起 0xe2 字节存每道题的提示、答案和用户自定义 ID；运行时把该区读到 SRAM（0x20001060 起）操作，再把 SRAM 结果写回 0xe000，保证重启不丢进度。
- **布局**：0xe000–0xe010 用户设置的 ID；0xe014–0xe015 当前过了多少关（原文：直接改成 9 就通关）；答案表从 0xe048 起——"UR1NMYW0RLD!"、"42"、"ORDREDUTEMPLE"、"FQJPVDPOK"、"VYTX"、"LOYAL"、"GNILCS"、"FIBONACHI"、"WORLD"，每项 0x11 字节。
- **校验逻辑（IDA）**：`LDR R6, =0x20001060`；`LDRB R4,[R6,#0x14]` 取当前关卡；`ADD.W R1,R4,R4,LSL#4; ADDS R1,#0x48; ADD R1,R6` 得该关答案地址（level*0x11+0x48：R4 + R4<<4 = 17×level，与每项 0x11 字节一致）；`strcmp` 与用户输入比较，相等则 `ADDS R4,#1; STRB R4,[R6,#0x14]; BL update_flash` 并显示 "Right!"；全部通过显示 "Congratulations!"。
- **为什么改 SRAM 而不是只改 flash**：运行时用的是 SRAM 副本；把 SRAM 里的关卡计数改成 9 后，还必须走一条会调用 `update_flash` 的路径（原文：通过「ID 设置」触发）把 9 写回 flash 0xe014，才算持久生效。

## 触发条件

- 已能通过 JTAG/调试器（或任意内存写原语）读写 SRAM（见配套卡 [[iot-hardware-cc1310-jtag-openocd-gdb-memory-dump-ida]]）；
- 知道状态区在 SRAM 的地址（0x20001060）与关卡计数偏移（0x14），以及会调用 update_flash 的界面路径；
- 目标设备进度校验只看关卡计数（未做校验和/签名）。

## 利用步骤

1. 调试器 halt 后确认 SRAM 0x20001060 处是 flash 0xe000 的副本（0xE2 字节）。
2. 改 `*(char*)(0x20001060+0x14) = 9`（GDB：`set {char}0x20001074 = 9`）。
3. 在设备菜单里执行会调用 update_flash 的操作（原文：通过「ID 设置」触发写回 0xe014）。
4. 复位/重启后确认 flash 0xe014 为 9，屏幕显示 "Congratulations!"。

## PoC

```text
# IDA 中的校验逻辑（节选）
LDR   R6, =0x20001060
LDRB  R4, [R6,#0x14]        ; 当前关卡
ADD.W R1, R4, R4, LSL#4
ADDS  R1, #0x48             ; level*0x11 + 0x48 (R4 + R4<<4)
ADD   R1, R6                ; 该关答案地址
BL    strcmp
BNE   loc_29CA
ADDS  R4, #1
STRB  R4, [R6,#0x14]        ; 关卡 +1
BL    update_flash          ; 写回 flash

# GDB 篡改
(gdb) set {char}0x20001074 = 9
# 然后在胸牌上执行「ID set」触发 update_flash → flash 0xe014 = 9
```

## 变体与关联

- 前置：[[iot-hardware-cc1310-jtag-openocd-gdb-memory-dump-ida]]（JTAG + OpenOCD/GDB dump）
- 同层：[[iot-hardware-mifare-dump-header-balance-edit]]（改余额）、[[iot-hardware-spi-firmware-crc16-patch-aes-key-extract]]（固件补丁）
- 变体：直接改 flash 状态区需整块写回；有固件改写能力时也可 patch 比较逻辑（nop 掉 strcmp 分支）。

## 检测与防御

- 检测：flash 0xe014 的值 > 9 或跳过题目的进度；调试器连接记录。
- 防御：量产设备关调试口、状态区加校验/签名/加密，不能只看关卡计数。
