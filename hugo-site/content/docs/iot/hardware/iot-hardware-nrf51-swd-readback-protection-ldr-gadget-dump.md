---
id: iot-hardware-nrf51-swd-readback-protection-ldr-gadget-dump
title: nRF51 读保护（APPROTECT）绕过：SWD 单步执行固件内 LDR Rx,[Rx] 寄存器间接取数，经 CPU 核完整 dump 受保护 Flash
type: scenario
domain: iot
path: iot/hardware
technique: nrf51-swd-readback-protection-register-indirect-load-gadget-dump
tags:
- iot
- hardware
- nrf51
- nrf51822
- swd
- approtect
- readback-protection
- firmware-extraction
- openocd
- cortex-m0
- register-indirect-load
- ldr-gadget
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V980
  verified_at: '2026-11-20T23:32:24+08:00'
  notes: 已对照原文全文与全部24张图片核对：nRF51822 芯片/DPIDR 0x0bb11477、dump_image全0、RBPCONF位于0x10001004、0x6d4处LDR R4,[R4] gadget、r4=0x10001004单步读出0xFFFF0000（PRO/PALL使能）、0x0-0x40000逐4字节dump脚本与IDA确认均与原文一致；PALL下仅NVMC/POWER.RESET/MPU.DISABLEINDEBUG可访问与手册截图一致；卡内无sources/URL/文章ID，wiki链接均存在；与STM32/BES2300等既有卡不重复。注意：原文术语为Readback protection（RBPCONF），APPROTECT为nRF52命名，卡片作社区通称使用，属轻微术语混用，不影响链路准确性；原文为硬件特性、未写受影响版本区间，未设affected_versions。未验证点：未在真实nRF51设备复跑。
url: /docs/iot/hardware/iot-hardware-nrf51-swd-readback-protection-ldr-gadget-dump/
draft: false
kb_aliases:
- nRF51 读取保护绕过
- nRF51822 读保护绕过
- APPROTECT bypass
- RBPCONF PRO PALL
- SWD 读保护绕过
- LDR R4 [R4] 读 Flash
- nRF51 固件提取
- UICR ERASEALL 限制
---

## 一句话结论

nRF51 系列（原文设备为 nRF51822/nRF51288）的读回保护（APPROTECT，由 UICR 的 RBPCONF 配置）只拦截调试口对 Flash/RAM 等存储器的**访存**，不限制调试器停机、单步和读写 CPU 寄存器；因此可以不再用 `mdw`/`dump_image` 直接读 Flash，而是把 PC 指到固件里一条已有的寄存器间接取数指令（如 `LDR R4, [R4]`），把 R4 设为要读的地址，单步执行让 **CPU 核**替调试器完成读取，再读回 R4，逐 4 字节循环即可完整 dump 受保护固件（原文 0x0–0x40000 约半小时读完全片）。

## 原理

- **保护对象是访存，不是执行**：nRF51 把整片或分段代码的读回保护配置在 UICR 中（`RBPCONF.PRO` 保护代码区 0，`RBPCONF.PALL` 保护全部代码区）；开启后调试口（SWD）无法读取代码区，`PALL` 全开时调试器除 NVMC、POWER.RESET、MPU.DISABLEINDEBUG 外连 RAM 和外设也访问不了。但该保护由硬件模块在**存储器请求**路径上实施：CPU 取指、执行指令以及调试器对核心寄存器的读写并不经过这条被拦截的路径。
- **UICR 改不了，只能"借核取数"**：RBPCONF 位于 UICR（0x10001000，RBPCONF 偏移 0x004）。UICR 只能通过 NVMC 的 `ERASEALL` 整体擦除来修改——想"关掉保护再读"会先把固件整片擦掉，毫无意义。所以思路不是解除保护，而是绕过调试口的读限制。
- **为什么必须借固件自己的指令**：ARM Thumb 指令 16 位，无法在单条指令里塞下 32 位地址；访问任意 32 位地址只能通过 PC 相对加载或寄存器间接寻址（`LDR Rx, [Rx]`）。而受保护后调试器无法读 Flash，也就无法自己造一段 RAM 代码去 load；但**固件里天然存在大量寄存器间接取数指令**，其所在的 Flash 虽然读不出内容，却能被执行。
- **利用方式**：找到一条 `LDR Rx, [Rx]`（或 `LDR Rx, [Rx, #imm]` 调整基址）指令的地址，用 OpenOCD 令 `reg pc <该指令>`、`reg Rx <目标地址>`、`step`；单步执行后 CPU 已把 `[目标地址]` 的值载入 Rx，`reg Rx` 读出即可。
- **原文实测**：`reset halt` 后 PC=0x6d0，直接 `mdw 0x6d4`/`dump_image 0x0 0x40000` 全是 0；单步跟踪发现 0x6d2 的 `LDR R4, =0xC00` 先把 R4 置 0xC00，0x6d4 正是 `LDR R4, [R4]`；将 `pc=0x6d4`、`r4=0x10001004` 后单步，读 R4 得到 `0xffff0000`（RBPCONF 低 16 位为 0，PRO/PALL 均使能，保护全开），证明该"取数 gadget"可用。随后用脚本按 4 字节循环读满 0x0–0x40000，IDA 中确认 0x6d4 确为 `LDR R4,[R4]`，固件完整提取。
- **为什么读 RBPCONF 也成立**：UICR 同样在受保护的访问范围内；调试器直接读会被拦，但 CPU 执行 `LDR` 读 0x10001004 返回正常值，进一步说明限制只作用于调试访存接口。

## 触发条件

- 目标是 nRF51 系列 MCU（原文 nRF51822/nRF51288），已启用读回保护（PRO/PALL），且 SWD 调试口（SWCLK/SWDIO/GND，可选 VCC）可从板子上接触（测试点、排针、飞线）。
- 调试器能连上并 halt/step（SWD-DP 正常、芯片未被物理损毁）；读保护只挡存储器访问，不挡核心调试。
- 固件 Flash 中存在可用的寄存器间接取数指令（`LDR Rx,[Rx]`、`LDR Rx,[Rx,#imm]`，字节/半字读取可用 `LDRB/LDRH` 变体）；可以从复位向量开始单步扫描、结合公开固件或经验定位。
- 有物理接触与设备所有者授权；工具不限，原文用树莓派 GPIO bitbang + OpenOCD，任意 SWD 适配器（J-Link/pyOCD 等）可替代。

## 利用步骤

1. 拆机识别 MCU 与 SWD 焊盘（对照数据手册/万用表确认 SWCLK、SWDIO、GND，必要时接 3.3V）；飞线/探针接入调试器。
2. OpenOCD 配置为 SWD：`transport select swd`、nRF51 target（Cortex-M0）、正确的 `-irlen 4` 与适配器时钟；树莓派 GPIO 方案需按具体 Pi 型号改 `bcm2835gpio_speed_coeffs`，无复位线时 `reset_config none separate` 避免复位超时。
3. `reset halt` 后验证读保护：`mdw <Flash 地址>` 或 `dump_image` 返回全 0/失败，而 `reg` 可正常读写（可先 `reg r0 0xdeadbeef` 再读回验证核心寄存器可写）。
4. 找取数 gadget：从复位向量/已知入口单步（`step` + `reg pc`/`reg rN`），观察哪条指令做了寄存器间接 load；原文在 0x6d4 找到 `LDR R4,[R4]`。也可先读 RBPCONF 验证：`reg pc 0x6d4`、`reg r4 0x10001004`、`step`、`reg r4`。
5. 编写脚本经 OpenOCD telnet（默认 127.0.0.1:4444）逐地址循环：设置 `pc` 到 gadget、寄存器为目标地址、`step`、读寄存器，按小端写文件；覆盖 0x0 到 Flash 末尾（nRF51822 常见 256KB，即 0x0–0x40000）。
6. dump 完成后在 IDA/Ghidra 中确认 gadget 指令与固件内容一致，继续分析蓝牙协议、密钥或业务逻辑；整个过程对目标只读，但需注意 `step` 次数与耗时（原文 256KB 约 30 分钟）。

## PoC

原文 dump 脚本（pwntools + OpenOCD telnet；按目标 gadget 地址/寄存器名调整）：

```python
from pwn import *
import re

p = remote("127.0.0.1", "4444")          # OpenOCD telnet
p.recvuntil(">")
p.write("reset halt\n")
p.recvuntil(">")

with open("firmware.bin", "wb") as f:
    for addr in range(0, 0x40000, 4):     # nRF51822 256KB Flash
        p.write("reg pc 0x6d4\n")         # 固件内的 LDR R4,[R4]
        p.recvuntil(">")
        p.write("reg r4 " + hex(addr) + "\n")
        p.recvuntil(">")
        p.write("step\n")
        p.recvuntil(">")
        p.write("reg r4\n")
        ret = p.recvuntil(">")
        d = re.search(r'0x[0-9a-fA-F]{8}', ret.decode('utf-8'))[0]
        f.write(p32(int(d, 16)))
        if addr % 0x100 == 0:
            print("reading:", addr)
```

关键手工验证序列（OpenOCD 终端）：

```text
> reset halt
> reg pc 0x6d4
> reg r4 0x10001004    # UICR.RBPCONF
> step
> reg r4               # 原文结果 0xffff0000，PRO/PALL 均使能
```

说明：未在真实设备复跑；不同固件的 gadget 地址与寄存器不同，需先单步定位。

## 变体与关联

- **gadget 变体**：`LDR Rx,[Rx]` 之外，`LDR Rx,[Rx,#imm]`、`LDRB/LDRH Rx,[Rx]`（按字节/半字读取）、`POP {Rx}`（从受控栈取数）等凡是"地址来自可控寄存器、数据写回寄存器"的指令都可当取数原语；找不到时可从复位向量逐条单步扫描，或对同型号未保护固件做静态分析。
- **调试器变体**：OpenOCD 只是其中一个前端；任何能 halt/step/reg 读写的 SWD 工具（J-Link GDB Server、pyOCD、定制 bitbang）都能实现。树莓派 GPIO 直连时注意不同型号的 `bcm2835gpio_speed_coeffs` 与时钟。
- **同层关联**：`[[iot-hardware-stm32-firmware-extraction-uart-flash-swd-rdp]]`（STM32 的 RDP 读保护分级，属"调试口直接读取被拒、解除即全擦"的另一厂商模型，可对比本卡"借 CPU 执行取数"的绕过思路）；`[[iot-hardware-bes2300-rom-bootloader-uart-dump]]`（UART Bootloader 导出，非调试口）；`[[code-analysis-reverse-firmware-da14531-ble-rx-path-tracing]]`（BLE 固件逆向场景）。
- **边界**：该手法的前提是调试核心（halt/step/寄存器访问）仍开放；若后续器件把调试完全熔断/关闭或读保护实现同时拦截核心侧读取，则需故障注入等其它手段。加密固件即使 dump 出也可能需进一步解密。

## 检测与防御

- **芯片/固件设计**：不要只依赖读回保护；新设计选用带 APPROTECT 使能机制与 Secure Boot 的器件，固件加密并对密钥做安全存储；避免在 Flash 中留明文密钥；对调试口做生产后关闭/熔断设计。
- **硬件设计**：隐藏或去除 SWD 测试点，PCB 灌封、屏蔽罩、防拆开关提高物理接入成本；敏感产品可用调试认证/加密调试。
- **运营与检测**：返修/回收设备做固件擦除与密钥轮换；监控产线/售后异常调试行为；对高价值固件按"可被完整提取"做威胁建模，而不是假设读保护不可破。
- **评估注意**：该操作可重复、非破坏性（不改写 Flash），但仍可能在单步/复位过程中扰动设备状态；仅在授权设备上操作并先确认无写操作。
