---
id: code-analysis-reverse-firmware-da14531-symbol-task-msghandler-automation
title: DA14531 固件逆向自动化：ROM dump + 厂商符号文件 + Unicorn 参数追踪，还原 RTOS 任务与消息回调网络
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: da14531-symbol-argument-tracking-task-msghandler-recovery
tags:
- reverse
- firmware
- da14531
- cortex-m0
- dialog
- idapython
- unicorn
- rtos
- symbol-table
- automation
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V943
  verified_at: '2026-11-18T02:04:53+08:00'
  notes: 已对照原文与图01-03核对：Keil 目标切换 DA14531、Memory Map（0x07F00000-0x07F24000 Boot/BLE ROM，0x07FC0000 System RAM）、IDA 将 531_rom.bin 加载到 Loading offset 0x07F00000 均一致；符号脚本 define_func 的 Thumb 位处理、argument_tracker 回溯+Unicorn、ke_task_create r1 追踪、ke_msg_alloc 消息 id 搜索 +2/+4 handler 偏移与原文一致。原文正文把 ROM dump 加载地址写成 0x7fc0000，与图03截图和手册 ROM 区不符，卡片已按 0x07F00000 并在正文注明差异。dedup 与 DA14531 收包链路卡为互补非同链。未验证点：脚本未复跑；SDK 6.0.14.1114 为复现环境非受影响版本，未设 versions；frontmatter 无 sources。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-da14531-symbol-task-msghandler-automation/
draft: false
kb_aliases:
- DA14531 固件加载
- da14531_symbols.txt
- Unicorn 参数追踪
- ArgumentTracker
- ke_task_create 任务识别
- ke_msg_alloc 消息回调交叉引用
- Riviera Waves 逆向
---

## 一句话结论

逆向 DA14531（Cortex-M0+，Riviera Waves RTOS）固件时，用 IDA 加载 SDK 编译出的应用 `.axf`（应用代码在 System RAM，基址 0x07FC0000）并把 JTAG dump 的 Boot/BLE ROM 作为附加二进制加载到 0x07F00000，导入厂商 `da14531_symbols.txt` 恢复无源码函数名，再用基于 Unicorn 模拟的参数追踪脚本枚举 `ke_task_create`/`ke_msg_alloc` 的交叉引用、自动解析任务描述符与消息回调表并加交叉引用，即可快速还原整套 RTOS 任务与消息处理网络。

## 原理

- **镜像布局**：SDK 编译产物中 `.axf` 是带符号和基址的 ELF，`.bin` 可直接刷入芯片 RAM，`.hex` 带烧录地址。芯片手册 Memory Map 显示 System RAM（应用代码、数据、栈、堆）位于 0x07FC0000–0x07FCC000，Boot/BLE ROM 位于 0x07F00000–0x07F24000；固件中大量调用（如 `MEMORY[0x7F22448](...)`）指向 ROM 内无源码的协议栈函数，必须把 ROM 镜像加载到 0x07F00000 才能正常反汇编。
- **厂商符号文件**：`da14531_symbols.txt` 是 Keil 链接器输入文件，格式为 `地址 类型 符号名`（如 `0x07f2270b T custs1_set_ccc_value`），链接时把符号引用替换为固定 ROM 地址，从而让部分代码不开源。IDA 中解析该文件即可恢复这些函数名：`T` 表示函数，其余按数据命名。
- **Thumb 位处理**：Cortex-M 的函数地址最低位为 1 表示 Thumb。脚本先判断 `addr & 1`，减 1 后用 `idaapi.split_sreg_range(addr, str2reg("T"), 1, SR_user)` 设置 T 寄存器，再 `create_insn` 反汇编、`add_func` 建函数、`set_name` 命名；否则按数据命名。
- **参数追踪（汇编+模拟）**：直接读调用点寄存器往往拿不到值（参数在寄存器间搬移）。`ArgumentTracker.track_register` 从调用点向前用 `idc.prev_head` 反向扫描，遇到 `ldr/mov/adds` 等赋值指令就把目标寄存器换成源操作数继续追，找到最初赋值点（`=` 立即数或前一条调用）后，用 Unicorn 从该点模拟执行到调用点，读寄存器得到参数实际值。
- **伪代码追踪补漏**：多分支赋值（`if` 中多次给 `v4` 赋不同常量）时，单路径模拟只能得到一种取值；`decompile_tracer` 基于 IDA 伪代码分解参数表达式（常量 + 变量），枚举变量的全部赋值可能，得到参数的所有候选值。
- **任务识别**：`ke_task_create(task_type, p_task_desc)` 创建任务。搜索其全部交叉引用，追踪第二个参数 `r1` 得到 `ke_task_desc` 地址；按结构体 `{state_handler, default_handler, state, state_max, idx_max}` 解析，其中 `state_handler->msg_table` 是 `{msg_id, func}` 回调表。
- **消息回调交叉引用**：中断/任务用 `ke_msg_alloc(id, dest_id, src_id, param_len)` 分配消息。提取每个调用点的消息 id 后，从 0x07F00000 起按 2 字节小端搜索该 id；命中位置 +4 处若是函数地址则为 `ke_msg_handler{id, func}`，+2 处若是函数地址则为 `custom_msg_handler{task_id, id, func}`。对两侧 `add_dref` 建立双向交叉引用，逆向时可在分配点直接看到"可能的处理函数"（受 dest_id/场景影响，需再确认）。

## 触发条件

- 目标为 DA145x（DA14531/DA14585 等）固件，使用 Riviera Waves RTOS 与 Dialog SDK。
- 能获取 SDK 编译产物（`.axf`）或固件镜像，并可取得 Boot/BLE ROM 镜像（JTAG/SWD dump 或已有公开镜像）。
- 具备 IDA Pro + IDAPython、Unicorn 环境，以及对应版本的 `da14531_symbols.txt`。

## 利用步骤

1. Keil 打开 SDK 示例工程，`Manage Project Items` 中把 Project Target 设为 DA14531 并编译，得到 `out_DA14531/Objects/` 下的 `.axf`/`.bin`/`.hex`。
2. IDA 直接加载 `.axf`（ELF 自带基址与符号）；`File -> Load file -> Additional binary file` 选择 ROM dump，Loading offset 填 `0x07F00000`（ROM 区），使 ROM 函数调用可解析。
3. 运行符号导入脚本：逐行 `地址 类型 名称`，`T` 走 `define_func`（处理 Thumb 位后 `create_insn/add_func/set_name`），其他走 `define_data`。
4. 运行 `argument_tracker.py`：遍历 `ke_task_create` 交叉引用，追踪 `r1` 并在赋值点用 Unicorn 执行到调用点取值，得到全部任务描述符地址；再解析 `ke_task_desc` 与 `msg_table` 设置结构体。
5. 用同一脚本枚举 `ke_msg_alloc` 调用点，导出各函数使用的消息 id。
6. 运行 `search_msg_handler.py`：按消息 id 二进制搜索回调表，按 +2/+4 偏移取函数地址，`add_dref` 双向建立消息分配点与处理函数的交叉引用。

## PoC

符号导入（核心逻辑）：

```python
import idaapi, idc
def define_func(addr, name):
    if addr & 1:
        addr -= 1
        idaapi.split_sreg_range(addr, idaapi.str2reg("T"), 1, idaapi.SR_user)
    else:
        idaapi.split_sreg_range(addr, idaapi.str2reg("T"), 0, idaapi.SR_user)
    if idaapi.create_insn(addr):
        idc.add_func(addr)
        idaapi.set_name(addr, name, idaapi.SN_FORCE)
```

反向参数追踪（核心循环）：

```python
while curr_ea != idc.BADADDR:
    mnem = idc.print_insn_mnem(curr_ea).lower()
    dst  = idc.print_operand(curr_ea, 0).lower()
    src  = idc.print_operand(curr_ea, 1).lower()
    if dst == target and self.is_set_argument_instr(mnem):
        target, target_value, target_ea = src, src, curr_ea
        if target.startswith("="): break
    if dst == target == "r0" and self.is_call_instr(mnem):
        break
    curr_ea = idc.prev_head(curr_ea - 1, f_start)
# 找到赋值点后用 Unicorn emulate(target_ea, call_ea)，读取寄存器得到参数值
```

消息回调搜索（核心逻辑）：

```python
def search_msg_handler(msg_id):
    data = " ".join(re.findall(".{2}", struct.pack("H", msg_id).encode("hex")))
    addr = 0x07F00000
    find_addr = idc.find_binary(addr, SEARCH_DOWN, data)
    while find_addr != idaapi.BADADDR:
        if is_func_ea(idaapi.get_dword(find_addr + 4)):   # ke_msg_handler
            ...
        if is_func_ea(idaapi.get_dword(find_addr + 2)):   # custom_msg_handler
            ...
        find_addr = idc.find_binary(find_addr + 1, SEARCH_DOWN, data)
```

原文脚本 `argument_tracker.py`、`search_msg_handler.py` 均已实际运行并导出任务/事件/消息处理结果；PoC 为实现核心片段，未在本机复跑。

## 变体与关联

- 与库内 `code-analysis-reverse-firmware-da14531-ble-rx-path-tracing` 互补：那张卡沿 REWMAP 向量表追踪 BLE 收包调用链；本卡解决"全局任务与消息网络如何自动化恢复"，其产出的消息交叉引用可直接用于定位收包链上的处理函数。
- 与 `code-analysis-reverse-firmware-stm32-hal-function-identification` 同属 Cortex-M 固件函数识别，但本卡依赖厂商符号表与 RTOS 调用约定。
- 方法可移植到其他使用"链接期符号固定地址 + 消息/回调表"的 RTOS 固件（如其他 Dialog、Nordic SoftDevice、部分国产 BLE SDK）。
- 注意：原文正文把 ROM dump 加载地址写成 0x7fc0000，与截图（Loading offset 0x07F00000）及手册 ROM 区 0x07F00000–0x07F24000 不符；应按 0x07F00000 加载，0x07FC0000 是应用所在的 System RAM 基址。

## 检测与防御

- 这是分析/逆向手法，防御方视角：量产固件启用读保护（RDP/调试口禁用）防止 ROM/RAM dump；不随产品发布带符号的 `.axf`/`.map`；对 ROM 中关键表做完整性校验。
- 研究/测试需在授权设备与固件上进行；符号文件与 SDK 的使用遵守厂商许可。
