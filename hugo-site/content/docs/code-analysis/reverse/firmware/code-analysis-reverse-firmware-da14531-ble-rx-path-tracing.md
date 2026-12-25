---
id: code-analysis-reverse-firmware-da14531-ble-rx-path-tracing
title: DA14531 BLE 固件收包链路定位：REMAP 向量表取 rwble_isr，沿 lld_evt
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: da14531-ble-rx-path-tracing
tags:
- reverse
- firmware
- ble
- da14531
- cortex-m0
- dialog
- protocol-stack
- vulnerability-mining
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V941
  verified_at: '2026-11-18T01:58:31+08:00'
  notes: 已对照原文与全部 12 张图核对：REMAP_ADR0=0x2→SysRAM1 0x07FC0000 向量表、IRQ#1 BLE_GEN_IRQn→rwble_isr（图 03 向量表顺序 rwble_isr 在 SysTick/BLE_WAKEUP_LP 之后）、BLE_CNTL2_REG 0x40000200、lld_evt_rx→ke_event_set(5)→lld_evt_deffered_elt_handler→0x200 消息、llm/llc 0x200 处理函数、LLID/opcode 分发、L2CAP B-frame length+CID、ATT 回调表均一致；三种挖掘点（llm_con_req_ind 越界读、l2cc_pdu_unpack 0x10 拷贝/1 字节溢出不可利用、ATT 回调 DoS）按原文未成卡正确。方法论卡定位准确、可复用（具体函数名/地址/SDK 结构），保留；已补与同系列 da14531-symbol-task-msghandler-automation 卡的交叉链接。未验证点：原文未给具体 SDK 版本；ATT 层进入路径图 12 为协议栈结构示意
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-da14531-ble-rx-path-tracing/
draft: false
kb_aliases:
- DA14531 固件逆向
- BLE 收包流程分析
- rwble_isr
- lld_evt_deffered_elt_handler
- llm_0x200_id_handler
- llc_0x200_id_handler
- BLE 协议栈漏洞挖掘
---

## 一句话结论

对 DA14531（Cortex-M0+）BLE 固件，先按芯片手册 `SYS_CTRL_REG[REMAP_ADR0]`（取 0x2 时把 SysRAM1 的 0x07FC0000 重映射到 0 地址）找到异常向量表，读出 IRQ #1 `BLE_GEN_IRQn` 的处理函数 `rwble_isr`；再沿「RX 中断 → `lld_evt_rx` 触发 #5 事件 → `lld_evt_deffered_elt_handler` 发 msg_id 0x200 → `llm`/`llc` 两个 0x200 处理函数 → L2CAP → ATT」的调用链下钻，即可定位每层收包函数并标出外部可控的长度/类型字段作为污点源。

## 原理

- **向量表定位**：DA14531 使用 Arm Cortex-M0+，异常向量表本应在 0 地址，但手册 memory map 中 `[0, 0x4000000]` 是 "Remapped address space based on SYS_CTRL_REG[REMAP_ADR0]"；`REMAP_ADR0` 取值 0x2 时把 RAM（SysRAM1，0x07FC0000–0x07FC3FFF）映射到 0 地址。SDK 编译的应用就烧写在该 RAM 区，因此把固件加载到 IDA（基址 0x07FC0000）即可看到 `_Vectors`。
- **中断入口**：手册中断表中 IRQ #1 为 `BLE_GEN_IRQn`，其中 `LE_RX_IRQn` 在每个数据包接收完毕后触发。M0 内置异常 16 个，故 IRQ #1 的向量即 `rwble_isr`，其入口访问 0x40000200（`BLE_CNTL2_REG`）等 BLE 控制寄存器。
- **事件驱动**：`rwble_isr` 先读 `ble_intstat_get()` 的中断状态位，`BLE_RXINTSTAT_BIT` 置位表示收包，清中断后调用 `dlg_rx_isr` → `lld_evt_rx_isr` → `lld_evt_rx`。`lld_evt_rx` 计算事件计数并调用 `ke_event_set(5)` 触发 #5 事件；该事件的回调在 `lld_evt_init` 中通过 `ke_event_callback_set(5, lld_evt_deffered_elt_handler)` 注册。
- **消息分发**：`lld_evt_deffered_elt_handler` 循环 `get_recv_pkg_info` 取包信息，`ke_msg_alloc(0x200, dest_id, 2, 6)` 分配 6 字节 `lld_data_ind`（`rx_hdl`、`rx_cnt`、`tx_cnt`、`tx_cnt_cntl`、`evt_cnt`），由 `lld_data_rx_check` 填充后 `ke_msg_send` 发出。msg_id 0x200 有两个处理函数：`llm_0x200_id_handler`（广播信道 PDU）与 `llc_0x200_id_handler`（数据信道 PDU）。
- **广播包路径**：`llm_0x200_id_handler` 按 `rx_hdl` 取 `co_buf_rx_desc`（结构：rxptr、rxstatus、rxheader、rxchass、rxdataptr），用 `co_buf_rx_buffer_get`（`rxdataptr + *ble_base_1`）取包数据；先从全局复制 6 字节本机 `device_addr` 与包前 6 字节（AdvA）比较，再按 `rxheader & 0xF`（`llm_util_rxtype_getf`）分发到 `llm_le_adv_report_ind`/`llm_le_scan_report_ind`/`llm_con_req_ind`。`rxheader` 高字节为长度（`llm_util_rxlen_getf`）、低 4 位为 PDU 类型，实际就是 ADV PDU Header。
- **数据包路径**：`llc_0x200_id_handler` 按 `rxheader & 3` 的 LLID 分流：`LLID_CONTINUE`/`LLID_START`（LL Data PDU）走 `llc_data_rcv`；`LLID_CNTL` 走 `llc_cntl_rcv`。`llc_data_rcv` 把长度、LLID、hdl 等填入 0x100 消息；0x100 处理函数 `sub_7F05D20` 把消息 id 改为 0x806 并经 `hci_send_2_host` 交给 `hci_acl_data_rx_handler` 处理 L2CAP。`llc_cntl_rcv` 取首字节 opcode，按 opcode×8 索引 `llc_handler_tbl` 回调表处理 LL Control PDU（opcode + 0–26 字节 CtrData）。
- **L2CAP/ATT**：`hci_acl_data_rx_handler` 用报文前 2 字节作为 L2CAP length，`ke_msg_alloc(0xa01, ..., data_length + 0x4C)` 分配接收结构并拷贝，再 `l2cc_pdu_unpack` 按 cid（4 为 ATT）与 opcode 解析 information payload（L2CAP B-frame：2 字节 Length + 2 字节 CID + payload）；0xa01 消息最终进入 gattc 任务的 ATT 处理，`attc_l2cc_pdu_recv_handler` 按 ATT code 查 `attc_handlers_0` 表分发。
- **为什么这样能挖漏洞**：BLE 空口数据完全由外部设备控制，`rxheader` 长度、L2CAP length、LLID/opcode、ATT code 及 ATT 属性字段都会被协议栈直接使用；沿调用链把这些字段标为污点、检查每层是否按实际包长做边界校验，就是固件协议栈漏洞挖掘的主线。

## 触发条件

- 目标为 DA14531（Dialog/Renesas，Cortex-M0+）BLE 固件，能获取固件镜像或 SDK 编译产物，并可在 IDA 中按 0x07FC0000 加载。
- 有芯片手册（memory map、中断表、寄存器定义）与 BLE 5.0 规范可对照；有对应版本 SDK 源码可搜索寄存器地址与结构体名时效率更高。
- 目标是定位 BLE 收包处理函数、建立污点数据流，用于源码审计或为 Unicorn 模拟 + AFL/Peach/自研蓝牙发包器的模糊测试选定目标函数。

## 利用步骤

1. 查手册 `REMAP_ADR0`，确认 0 地址重映射区域（0x2 → SysRAM1 0x07FC0000–0x07FC3FFF），在 IDA 中定位 `_Vectors` 异常向量表。
2. 读向量表第 16+1 项（IRQ #1）得到 `rwble_isr`；对照手册中断表确认 `LE_RX_IRQn` 为收包完成中断。
3. 在 `rwble_isr` 中确认 `BLE_RXINTSTAT_BIT` 分支与 `dlg_rx_isr` 调用，向下跟到 `lld_evt_rx` 与 `ke_event_set(5)`。
4. 找到 `lld_evt_init` 中注册的 #5 事件回调 `lld_evt_deffered_elt_handler`，确认其用 `ke_msg_alloc(0x200, ...)` 发送包消息。
5. 分别跟踪 msg_id 0x200 的两个处理函数：广播包看 `llm_0x200_id_handler` 的 AdvA 匹配与 `rxheader` 类型分发；数据包看 `llc_0x200_id_handler` 的 LLID 分发。
6. 数据 PDU 继续沿 0x100→0x806 消息到 `hci_acl_data_rx_handler`，审计 L2CAP length/cid 的解析与拷贝；控制 PDU 审计 `llc_cntl_rcv` 的 opcode 表；最后进入 0xa01/gattc 的 ATT 回调表。
7. 逐层标注污点字段（rxheader 长度、L2CAP length、ATT code/长度/偏移），检查「外部可控 → 是否校验 → 分配/拷贝/循环边界」；对可疑函数用 Unicorn 模拟或真实设备发包做 fuzz 验证。

## PoC

无 PoC（原文为逆向与漏洞挖掘方法论，未给出可执行利用）。定位特征示意：

```c
// IRQ#1 -> rwble_isr 中的收包分支（SDK 源码可对照）
__BLEIRQ void rwble_isr(void) {
    uint32_t irq_stat = ble_intstat_get();
    if (irq_stat & BLE_RXINTSTAT_BIT) {     // 收包中断
        ble_intack_clear(BLE_RXINTSTAT_BIT);
        dlg_rx_isr();                       // -> lld_evt_rx_isr -> lld_evt_rx
    }
}
```

## 变体与关联

- 原文顺带列出的挖掘点均未证明最终危害，按规则不单独成卡：`llm_con_req_ind` 未校验包长就按 `llm_pdu_con_req_rx` 结构体访问（越界读原语）；`l2cc_pdu_unpack` 中 0x10 字节定长拷贝与单字节溢出因接收结构多分配 0x4C 字节而不可利用；ATT 回调 `sub_7F0FC44` 按包内 16 位字段循环拷贝、源侧可能越界读，主要落在 DoS 面。
- 同类方法：[[code-analysis-reverse-firmware-stm32-hal-function-identification]]（寄存器/位域识别固件函数）；后续用 Unicorn/Qiling 仿真 + AFL 的路线可参考固件仿真类卡片。
- 同系列互补：[[code-analysis-reverse-firmware-da14531-symbol-task-msghandler-automation]]（ROM dump + 厂商符号 + Unicorn 参数追踪，自动化恢复 RTOS 任务与 ke_msg_alloc 消息回调网络；其消息交叉引用可直接用于本篇收包链上 0x200/0x100/0x806/0xa01 各处理函数的定位）。
- 该文章为 DA14531 固件逆向系列第 3 篇，前作侧重固件加载与函数识别，本篇聚焦协议栈收包数据流。

## 检测与防御

- 对固件开发者：收包路径所有长度字段（rxheader 长度、L2CAP length、ATT 字段）必须与实际缓冲长度交叉校验；分配与拷贝以实测包长为界，ATT/LL 回调循环加剩余长度检查；对畸形包返回错误而非继续解析。
- 对防御方/检测：该流程用于审计 BLE 协议栈，防护包括对协议栈做持续 fuzz、启用链路加密与配对、限制可连接/广播来源；可利用 BLE 嗅探/异常包检测发现超长 length 字段、畸形 LL_CONNECT_REQ、异常 ATT opcode 等攻击特征。
- 对研究流程：定位到的入口函数可直接作为 AFL/Peach harness 的目标，配合 Unicorn 模拟绕过硬件依赖。
