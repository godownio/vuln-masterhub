---
id: iot-protocol-rfcomm-android-hci-snoop-replay
title: Android HCI snoop log 抓手机 App 与设备的经典蓝牙 RFCOMM 明文：SDP 枚举 Serial Port(0x1101) 服务的 channel 后，用 AF_BLUETOOTH/SOCK_STREAM/BTPROTO_RFCOMM 连 (mac, channel) 重放控制数据包
type: scenario
domain: iot
path: iot/protocol
technique: rfcomm-android-hci-snoop-packet-replay
tags:
- iot
- bluetooth
- rfcomm
- hci-snoop
- replay
- android
- protocol-reverse
- sdp
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:27+08:00'
  notes: 已对照原文蓝牙 RFCOMM 段核对：Android HCI snoop log、sdptool records 两条 Serial Port(0x1101) 服务 channel 3/9、Python AF_BLUETOOTH/SOCK_STREAM/BTPROTO_RFCOMM 连 (mac,9) 重放三组载荷、Kaitai 解析 packet_size=11/command_id=2319/argument_id=2317 与原文一致；打印文本设备名已用 <target> 占位；无厂商/型号/FCC ID/域名/作者名；dedup 仅 related；未本地复现。
url: /docs/iot/protocol/iot-protocol-rfcomm-android-hci-snoop-replay/
draft: false
kb_aliases:
- 蓝牙 RFCOMM 抓包重放
- HCI snoop log RFCOMM
- Bluetooth HCI snoop 重放
- AF_BLUETOOTH RFCOMM Python
- sdptool records 服务枚举
- 经典蓝牙明文重放
---

## 一句话结论

Android 开发者选项的 “Bluetooth HCI snoop log” 会记录手机与经典蓝牙设备之间的全部 HCI 数据，手机 Host 生成的应用层明文由此可直接看到；先用 `sdptool records <mac>` 从 SDP 记录里找到 Serial Port（0x1101）服务的 RFCOMM channel（原文两条记录为 channel 3 和 9，App 实际用 9），再用十几行 Python `socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)` 连接 `(mac, 9)` 按原字节发送即可重放设备控制指令（原文回放灯效亮度包成功）。

## 原理

- 经典蓝牙（BR/EDR）中 RFCOMM 是运行在 L2CAP 之上的串口仿真协议；手机与设备在某个 RFCOMM 信道（channel）上建立字节流。信道号由设备的 SDP 服务器公布，`sdptool records <mac>` 会列出每条服务的 UUID、协议栈（L2CAP→RFCOMM→channel）与 profile（Serial Port 0x1101）。
- App 发给设备的指令在手机 Host 侧是明文，经 HCI 交给 Controller 才由空口发出；HCI snoop 记录的是 Host↔Controller 之间的 HCI 流量（ACL 数据），所以在手机上就能看到 RFCOMM 承载的明文字节，不需要空口嗅探或破解配对后的链路加密。
- 与 BLE 的 GATT 是两套东西：BLE GATT 是 ATT 特征值读写；这里 classic RFCOMM 是串口流上的自定义二进制协议，需要自己解析包结构。
- 为什么能重放：对端只按收到的字节流处理应用层数据包，不区分发送方是官方 App 还是任意本机程序；已知 channel 与包格式即可重放。
- 原文还原的包结构（反汇编 `libpairing.so` 配合 `nm`）：header = `unknown`（01 01）+ `packet_size` + `protocol_version` + `command_id` + `arguments_size`；随后是 argument 数组，每项含 `argument_id`、`argument_size`、`argument_data`。字段值按作者用 Kaitai Struct 的 `.ksy` 解析确认。

## 触发条件

- Android 手机开启 “Bluetooth HCI snoop log” 并能导出日志（开发者选项；一般需 Root/ADB 取文件）。
- 目标设备使用经典蓝牙 RFCOMM 服务（SDP 里可见 Serial Port 0x1101 服务，channel 可枚举），且测试手机能与设备建立 RFCOMM 连接（已配对/可配对）。
- 需要重放的控制动作能在操作 App 时被 HCI 日志捕获到该报文。

## 利用步骤

1. Android 开发者选项开启 “Enable Bluetooth HCI snoop log”，关闭重开蓝牙后操作 App 触发与设备的往返（原文让设备发光并按下按钮）。
2. 导出 HCI 日志用 Wireshark 打开，过滤 ACL/RFCOMM，查看信道号与原始字节。
3. `sdptool records <mac>` 枚举服务确认 RFCOMM channel（原文两条 Serial Port 服务：channel 3、channel 9；App 用 9）。
4. 取出要重放的 App→设备应用层字节（原文亮度控制包：`01 01 00 0b 01 09 0f 00 06 09 0d 00 02 01 0c`，末字节分别改为 `42`、`00` 得到另外两包）。
5. 用 Python 打开 `AF_BLUETOOTH`/`SOCK_STREAM`/`BTPROTO_RFCOMM`，`s.connect((mac, 9))`，逐包 `send()`（原文 3 包 × 2 轮、每包间隔 1 秒），观察设备反应（原文灯光按预期响应）。
6. 按 header/argument 结构解析各字段：原文解析出 command_id 2319、arguments_size 6、argument_id 2317、argument_size 2、argument_data `01 0c`（第二字节为亮度值）；再结合 `nm`/命令分派表把 command_id 映射到功能。

## PoC

原文回放脚本（打印文本中的设备名以占位符替换）：

```python
#!/usr/bin/env python3
import socket, time, sys

if __name__ == "__main__":
    payloads = [b"\x01\x01\x00\x0b\x01\x09\x0f\x00\x06\x09\x0d\x00\x02\x01\x0c",
                b"\x01\x01\x00\x0b\x01\x09\x0f\x00\x06\x09\x0d\x00\x02\x01\x42",
                b"\x01\x01\x00\x0b\x01\x09\x0f\x00\x06\x09\x0d\x00\x02\x01\x00"]

    if len(sys.argv) != 2:
        print("Usage: {} <mac>".format(sys.argv[0]))
        exit(-1)

    mac = sys.argv[1]

    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)

    print("Connecting to <target> ({})".format(mac))
    try:
        s.connect((mac, 9))
    except:
        print("Error while connecting to {}".format(mac))
        exit(-1)

    for i in range(2):
        for payload in payloads:
            s.send(payload)
            time.sleep(1)

    s.close()
    print("Done")
```

包结构（原文 Kaitai 解析结果）：

```text
[-] [root]
  [-] header
    [.] unknown = 01 01
    [.] packet_size = 11
    [.] protocol_version = 1
    [.] command_id = 2319
    [.] arguments_size = 6
  [-] arguments
    [-] argument (1 = 0x1 entries)
      [-] 0
        [-] argument_header
          [.] argument_id = 2317
          [.] argument_size = 2
        [.] argument_data = 01 0c
```

## 变体与关联

- 关联 [[iot-protocol-ble-android-hci-btsnoop-capture]]：同为 Android HCI snoop log 抓包，该卡针对 BLE/ATT（btsnoop 格式、日志路径）；本卡是经典蓝牙 RFCOMM 的明文解析与重放。
- 关联 [[iot-protocol-ble-gatt-write-handle-gatttool-replay]]：BLE GATT 句柄重放（另一套协议栈）。
- 关联 [[binary-pwn-stack-arm32-rfcomm-cmd-perso-memcpy-rop-strb-system]]：同一 RFCOMM 通道上进一步利用 cmd_perso 命令解析的栈溢出做 ROP。
- 变体：在 Linux/BlueZ 主机上同样可用 `AF_BLUETOOTH` 发送；无配对记录时先 `bluetoothctl` 配对/信任。
- 变体：HCI log 看不到空口加密的 PHY 细节；BLE 空口可改用专用 sniffer，经典蓝牙则通常走 Host 侧日志最省事。
- 变体：若日志里没直接给信道号，可在 L2CAP `Information Request`/`Connection Request` 里看 PSM 3（RFCOMM）后的 channel 协商。

## 检测与防御

- 设备侧不能把“来自已配对链路”当作可信：RFCOMM 应用层控制包应加认证/挑战应答/防重放（序列号、nonce、时间窗），尤其写配置、重置、读密钥类命令。
- 敏感命令单独授权并记审计日志；限制可配对时间窗/配对人机交互。
- 手机侧：HCI snoop 是调试功能，企业环境可用策略禁用开发者选项与蓝牙日志；App 对控制流量做端到端加密/签名。
- 检测：设备侧异常高频重复 RFCOMM 控制包、同一 MAC 频繁重连；手机侧对开发者选项/蓝牙日志开启的合规检查。
