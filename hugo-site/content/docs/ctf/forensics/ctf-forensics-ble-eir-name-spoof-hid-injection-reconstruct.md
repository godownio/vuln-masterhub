---
id: ctf-forensics-ble-eir-name-spoof-hid-injection-reconstruct
title: BLE 流量取证：EIR 设备名/MAC 伪装识别与 HID 键盘注入命令还原（伪装耳机+影子管理员）
type: scenario
domain: ctf
path: ctf/forensics
technique: ble-pcap-eir-spoof-hid-injection-forensics
tags:
- ctf
- forensics
- ble
- bluetooth
- hid
- keyboard-injection
- spoofing
- pcap
- tshark
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:25:26+08:00'
  notes: 已对照原文 Q65-Q73 与本地可读图核对：抓包接口 COM3-3.6、tshark -T json 导出+正则 btcommon.eir_ad.entry.device_name、伪装名 Flipper_123all 与被冒充耳机 QQ_WF_SP8OON、首次出现 UTC+0 换算、制造商数据 0x0701434839313430、注入命令 net user qianqianwoaini$ /add 与 rundll32 伪蓝屏均与原文一致（Q66-73 结果图为外链未本地化，按正文核）。HID report 逐键解析为通用方法，原文只写“手动提取 cmd 命令”、未展示 report 解析细节，卡片标 medium confidence 合理；与 iot-vehicle-bluetooth-hid-keyboard-spoofing（攻击视角）、USB HID 注入卡非同链。未复跑 pcap。
url: /docs/ctf/forensics/ctf-forensics-ble-eir-name-spoof-hid-injection-reconstruct/
draft: false
kb_aliases:
- BLE 蓝牙流量取证
- Flipper 伪装耳机
- 蓝牙 HID 键盘注入
- EIR device_name 提取
- 蓝牙 MAC 伪装
- 影子账户远程创建
---

## 一句话结论

BLE 广播中的 Device Name（EIR）完全由设备自行填写且无认证，攻击者可用 Flipper Zero 等设备把名称/MAC 改成受害者耳机的名称以骗取信任，再以 HID 键盘身份向电脑注入按键；用 tshark 把 BLE pcapng 导出 JSON、按 `btcommon.eir_ad.entry.device_name` 提取并比对改名前后设备名与地址、结合首次出现时间与制造商数据，配合 HID keyboard report 解出的按键序列，即可完整重建"伪装耳机→键盘注入创建影子管理员/伪造蓝屏"的攻击链。

## 原理

- **BLE 广播字段可任意伪造**：GAP 广播（ADV_IND 等）携带 Flags、Local Name、Manufacturer Specific Data 等 EIR 条目，内容由广播设备自行决定，没有芯片级认证；地址也分公共地址/随机地址，可被修改。因此攻击设备能伪装成受害者已有的耳机名（如 QQ_WF_SP8OON 之类）与相近地址，诱导电脑把它当成熟设备。
- **HID 键盘是本地可信输入**：若主机允许蓝牙 HID（HOGP）键盘配对或此前已信任同类设备，攻击设备可建立 HID over GATT 连接，发出的 keyboard report 会进入系统输入队列，等同于有人在物理键盘上打字。攻击者因此可以远程执行命令行操作，例如创建以 `$` 结尾的隐藏账户、加入管理员组、用 `rundll32 url.dll,FileProtocolHandler` 打开伪造蓝屏页面。
- **pcap 为什么能还原**：由蓝牙 sniffer（如串口嗅探器，接口形如 COM3-3.6）抓取的 pcapng 保留完整广播与连接报文，包含每次广播的 EIR 名称、Bluetooth Address、Manufacturer Specific Data 和时间戳；HID 连接建立后，ATT Handle Value Notification 中的 keyboard report 按 HID Usage ID 编码按键序列。攻击设备在伪装过程中改名/改地址的前后状态都能在抓包中对比。
- **时间线索**：pcap 时间戳常为抓包机本地时区，题目要求 UTC 时需减去时区偏移（如 UTC+8 减 8 小时），"首次出现伪装名称"的时刻即设备开始冒充的时间。

## 触发条件

- 已取得 BLE sniffer 抓取的 pcapng（含广播与 HID 连接流量）或主机蓝牙日志。
- 攻击者使用可修改名称/MAC 并支持 HID 的 BLE 设备（Flipper Zero 及类似固件），受害机曾配对同名耳机或允许 HID 键盘自动连接。
- 攻击已实际发生（存在注入的 HID 报告或主机侧账号/进程痕迹），取证目标是把流量与主机证据关联起来。

## 利用步骤

1. 导出可读格式：`tshark -r BLE.pcapng -T json > BLE.json`（大文件可按帧过滤后再导出）。
2. 提取全部广播设备名并去重：正则 `"btcommon\.eir_ad\.entry\.device_name":\s*"([^"]+)"`，得到设备名集合；对比正常耳机名与可疑名（如 Flipper_123all）。
3. 按 Bluetooth Address 追踪可疑设备：找出它把 EIR 名称改成受害者耳机名前后的两段记录，记录原 MAC 与伪装后 MAC（题面常要求 md5(原MAC_新MAC) 形式固定证据）。
4. 查该设备伪装名称的首次出现时间，按题目要求换算 UTC；再查 Manufacturer Specific Data 字段（如 0x0701434839313430）确认设备型号/厂商线索。
5. 过滤 HID 键盘相关流量（HID Control/Interrupt 通道上的 ATT 通知或 L2CAP 帧），把 keyboard report 的按键 Usage ID 按 HID 键位表映射为字符/功能键，还原注入的命令文本。
6. 与主机证据交叉验证：`net user <名>$ <密码> /add`、`net localgroup administrators <名>$ /add`、`rundll32 url.dll,FileProtocolHandler <伪造蓝屏URL>` 等命令是否出现在账号库、进程创建日志或浏览器历史中。

## PoC

```python
# 提取 BLE pcapng 中所有 EIR 设备名（tshark -r BLE.pcapng -T json > BLE.json 之后）
import re
pattern = re.compile(r'"btcommon\.eir_ad\.entry\.device_name":\s*"([^"]+)"')
names = set()
with open('BLE.json', encoding='utf-8') as f:
    for line in f:
        names.update(pattern.findall(line))
print(sorted(names))
```

```text
# 查某设备名首次出现的时间（UTC 需按抓包时区换算）
tshark -r BLE.pcapng -Y 'btcommon.eir_ad.entry.device_name == "QQ_WF_SP8OON"' \
  -T fields -e frame.time -e btle.advertising_address | head
```

## 变体与关联

- USB 版：BadUSB/Rubber Ducky 直接枚举为 USB HID 键盘，取证对应 USB 设备日志与 HID 抓包。
- 手机/车机版：Android 手机或车机把蓝牙键盘当本地输入，未授权配对后可注入按键（车机场景已有独立卡）。
- 名称克隆也可只用于钓鱼配对（弹出“已连接”提示），不一定注入 HID；此时取证重点是同名设备与地址变化。
- HID 键位映射可参考 USB HID keyboard 用法表卡，BLE HOGP 的 report 结构与 USB HID 一致。

## 检测与防御

- 不使用时关闭蓝牙；禁止 HID 键盘"免确认自动连接"，新 HID 设备必须人工确认；对已配对设备建立白名单并校验地址。
- 监控主机侧异常：短时间内新建隐藏本地账户、加入管理员组、`rundll32` 打开外部 URL、全屏伪蓝屏页面。
- 流量侧：对 BLE 抓包做设备名/MAC 变化基线告警，发现设备名与地址不匹配（同名不同 MAC）立即排查。
- 终端安全软件可对蓝牙 HID 设备接入与键盘注入行为做审计与拦截。
