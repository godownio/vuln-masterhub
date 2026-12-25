---
id: iot-hardware-optical-provisioning-screen-blink-photoresistor-arduino-pulse-decode
title: 光波配网光学侧信道：光敏电阻 + Arduino 采集屏幕黑白闪烁脉宽（长亮=1、短亮=0、黑为分隔），解码出 Wi-Fi SSID/密码与 app IP/端口
type: scenario
domain: iot
path: iot/hardware
technique: optical-provisioning-screen-blink-pulse-width-photoresistor-arduino
tags:
- iot
- hardware
- side-channel
- optical
- photoresistor
- arduino
- provisioning
- wifi-credentials
- pulse-width
- protocol-reverse
- serial
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T15:14:57+08:00'
  notes: 已对照原文全文与 9 张图核对：图01 app 配网流程（绑定并设置→输入 Wi-Fi 密码→长按至蓝灯闪烁→放置到屏幕中央虚线区域→蓝格子边框黑/白闪烁、光波入网需要 1-2 分钟）、图02 设备背面小孔、图03/04 光敏电阻与 DO/AO 模块、图05 Arduino 接线、图06/07/08 时序图与编码假设、图09 解码标注（0e/08 长度、c0a80189=192.168.1.137）均与卡一致；Arduino 采样程序、PHP 解码逻辑（1 且 >150ms 记 1）、32 字节字段结构（ac 标志/0e SSID/08 密码/c0 a8 01 89 IP/22 a0 端口 8864/01 校验）与原文一致；产品/厂商/App 名与示例 SSID 明文、同类产品名均未入卡（示例 SSID 仅以十六进制字节保留）。dedup 排除自身后无 likely_duplicate（其余 new）。未在本机复现。
url: /docs/iot/hardware/iot-hardware-optical-provisioning-screen-blink-photoresistor-arduino-pulse-decode/
draft: false
kb_aliases:
- 光波入网
- 屏幕闪烁配网
- 光敏电阻 配网 凭据窃取
- 可见光 配网 协议逆向
- Arduino 光敏电阻 脉宽解码
- 智能按键 光波 配网
- screen blink provisioning
- optical provisioning side channel
---

## 一句话结论

某智能下单按键类硬件采用「光波入网」配网：手机 app 在屏幕中央用黑白块闪烁把 Wi-Fi SSID、密码、手机 IP 与 app 监听端口传给设备；用光敏电阻模块 + Arduino（DO 输出接数字口，亮/暗跳变时记录时间差）对准屏幕即可采到「1/0 + 时长」的时序，按「亮的脉宽携带数据（长亮=1、短亮=0）、黑只是分隔」的编码还原出 256 位（32 字节）数据：`0xac` 标志 + 长度 + SSID + 长度 + 密码 + 4 字节 IP + 2 字节端口 + 1 字节校验，从而在设备旁以光学方式窃取 Wi-Fi 凭据与 app 的 IP/端口。

## 原理

- **场景**：该硬件是类似「一键下单按钮」的小设备，日常独立连 Wi-Fi 并下单，只在首次绑定/改配置时与手机 app 配合。配网不是蓝牙，而是「光波入网」：app 依次引导「绑定并设置」→ 输入 Wi-Fi 密码 → 长按设备至蓝灯闪烁 → 把设备正面朝上放到屏幕中央虚线区域 → 屏幕中央区域不规律黑白闪烁（蓝格子边框，提示「光波入网需要 1-2 分钟」）；闪完设备灯变绿即入网成功，随后绑定商品。设备背面有一个小孔，应为光信号接收窗。
- **为什么用屏幕闪烁**：屏幕黑白块是设备可通过光电元件直接读取的物理信道；app 用闪烁把 Wi-Fi 名、密码（很可能还有手机 IP，否则扫描整个网段再连接不会那么快）传给尚未联网的设备。
- **采集硬件**：光敏电阻模块（DO 数字开关量：光照强度过阈值输出低/高；AO 为模拟电压输出）。DO 接 Arduino 数字口（文中接 D10），VCC/GND 对应连接。Arduino 程序在每次电平变化时用 `millis()` 计算间隔，串口输出 `1\t<间隔ms>`（高电平 = 光照未过阈值 = 黑）或 `0\t<间隔ms>`（低电平 = 光照过阈值 = 白）。
- **脉宽编码（关键推理）**：采样数据只有两种时长：约 50ms 与约 200ms，且 200ms 只出现在「1（白）」上、「0（黑）」全是 50ms 左右。最初「黑白直接对应 1/0、显示时长为数据长度」的假设不成立；改为「只有白的宽度携带数据、黑只是分隔」：4 个单位的白（约 200ms）= 比特 1，1 个单位的白（约 50ms）= 比特 0。
- **解码结果**：按该规则，每行 `1` 且时长 >150ms 记 1、否则记 0，得到 256 位（可被 8 整除）→ 32 字节，十六进制：
  `ac 0e 54 50 2d 4c 49 4e 4b 5f 43 33 32 41 44 45 08 31 31 31 31 31 31 31 31 c0 a8 01 89 22 a0 01`
  - `ac`：首位标志位（不同设备/SSID/密码下始终不变），设备读到它开始解析后续数据并入网；
  - `0e`（14）：SSID 长度；随后 14 字节 ASCII 为 Wi-Fi 名（原文示例为某路由器默认 SSID）；
  - `08`（8）：密码长度；随后 8 字节为 Wi-Fi 密码（原文示例 `11111111`）；
  - `c0 a8 01 89`：手机 IP（192.168.1.137）；
  - `22 a0`：app 本地监听端口（大端 8864），设备入网后按此 IP:端口回连 app；每次入网端口 +2，app 重启后重置为 8864；
  - 末字节 `01`：数据校验位（数据相同则相同，任一数据变化则变化；具体算法原文未给出）。
- **其它变量**：原文称还可能是 app 版本、系统类型（iOS/Android）、MAC、时间、网络流量等，可通过提交不同 payload 对比差分确定。
- **为什么成立**：屏幕闪烁是公开可见的物理信道，配网数据未加密且编码规则简单（脉宽），旁侧一个几元的光敏电阻就能把屏幕内容变成串口时序。

## 触发条件

- 设备采用屏幕闪烁（光波）配网，且配网过程中屏幕中央黑白块可见（无遮挡、无强环境光干扰）。
- 攻击者/分析者能在配网时把光敏元件（或摄像头）对准屏幕，并用单片机记录亮暗跳变时序。
- 光敏模块阈值可调且屏幕黑白对比足够，能稳定区分亮/暗。

## 利用步骤

1. 硬件连接：光敏电阻模块（DO 输出）+ Arduino（文中 Pro Micro）：VCC→VCC、GND→GND、DO→D10。
2. 烧录采集程序：每次 `digitalRead` 电平变化时输出 `1/0` 与 `millis()` 差值（HIGH=黑→0，LOW=白→1）。
3. 在手机 app 重新进入绑定流程、输入 Wi-Fi 密码，直到提示把设备放到屏幕中央；把感光头对准屏幕中央，开始入网后把串口输出保存为 data.txt。
4. 观察时序：亮/暗各只有两种时长（约 50ms / 约 200ms），且长时长只出现在白（1）上 → 得出「白脉宽携带数据、黑为分隔」的编码假设（4 单位白=1、1 单位白=0）。
5. 写脚本解码：逐行取 `1` 且时长 >150ms 记 1，否则记 0；拼接后按 8 位一字节转 ASCII/十六进制（原文用 PHP 脚本）。
6. 对照结果解析字段：首字节标志、长度前缀 + SSID、长度前缀 + 密码、4 字节 IP、2 字节端口、1 字节校验；多次入网可观察端口 +2 与校验位变化。
7. 确认未知字段：差分法——改变密码/SSID/设备/系统等 payload 重复采集，比较哪些字节随之变化。

## PoC

无 PoC（原文为硬件实验与数据处理脚本）。关键要素：

```text
# Arduino 采集（原文）
int value = digitalRead(10);
if (value != stat) {
  curTime = millis();
  stat = value;
  if (stat == HIGH) { Serial.print("0\t"); Serial.println(curTime-startTime); startTime = curTime; }  // HIGH = 黑
  else              { Serial.print("1\t"); Serial.println(curTime-startTime); startTime = curTime; }  // LOW  = 白
}
```

```text
# 串口采样片段（1=白 0=黑；第二列为持续毫秒）
1  50
0  49
1  201
0  48
1  200
0  49
...

# 解码（原文 PHP 思路）：只处理 1，>150ms 记 1，否则记 0
if ($arr[0] == "1") { $ret .= ($arr[1] > 150) ? "1" : "0"; }

# 256 位 -> 32 字节（十六进制）
ac 0e 54 50 2d 4c 49 4e 4b 5f 43 33 32 41 44 45 08 31 31 31 31 31 31 31 31 c0 a8 01 89 22 a0 01
   |  |  <-------- 14 字节 SSID（ASCII）-------->  |  <---- 8 字节密码 ----> <-- IP --> <-端口-> 校验
  flag len14                                     len8                     192.168.1.137 8864
```

说明：原文示例 SSID/密码/IP 为作者测试环境数据，未在本机复现。

## 变体与关联

- 同主题（配网凭据泄露）不同信道：[[iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak]]（UDP 广播/语音配网泄露 userid/token/Wi-Fi 凭据）、[[iot-protocol-ble-gatt-write-handle-gatttool-replay]]（BLE 配网写入）。
- 硬件采集/协议逆向同类：[[iot-hardware-logic-analyzer-custom-sync-data-frame-password]]（逻辑分析仪抓自定义同步串行协议解口令）、[[iot-hardware-saleae-logic-uart-decode]]。
- 变体：用摄像头（高帧率录像）替代光敏电阻也能采到闪烁时序；编码可能是脉宽（如本例）或曼彻斯特等其它线码；未知字段用差分法（改变 payload 重复采集）确定。
- 边界：需要屏幕可见、阈值调好；强光/反光会影响判读；校验算法原文未给出。

## 检测与防御

- 检测：设备配网时屏幕出现高频黑白块闪烁（配网 UI 特征）；配网阶段设备附近出现对准屏幕的光敏元件/摄像头；配网数据未加密、含明文 SSID/密码的定长字段（可用设备固件/协议分析确认）。
- 防御：配网凭据加密传输（会话密钥 + 签名）而非明文闪烁；缩短光波配网时长/限定近距离；配网时提示用户注意周围环境；设备端加按键确认或绑定令牌防重放；对配网协议字段做长度与校验验证。
- 研究价值：证明「屏幕闪烁→设备光敏接收」类配网是可视物理信道，配网凭据可被近距离光学窃取，也便于对该类设备做协议逆向。
