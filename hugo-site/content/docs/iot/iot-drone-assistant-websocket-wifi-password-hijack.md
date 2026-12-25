---
id: iot-drone-assistant-websocket-wifi-password-hijack
title: 某无人机桌面助手本地 WebSocket 服务无鉴权（19870 端口监听全网卡、硬编码 AES 仅作协议加密）：SetPasswordEx 改热点密码 + DoRebootWifi 重启，独占劫持无人机
type: scenario
domain: iot
path: iot
technique: drone-assistant-websocket-wifi-password-hijack
tags:
- iot
- drone
- websocket
- unauth
- hardcoded-key
- wifi
- wifi-psk
- hijack
- aes
- local-service
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:44:38+08:00'
  notes: 已对照原文与图 03/04/08/09/10/11-15 核对：桌面助手 19870 端口 WebSocket 无鉴权、监听全网卡；/general 解密后取 FILE 哈希 1d9776fab950ec3f441909deafe56b1226ca5889；向 /controller/wifi/<哈希> 下发 SetPasswordEx VALUE 12345678 得 SUCCESS，再发 DoRebootWifi 重启 Wi-Fi 模块；手机以新密码连上热点、拔 USB 后独占控制。图 08 JSON 的 APP_VERSION 1.1.6 与 14 个服务 URL、原文结论四条根因均一致；图文显示 11/12 的密码标注疑互换，不影响卡内步骤。已按匿名化清理正文中一条含厂商产品线的服务路径，复查卡内无品牌/型号/厂商名。affected_versions 按仅目标实测版本（助手 1.1.6、固件 V01.00.0600）清除留空。dedup 仅自身自比，余为 related 非同链。cve [] 正确；未实测复现。
url: /docs/iot/iot-drone-assistant-websocket-wifi-password-hijack/
draft: false
kb_aliases:
- 无人机助手 WebSocket 劫持
- 19870 端口 WebSocket 无鉴权
- SetPasswordEx 改 Wi-Fi 密码
- DoRebootWifi 重启 Wi-Fi 模块
- /controller/wifi 接口
- 无人机热点密码篡改
- drone assistant websocket hijack
---

## 一句话结论

某无人机的桌面助手应用在本机起一个监听所有网卡的 WebSocket 控制服务（19870 端口），报文只用硬编码 AES 密钥"加密"而无任何鉴权；能触达该端口的攻击者从 `/general` 取到文件哈希后，向 `/controller/wifi/<哈希>` 下发 `SetPasswordEx` 改掉设备 Wi-Fi 热点密码，再发 `DoRebootWifi` 重启 Wi-Fi 模块，把原用户的手机/遥控器踢下线；攻击者用新密码连上热点即独占控制无人机。

## 原理

- 桌面助手（经 USB 连机做固件升级、改 Wi-Fi 设置等）内嵌 WebSocket 服务器（19870 端口），监听所有网络接口，助手连接设备期间持续开放；原文结论第 1 条即"WebSocket 服务器会监听所有的网络接口"。
- 1.1.6 起 WebSocket 报文加了 AES 加密，但密钥硬编码在客户端 DLL 里（请求、响应各一把十六进制字符串密钥），只能算弱消息加密：拿到客户端安装包即可还原密钥、自行构造合法报文——加密只是协议格式，不构成认证。
- 服务端没有授权机制：接口按 `/general` 响应里的 `FILE` 哈希拼路径（如 `/controller/wifi/<FILE>`、`/controller/config/user/<FILE>`、`/controller/nfz_upgrade/<FILE>`、`/controller/upgrade/<FILE>`、`/controller/flight_record/<FILE>` 等），任何能连到端口的客户端都能调用。
- `/controller/wifi/` 服务的 `SetPasswordEx`（`VALUE` 为新密码）直接修改设备 Wi-Fi 热点密码，`DoRebootWifi` 重启 Wi-Fi 模块使其生效。
- 设备热点为 WPA2 PSK、同一时刻只允许一个用户连接：改密码并重启后原控制端断连，攻击者以新密码连上；USB 线拔掉后设备只由攻击者手机控制。
- 原文总结的根因：WebSocket 服务器监听所有接口、硬编码密钥的弱加密、接口无授权、机密信息无额外保护。

## 触发条件

- 受害者电脑上助手应用正连接设备（19870 端口开放，可用端口开启时刻判断连接窗口）；
- 攻击者能触达该 19870 端口（已感染受害者主机，或网络可达；原文称默认防火墙设定下在有线/公共无线网络均可执行）；
- 目标设备由该助手经 Wi-Fi 管理（原文称对所有用该助手适配的、Wi-Fi 管理的机型均可行）；
- 攻击者掌握协议加解密（硬编码密钥可自行逆向，见关联卡）。

## 利用步骤

1. 确认助手应用已连接设备、19870 端口开启。
2. 连 ws://victim:19870/general，解密响应取 `FILE` 哈希（原文示例 1d9776fab950ec3f441909deafe56b1226ca5889）。
3. 连 ws://victim:19870/controller/wifi/<FILE>，发 `{"SEQ":"12345","CMD":"SetPasswordEx","VALUE":"12345678"}`，收到 `{"ERROR":"SUCCESS","SEQ":"12345"}`。
4. 发 `{"SEQ":"12345","CMD":"DoRebootWifi"}` 重启 Wi-Fi 模块，收到 `{"ERROR":"SUCCESS","SEQ":"12345"}`。
5. 手机用新密码连接设备热点，接入成功。
6. 受害者拔掉 USB 后原用户无法重连，攻击者手机上的控制 App 独占设备，劫持完成。

## PoC

```text
# 1) /general 解密响应中的 "FILE" 字段（示例）
#    ws://victim:19870/general  ->  "FILE": "1d9776fab950ec3f441909deafe56b1226ca5889"

# 2) 改热点密码
#    ws://victim:19870/controller/wifi/1d9776fab950ec3f441909deafe56b1226ca5889
{"SEQ":"12345","CMD":"SetPasswordEx","VALUE":"12345678"}

# 3) 重启 Wi-Fi 模块使修改生效
{"SEQ":"12345","CMD":"DoRebootWifi"}
```

原文用改造过的 wsdump 脚本（加解密）交互：`/general` 解密后可见 APP_VERSION 1.1.6、FILE 哈希与服务 URL 列表（/adsb/log、/controller/appreciation、/controller/config/user、/controller/flight_record、/controller/module_activate、/controller/nfz_upgrade、/controller/simulator、/controller/upgrade、/controller/user_feedback、/controller/vision_calibration、/controller/vison_simulator、/controller/wifi 等，均带 FILE 哈希后缀）。两条命令发出后手机连上热点即完成劫持；原文公开了改造后的 wsdump 与利用脚本。

## 变体与关联

- 协议加密还原步骤见 [[code-analysis-reverse-websocket-aes-cbc-hardcoded-key-wsdump]]。
- 同类本地服务无鉴权：[[web-generic-websocket-vmware-fusion-amsrv-launchguestapp-guest-rce]]、[[web-generic-cors-vmware-fusion-amsrv-local-api-info-leak]]。
- 边界：改 Wi-Fi 密码会让原用户断连（可能被察觉）；攻击需要 19870 端口可达；原文未给 CVE 编号。

## 检测与防御

- 检测：助手连接期间对 19870 端口的非本机/异常来源连接；本机非助手进程连 127.0.0.1:19870；Wi-Fi 密码无故变更或 Wi-Fi 模块重启日志。
- 防御：WebSocket 服务只绑 127.0.0.1 并做来源校验；引入真正的认证（会话 token/口令、Origin 校验）；不以硬编码密钥代替认证；改 Wi-Fi 等敏感设置需设备侧确认；主机防火墙限制 19870 端口。
