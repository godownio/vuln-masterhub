---
id: iot-protocol-smart-home-cloud-userid-single-factor-sequential-enumeration-hijack
title: IoT 云平台按 userid 判身份 + 9 位顺序可枚举 userid：请求带 userid/deviceid/token/action 四元组但云端只信 userid（不校验一致性）→ 枚举 userid 即可身份劫持任意控制设备/看聊天记录，分享后宿主无法取消
type: scenario
domain: iot
path: iot/protocol
technique: smart-home-cloud-userid-identity-trust-sequential-enumeration
tags:
- iot
- smart-home
- cloud
- userid
- idor
- enumeration
- token
- identity-hijack
- access-control
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:50:48+08:00'
  notes: 已对照原文与图 01/05/06/07/08 核对：四元组 userid/deviceid/token/action、云端按 userid 判身份、9 位顺序 userid 示例、分享后宿主不可取消等均与原文一致；核对图引时修正『图 05/06/09』为『图 05/06』（图 09/10 为局域网交互图）；原文无枚举脚本，卡内已注明依赖原文表述（未实测）
url: /docs/iot/protocol/iot-protocol-smart-home-cloud-userid-single-factor-sequential-enumeration-hijack/
draft: false
kb_aliases:
- 智能家居身份劫持
- userid 枚举
- 云端 userid 校验
- 四元组校验 userid deviceid token action
- 音箱身份劫持
- 子设备提权
- 分享劫持
- 智能家居 身份凭证
---

## 一句话结论

智能家居云端在「应用/设备 → 云端」请求里带 `userid`、`deviceid`、`token`、`action` 四元组，但如果云端把 userid、deviceid、token 中的某一个（原文厂商 A 音箱：**userid**）直接当成用户身份，而不做严格的一致性校验（userid↔token 是否一致、用户身份与设备列表是否绑定），就会出现身份劫持：原文指出厂商 A 的 userid 是**顺序的 9 位数字、可遍历**（如 50\*\*\*\*123 与 50\*\*\*\*397），userid 又能从配网嗅探或 APP 端获得——拿到/枚举出 userid 就能远程任意操作他人的音箱（查看聊天记录、自定义问答、设闹钟、话费充值、控制智能家居），且「被分享」后宿主无法主动取消分享，只能等攻击者取消。

## 原理

- **智能家居身份标识**（图 01）：账号 cookie/token、userid、deviceid、认证/加密 key。APP 与 server 之间带 Userid+cookie/token，设备与 server 带 Deviceid+cookie/token，APP↔设备用相关 key 认证/加解密。一旦身份被劫持：隐私泄露、设备被任意控制、财产损失、被监控。
- **广域网交互（厂商 A，图 05/06）**：音箱 → 音箱 server（payload `{Userid, Deviceid, Accesstoken, 打开灯的语音}`）→ 第三方云（账户绑定 OAuth2.0，控制协议如 `***Genie.Iot.Device.Control` 的 `TurnOn`，header+payload JSON 带 accessToken、deviceId、deviceType、attribute、value、extensions）→ 设备。
- **信任点**：「厂商 A 的音箱每次交互时，都会携带 token、userid、deviceid、action 来进行，并且 server 会依据 userid 来进行身份判断。」
  - 有了 userid 就可以身份劫持——远程设备任意操作；
  - userid 是**顺序的、可遍历的 9 位数字**（原文：一个 userid 是 50\*\*\*\*123，另一个则是 50\*\*\*\*397）；
  - userid 的其它获取方式：配网时窃取、APP 端上获取。
- **发现这类身份劫持的思路（原文四元组）**：检查云端对 (userid, deviceid, token, action) 的校验是否一致：
  - 把 userid、deviceid、token 三者之一直接当用户身份，而不校验 userid↔token 一致、用户身份↔设备列表绑定 → 可劫持；
  - 用户身份与 action 的判断有逻辑漏洞 → 操作提权，如「子设备提权」去操作「属主」身份的权限、OTA 更新等。
- **危害实证（图 07）**：劫持后可看用户与音箱的聊天记录、让它放音乐/关灯、自定义问答、设闹钟、话费充值、智能家居控制；音箱被分享后宿主不能主动取消分享。

## 触发条件

- 云端接口接受 userid/deviceid/token/action 等身份字段，但只凭其中之一（如 userid）判身份、不做绑定一致性校验（或对 action 的权限校验有缺陷）。
- userid 可预测/可枚举（顺序数字）或可从配网嗅探、APP 抓包中获得。
- 攻击者能访问该云 API。

## 利用步骤

1. 获取一个合法 userid：配网时抓 UDP 50000（见关联卡）、APP 端抓包、或自己注册一个账号看自己的 userid。
2. 观察 userid 的规律（原文：顺序的 9 位数字，相邻/成批账号可预测，如 50\*\*\*\*123 与 50\*\*\*\*397）。
3. 在范围内遍历/枚举 userid，用目标 userid 构造控制请求（云端按 userid 判身份，不校验与 token/deviceid 的绑定）。
4. 成功即身份劫持：查看聊天记录、自定义问答、设闹钟、话费充值、控制其智能家居设备。
5. 进一步：若发现 action 权限判断有逻辑漏洞（如子设备提权、属主权限、OTA），可做操作提权；分享设备后宿主无法主动取消。
6. 系统性审计：按四元组检查云端校验——userid↔token 一致性、用户↔设备列表绑定、用户↔action 授权。

## PoC

原文给出的请求/消息字段示例（厂商 A）：

```
音箱 → speaker server payload:
{ Userid, Deviceid, Accesstoken, 打开灯的语音 }

音箱 server → 第三方云 控制消息:
{
 "header": { "namespace": "***Genie.Iot.Device.Control",
             "name": "TurnOn",
             "messageId": "1bd5d003-31b9-476f-ad03-71d471922820",
             "payLoadVersion": 1 },
 "payload": { "accessToken": "access token",
              "deviceId": "34234",
              "deviceType": "XXX",
              "attribute": "powerstate",
              "value": "on",
              "extensions": {} }
}
```

说明：原文未给出枚举脚本（以描述为主）；userid 示例在原文中已打码（50\*\*\*\*123 / 50\*\*\*\*397）。

## 变体与关联

- 同文 userid/token 的来源：[[iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak]]
- 同文局域网 miio 协议劫持：[[iot-protocol-miio-lan-handshake-token-leak-forge-header-checksum-control]]
- 同一根因的 Web 侧对照：[[web-generic-auth-nuims-getuser-userid-idor-password-hash]]（显式 UserId 参数越权）
- 边界：原文没有给出接口报文/枚举脚本细节，只有字段与现象；结论依赖原文表述。

## 检测与防御

- 云端：userid 用不可预测标识（随机 UUID/雪花 ID 之外加签名），不要用顺序数字；每次请求校验 token↔userid↔deviceid 绑定一致；action 级授权（含子设备/属主/OTA）单独校验。
- 设备/APP：不要把 userid 当凭证；分享用可撤销机制，宿主可主动取消。
- 监控：同一账号/来源短时间枚举大量相邻 userid（9 位数字顺序扫）→ 告警；异常跨设备控制、非本人设备操作。
- 用户：发现陌生分享/设备立即解绑。
