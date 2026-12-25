---
id: iot-protocol-bluetooth-bias-legacy-auth-downgrade-role-switch
title: 经典蓝牙 BIAS（CVE-2020-10135）冒充攻击：伪造不支持 Secure Connections 降级到 legacy 单边鉴权，再用主从切换掌握 verifier
type: scenario
domain: iot
path: iot/protocol
technique: bluetooth-bias-legacy-auth-downgrade-role-switch-impersonation
tags:
- bluetooth
- br-edr
- protocol
- authentication-bypass
- downgrade
- impersonation
- cve
- knob
cve:
- CVE-2020-10135
severity: high
confidence: medium
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1007
  verified_at: '2026-11-22T22:45:42+08:00'
  notes: 已对照原文核对：CVE-2020-10135、legacy 单边鉴权 SRES=E1(link_key,claimant_bd_addr,RAND)、Secure Connections Host/Controller 特性置 False 降级、LMP_SLOT_OFFSET/LMP_SWITCH_REQ 角色切换、E3 派生 Kc 参数均与原文及 6 张图片一致；原文为原理分析无 PoC，卡片已注明无 PoC，confidence medium 合理；原文未给受影响版本，未设 affected_versions；BIAS+KNOB 组合与 BD_ADDR 前提均与原文一致
url: /docs/iot/protocol/iot-protocol-bluetooth-bias-legacy-auth-downgrade-role-switch/
draft: false
kb_aliases:
- BIAS 蓝牙冒充
- CVE-2020-10135
- Bluetooth Impersonation AttackS
- legacy authentication 单边鉴权
- secure connections 降级
- LMP_SWITCH_REQ 角色切换
- 蓝牙 link key 绕过
---

## 一句话结论

经典蓝牙的 BIAS（CVE-2020-10135）利用三个协议弱点冒充已配对设备：legacy authentication 只要求 claimant 单向证明身份（verifier 不验 claimant 对 verifier 的校验）、Secure Connections 可被协商降级为 legacy、以及主从角色可切换；攻击者知道目标某个已配对设备的 BD_ADDR 后，伪造不支持 Secure Connections 的设备完成降级，切换成 verifier 并跳过 SRES 比对，从而在不知道 link key 的情况下让目标把自己当作已配对设备完成鉴权。

## 原理

- **link key 与鉴权**：BR/EDR 已配对设备共享 combination link key。重连时用 link key 做鉴权（challenge-response），鉴权通过后再用 link key 经 E3 函数派生加密密钥 Kc 保护后续通信（输入 EN_RAND 128bit、COF 96bit、link key 128bit，输出 Kc 128bit）。BIAS 攻击的是前一环节（鉴权），KNOB 攻击的是密钥协商/熵环节。
- **弱点一：legacy authentication 单边鉴权**：legacy 流程只有两个角色——verifier 发 RAND，claimant 计算 `SRES = E1(link_key, claimant_bd_addr, RAND)` 并回传，verifier 比较 SRES 与自己计算的 SRES'。协议没有要求 claimant 反向验证 verifier。攻击者扮演 verifier 时根本不持有 link key，也不需要真正比对，只要在收到 claimant 的 SRES 后直接让流程进入"鉴权成功"即可—— claimant 端已单方面证明了自己。
- **弱点二：Secure Connections 可降级**：Secure authentication 是双向鉴权（双方交换 AU_RANDm/AU_RANDs，分别校验 SRESm/SRESs 与 ACO），直接利用弱点一会失败。但为兼容只支持 legacy 的旧设备，协议允许协商：只有双方 controller 与 host 都声明支持 Secure Connections 时才启用安全鉴权。攻击者控制自己的适配器，把 Host/Controller 的 Secure Connections 支持标志改为 False（HCI 特性页中可直接修改），目标便回退到 legacy authentication。
- **弱点三：主从角色可切换**：攻击者不知道目标应用要求哪一端做 verifier。经典蓝牙允许通过 LMP_SLOT_OFFSET 与 LMP_SWITCH_REQ 交换 master/slave 角色（LMP_ACCEPTED/LMP_NOT_ACCEPTED 回应），攻击者可切换到需要的一方，始终让自己成为 verifier。
- **为什么成立**：BIAS 的核心不是破解 link key，而是利用"鉴权协议允许单向验证 + 可协商降级 + 角色可交换"的协议设计缺陷，让攻击者在不证明自己持有 link key 的情况下走到鉴权成功分支。
- **边界**：BIAS 本身不能获得 link key，因此无法派生 Kc、无法解密/加密后续通信；攻击者能建立"已鉴权"连接并访问目标上不要求加密的服务（如某些 HID/服务发现/无加密 profile），但需要加密交互的通道仍需配合 KNOB（强制弱密钥/低熵）等方法。前提是获取目标某个已配对设备的 BD_ADDR，以便发起连接时跳过配对直接进入鉴权。

## 触发条件

- 目标为使用经典蓝牙（BR/EDR）的设备/主机，且支持/回退 legacy authentication（为兼容旧设备保留，Secure Connections 非强制）。
- 攻击者在射频范围内，知道目标某个已配对设备的 BD_ADDR。
- 攻击者能控制蓝牙适配器的 Host/Controller 特性声明（把 Secure Connections Host/Controller Support 置 False）并实现自定义鉴权流程（跳过 verifier 侧校验）。
- 目标上层服务存在不要求链路加密的可用接口；若目标强制加密，需另配 KNOB 等弱点。

## 利用步骤

1. 通过嗅探/日志/设备信息获取目标已配对设备的 BD_ADDR（用于连接时跳过 pairing 直接进入鉴权）。
2. 以该 BD_ADDR 向目标发起 BR/EDR 连接；目标会把它当作已配对设备，进入 link key 鉴权流程。
3. 在自己的 controller/host 特性中把 Secure Connections Support 置为 False（HCI 特性页中修改），让双方协商结果降级为 legacy authentication。
4. 若目标要求某一端担任 verifier，利用 LMP_SLOT_OFFSET/LMP_SWITCH_REQ 进行 master/slave 角色切换，使攻击者成为 verifier。
5. 发送 RAND 挑战，收到 claimant（目标）的 SRES 后不做真实比对，直接进入鉴权成功分支；此时目标认为连接对端是已配对设备。
6. 访问目标上不要求加密的服务/接口验证效果；如需加密通道，结合 KNOB 迫使弱加密密钥后再交互。

## PoC

无 PoC。原文为协议原理分析，未提供代码、硬件实验或抓包复现；图片为鉴权流程、Secure Connections 特性页（修改为 False）与 LMP 角色切换时序示意。

## 变体与关联

- **BIAS + KNOB 组合**：BIAS 绕过鉴权但拿不到 link key，KNOB 通过操纵密钥协商把加密密钥熵降到可暴力/弱密钥，两者组合可对加密通道完成完整冒充。
- **仅 Secure Connections 的设备**：若目标强制 Secure Connections、不允许降级到 legacy，则单边鉴权弱点不可达，BIAS 失效。
- **BLE 与 BR/EDR 区别**：BIAS 针对经典蓝牙鉴权；BLE 的配对/鉴权模型不同（LE Secure Connections、Legacy Pairing），不能直接套用。
- **同类协议降级思路**：凡"为兼容旧版本允许协商降级 + 单向证明"的认证协议都可能被同类 impersonation/downgrade 攻击，如 TLS 降级、旧版认证回退等。
- **关联**：[[iot-protocol-mdns-bonjour-service-forgery-mitm]]（协议层伪造/冒充思路）、[[iot-vehicle-bluetooth-hid-keyboard-spoofing]]（蓝牙 HID 冒充的具体滥用场景）。

## 检测与防御

- **协议/配置**：设备端强制 Secure Connections，禁止降级到 legacy authentication；不支持的旧设备走隔离/受限 profile。对已配对设备重新连接时要求双向鉴权。
- **设备端**：升级到实现 BIAS 修复的蓝牙栈/固件（厂商通过禁止鉴权降级或强制 secure authentication）；对敏感服务强制链路加密并要求足够密钥强度（同时防 KNOB）。
- **检测**：监控异常的 LMP 角色切换（LMP_SWITCH_REQ）、对端特性声明突然不支持 Secure Connections、同一 BD_ADDR 从不同物理设备/位置发起连接、鉴权流程异常短或缺少双向校验；蓝牙 IDS/协议嗅探可标记 legacy 鉴权回退。
- **运营**：减少已配对设备地址暴露（避免在公开日志/广播信息中泄露 BD_ADDR）；对高价值蓝牙外设做连接白名单与物理接近性校验。
