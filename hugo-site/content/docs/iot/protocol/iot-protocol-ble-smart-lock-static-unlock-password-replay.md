---
id: iot-protocol-ble-smart-lock-static-unlock-password-replay
title: BLE 智能锁静态解锁密码重放：服务端下发的开锁密码写入 lock_password 特征即开锁、仅在解绑重绑时更新，App 无证书固定可 MitM 截获（或看 HCI 日志），gatttool 写入重放
type: scenario
domain: iot
path: iot/protocol
technique: ble-smart-lock-static-password-replay-lock-password-gatt
tags:
- iot
- ble
- bluetooth
- smart-lock
- gatt
- replay
- static-password
- mitm
- hci
- gatttool
- android
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1515
  verified_at: '2026-12-22T08:08:18+08:00'
  notes: 已对照原文核对：BLE 智能锁 JustWorks 默认 000000 配对；服务端下发开锁密码写入 lock_password 特征，仅解绑重绑时更新；App SSL 无证书固定可 MitM 或看 Android 4.4+ HCI 日志取密码，再用 BTLE dongle/gatttool 写入重放；Ubertooth 需 3 个覆盖 37/38/39、CC2540 SmartRF 嗅探、CrackLE 等细节与原文一致；商业品牌与目标芯片厂商/型号已匿名化，grep 无残留；演示视频未本地化，卡内不依赖视频独有细节；原文无版本号未设 affected_versions；dedup 仅自身与 related（gatt-write-handle、HCI、AES 挑战门锁等），非重复，--force 理由成立。
url: /docs/iot/protocol/iot-protocol-ble-smart-lock-static-unlock-password-replay/
draft: false
kb_aliases:
- 蓝牙智能锁重放开锁
- BLE 智能锁密码重放
- lock_password 特征写入
- 蓝牙锁静态密码
- BLE 锁解锁密码 MitM
- JustWorks 蓝牙锁
- BLE smart lock replay
- 低功耗蓝牙智能锁 开锁密码
---

## 一句话结论

某 BLE 智能锁的开锁方式是把「当前解锁密码」写入一个名为 `lock_password` 的 GATT 特征：该密码由服务端生成、同时下发给锁与 App 保存，只有用户把锁从账号解绑再重新绑定时才更新（长期静态有效）；App 与云端用 SSL 但未做证书固定，中间人抓包即可拿到当前密码（或从 Android HCI 日志看到本机密码），之后用任意 BTLE 适配器/gatttool 连上锁、向该特征写入同一密码即可开锁重放，无需原 App 也无需再经云端。

## 原理

- **BTLE 基础与目标配对模式**：低功耗蓝牙运行在 2.4GHz，共 40 个信道（37/38/39 为广播信道，0–36 为数据信道）；配对模式有 JustWorks、6-digit PIN、Out of Band 三种，JustWorks 默认用 `000000` 完成配对。该锁使用 JustWorks，因此任何带 BTLE 的设备都能与其完成配对/建立连接，无需破解配对密钥（原文：原本可用 CrackLE 破 legacy 配对 TK，但 JustWorks 模式下这一步可省略）。
- **GATT 读写即功能**：配对后通过特征 UUID 的读写实现业务功能（开灯/开锁等）。原文用 LightBlue 枚举得到蓝牙地址、服务与各 service 的 UUID；把 Android App 用 JD-GUI 反编译（App 未加固）即可看到 UUID 与功能对应关系——开锁 = 向属性为 `lock_password` 的 UUID 写入正确的解锁密码。
- **密码生命周期是根因**：解锁密码由服务端产生并分别发给锁和 App 保存；“但是这个密码只有当用户将锁和自己的账号取消关联, 再重新绑定时才会更新”。也就是说在绑定存续期内它是**静态 bearer 凭证**：一次泄露可无限次重放，跟时间、会话、挑战随机数都无关。
- **密码获取途径**：App 与云端交互使用 SSL 但没有启用 Cert Pinning（证书固定），用 MitmProxy / Burp Suite Pro 做中间人就能抓到全部云端交互，包括开锁密码（在用户自己账号下抓包得到自己的当前密码，即可写入验证；换到别人的密码则需要空中嗅探或别的渠道）。
- **空中嗅探补充**：Ubertooth 需要 3 个才能同时监控 37/38/39 三个广播信道；预算有限可用 TI CC2540 的 SmartRF Sniffer（原文测试效果比 Ubertooth 更好）。抓到足够数据包后可用 CrackLE 破 BTLE 配对 TK；但本目标 JustWorks 直接可用 000000 配对。
- **为什么能重放**：锁只校验“写入的密码值是否等于服务端下发给它的当前密码”，没有一次性、时效或与 App 会话的绑定；同一密码在解绑重绑之前一直有效，所以攻击者拿到一次密码后，可在任意时间用任意 BTLE dongle 写同一特征完成开锁。

## 触发条件

- 目标为采用「服务端下发静态开锁密码 + 写 GATT 特征开锁」设计的 BLE 智能锁，且配对使用 JustWorks 等弱配对方式。
- 密码在账号解绑重绑定前不轮换（时间窗=绑定存续期）。
- 攻击者在 BLE 通信范围内（可加外接天线扩大范围）；App 未做证书固定以支持 MitM 取密码（或用 HCI 日志/空口嗅探获取）。
- Android 4.4+ 可开蓝牙 HCI 日志辅助分析（btsnoop_hci.log 导入 Wireshark）。
- 目标锁固件不做密码新鲜度/绑定校验（否则重放失败）。

## 利用步骤

1. 情报收集：用 LightBlue 等 BLE 调试 App 扫描目标锁，记录蓝牙地址、Services 与 UUID；用公开的拆解资料补充内部结构；从官方 App（iOS/Android，可分别分析）了解功能（tap to unlock、设置 passcode、共享等）。
2. 反编译 Android App（未加固，JD-GUI 即可得 Java 字节码），查 UUID 与功能的对应关系，确认开锁是通过向 `lock_password` 属性（UUID 特征）写入解锁密码完成。
3. 抓 App—云端流量：App 用 SSL 但无证书固定，配置 MitmProxy 或 Burp Suite Pro 中间人，抓包得到当前的开锁密码（服务端下发给 App 的同一密码）。
4. 辅助确认：打开 Android 开发者选项的「启用蓝牙 HCI 信息收集日志」，取 `btsnoop_hci.log` 导入 Wireshark，可看到 App 与锁之间的明文 GATT 交互与写入的密码。
5. 重放开锁：用 BTLE 适配器（Linux 下 hcitool/gatttool）连接锁，向 `lock_password` 对应的特征写入抓到的密码 → 锁打开（原文用 BTLE dongle 写入密码验证通过，并演示开锁）。
6. 该密码直到主人在账号里解绑并重新绑定才会变化，可在时间窗内反复重放；对共享用户同理（共享期间同样用服务端下发的同一当前密码）。

## PoC

原文未贴出命令全文（以视频演示开锁）；按原文步骤整理的最小 PoC/命令示意（地址、handle 与 UUID 以实际枚举为准）：

```text
# 1) 从 MitM（MitmProxy/Burp）的云端响应里得到当前开锁密码 <PASSWORD>

# 2) 用 BlueZ gatttool 连锁并写入 lock_password 特征（示意）
gatttool -b <LOCK_BT_ADDR> -I
> connect
> primary
> characteristics
> char-write-req 0x00<h> <PASSWORD 的字节/ASCII 编码>
```

```text
# Android HCI 日志（辅助）：
开发者选项 → 启用蓝牙 HCI 信息收集日志
adb pull /data/misc/bluetooth/logs/btsnoop_hci.log    # 或 /sdcard/btsnoop_hci.log（旧版）
Wireshark 打开，过滤 btatt，找出写入 lock_password 特征的 ATT Write 值与 UUID
```

## 变体与关联

- 关联 [[iot-protocol-ble-gatt-write-handle-gatttool-replay]]：同为 BLE GATT 重放写入（手环/灯泡的 SmartRF 嗅探 → tibble2pcap → Wireshark 定 handle → gatttool 写）；区别：那些卡重放嗅探到的 ATT 控制命令（无认证），本卡是写「服务端下发的静态解锁密码」这一凭据，且静态密码只在解绑重绑时轮换，取密码走 App—云 MitM 而非空口。
- 关联 [[iot-protocol-ble-smart-bulb-att-write-replay]]：BLE 灯泡 ATT Write 重放，同类不同设备。
- 关联 [[iot-protocol-ble-glamoriser-hair-straightener-unauth-temp-control]]：同为「APK 逆向拿 BLE UUID/命令帧 → 直写特征」，该卡是无认证温度控制，本卡是带静态密码凭证的开锁。
- 采集/分析基础：[[iot-protocol-ble-android-hci-btsnoop-capture]]（HCI btsnoop 抓包）、[[iot-protocol-ble-ota-nrf-sniffer-capture]]（空口抓包与 CONNECT_IND 跟随）；空口设备变体：Ubertooth 需 3 个覆盖 37/38/39 广播信道；TI CC2540 SmartRF Sniffer 抓包效果更好；CrackLE 可破 legacy TK，但 JustWorks 默认 000000 免这一步。
- 变体：若同时使用共享功能，共享次数/时间限制可经 MitM 篡改服务端响应绕过，见 [[mobile-android-ble-lock-share-limit-response-tamper]]。
- 边界：App 启用证书固定、锁侧密码轮换/挑战应答/一次性令牌、配对升级为 LE Secure Connections、锁定状态不可远程解锁、或仅支持带 PIN/OOB 配对时，重放不成立。

## 检测与防御

- 锁侧：每次开锁使用一次性/短时效凭证（服务端挑战-响应对、时间戳+签名、会话密钥），避免长期静态密码；绑定/解绑时立即轮换密钥；校验性动作与锁侧状态绑定。
- 配对：禁用 JustWorks，使用 LE Secure Connections + 带 MITM 保护的配对（PIN/Passkey/OOB），并做好绑定管理。
- App/云端：启用证书固定（pinning）；不要把可直接开锁的明文密码长期返回给 App，改下发短期的、带签名与过期的开锁令牌；云端下发与锁端校验对称。
- 检测：同一密码值在不同 BLE 连接/不同来源地址重复写入特征；非原厂 App 的连接与写入；同一账号/共享用户异常的高频解锁；云端流量被代理（证书、时间、IP 异常）；蓝牙连接中出现新的配对地址。
- 响应：发现静态密码被重放时立即解绑重绑以轮换密码，或通过固件升级切换为挑战-响应机制。
