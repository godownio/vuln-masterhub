---
id: crypto-protocol-wpa2-krack-key-reinstallation-message3-replay-nonce-reset
title: WPA2 KRACK 密钥重装攻击：MitM 阻断消息 4 并反复重放四次握手消息 3，客户端重装在用密钥并重置 nonce/重放计数器，CCMP/TKIP/GCMP 流量可被重放、解密、篡改（CVE-2017-13077 等）
type: scenario
domain: crypto
path: crypto/protocol
technique: wpa2-krack-key-reinstallation-message3-replay-nonce-reset
tags:
- wifi
- wpa2
- krack
- key-reinstallation
- protocol
- mitm
- nonce-reuse
- replay
- cve
cve:
- CVE-2017-13077
- CVE-2017-13078
- CVE-2017-13079
- CVE-2017-13080
- CVE-2017-13081
- CVE-2017-13082
- CVE-2017-13084
- CVE-2017-13086
- CVE-2017-13087
- CVE-2017-13088
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: 所有支持 WPA2 的客户端设备（协议标准设计缺陷；原文明确）
verification:
  verified_by: verifier-V1502
  verified_at: '2026-12-22T03:25:07+08:00'
  notes: 已对照原文全文核对（原文4张图为外链未落盘，卡片未引用图中细节）：四次握手状态机（收消息3安装密钥）、AP 未收消息4重传消息3、MitM 阻断消息4并重放消息3致客户端重装同一密钥并重置 nonce/重放计数、CCMP 重放解密、TKIP/GCMP 重放篡改解密、GCMP 双方共用认证密钥、不破解 Wi-Fi 口令、部分客户端不处理消息3重传（group key 与 FT 仍受影响）、Android 6.0 重装后全零密钥等均与原文一致；10 个 CVE（13077/13078/13079/13080/13081/13082/13084/13086/13087/13088）与原文逐一对应。affected_versions 依原文“协议标准设计缺陷，所有支持 WPA2 的客户端都受到影响”保留。domain=crypto 与 path 首段一致；原文无攻击代码，标“无 PoC”正确。dedup 其余候选均为 WPA2 口令离线爆破/解密类，非同链，new 成立；dup-scan 无涉及本卡 pair。未实测。
url: /docs/crypto/protocol/crypto-protocol-wpa2-krack-key-reinstallation-message3-replay-nonce-reset/
draft: false
kb_aliases:
- KRACK 密钥重装攻击
- Key Reinstallation Attacks
- WPA2 四次握手重放
- 消息 3 重放 密钥重装
- nonce 重置 重放计数器
- WPA2 KRACK
- CVE-2017-13077
---

## 一句话结论

WPA2 四次握手中客户端一收到消息 3 就安装 PTK 并重置加密 nonce 与重放计数器；而 AP 没收到消息 4 时会按标准重传消息 3。中间人阻断消息 4、反复重放消息 3，即可让客户端反复重装同一在用密钥、把 nonce 与重放计数重置回初值，导致 AES-CCMP/WPA-TKIP/GCMP 流量可被重放、解密、篡改，同一方法还可打 GTK/IGTK、PeerKey、TDLS、FT、WNM 等握手（KRACK，CVE-2017-13077 等 10 个 CVE）。

## 原理

- 正常流程：WPA2 用四次握手协商数据加密密钥（PTK）。客户端收消息 1 进入 PTK_START、生成 SNonce 回消息 2；收消息 3 且 replay counter 有效时进入 PTK-NEGOTIATING、标记 TPTK 有效、发消息 4，并用 MLME-SETKEYS 安装 PTK 进入 PTK-DONE，之后数据用它加密。
- 协议允许重传：802.11 状态机考虑了消息 2/4 丢失，AP 未收到消息 4 会重传消息 3，所以客户端可能多次收到消息 3。
- 缺陷：客户端每收到一次消息 3 都会**重新安装相同的密钥**，并把协议加密使用的 **nonce 与重放计数器（replay counter）重置**。标准只给了粗粒度伪码，未规定收到重传消息 3 时该怎么做。
- 攻击：在客户端与 AP 之间建立 MitM，拦截/丢弃客户端的消息 4 使 AP 不断重传消息 3，再把（可篡改、可反复的）消息 3 重放给客户端 → 客户端反复重装同一密钥并重置 nonce/重放计数。
- 为什么有危害：CCMP 等以“每次加密递增的 nonce + 同一密钥”保证机密性与防重放；nonce 复位造成同一密钥下 nonce 重用（keystream 复用，可解密/伪造），重放计数归零使旧数据帧可再次被接受。原文：AES-CCMP 可被重放和解密，TCP 流量存在被劫持、注入恶意流量的可能；WPA-TKIP 和 GCMP 可被重放、篡改及解密（GCMP 两端共用同一认证密钥，影响更大）。
- 同法可打：group key 握手（GTK/IGTK）、PeerKey、TDLS、快速 BSS 切换（FT）、WNM 睡眠模式响应帧等，各自对应一个 CVE。
- 边界：该攻击并**不破解 Wi-Fi 密码**，也不恢复新生成的密钥，只利用重装造成的 nonce/重放计数复位；且依赖客户端实现——Windows 和 iOS 不处理消息 3 重传（违背标准但对这一点免疫），不过其 group key 握手仍存在漏洞，FT 握手仍可能被间接攻击；Android 6.0 更严重，重装后强制使用可预测的全零密钥。

## 触发条件

- 客户端为 WPA2 且会因重传的消息 3 重装密钥、重置 nonce/重放计数（原文：协议标准设计缺陷，所有支持 WPA2 的客户端都受影响，具体效果随实现不同）。
- 攻击者能在客户端与 AP 之间做 MitM（同信道抓包/转发、evil twin 等中间人位置），能拦截消息 4、重放消息 3。
- 目标握手中存在可攻击的密钥安装场景（四次握手 PTK/GTK/IGTK、group key、FT、PeerKey、TDLS、WNM）。
- 加密套件决定危害：CCMP 可重放解密；TKIP/GCMP 可重放、篡改、解密。

## 利用步骤

1. 在受害者客户端与其 AP 之间建立 MitM（嗅探并转发两者流量）。
2. 等待或迫使客户端重新关联并执行四次握手，捕获 EAPOL 消息 1–4（关注消息 3）。
3. 当 AP 发出消息 3 后，阻断/丢弃客户端发的消息 4，使 AP 按标准重传消息 3。
4. 将消息 3 反复重放给客户端；客户端每次都会重新安装相同密钥并把 nonce 与重放计数器复位。
5. 利用 nonce 复位：重放此前捕获的加密数据帧，或按 nonce 复用规律解密/构造帧；对 TCP 流量可进一步劫持、注入（原文结论层面描述，未给脚本）。
6. 按需针对 group key 握手、FT 重关联、TDLS/PeerKey、WNM 睡眠模式响应等场景重复，对应不同 CVE。

## PoC

无 PoC（原文为原理与影响分析报告，仅给出演示视频链接与参考论文，未给出攻击代码/脚本；文中并注明攻击未破解 Wi-Fi 密码、未恢复新密钥）。

## 变体与关联

- 原文列出的 10 个 CVE 对应场景：CVE-2017-13077 四次握手重装 PTK-TK；CVE-2017-13078 四次握手重装 GTK；CVE-2017-13079 四次握手重装 IGTK；CVE-2017-13080 group key 握手重装 GTK；CVE-2017-13081 group key 握手重装 IGTK；CVE-2017-13082 处理重传的 FT 重关联请求时重装 PTK-TK；CVE-2017-13084 PeerKey 握手重装 STK；CVE-2017-13086 DTLS/TDLS PeerKey 重装；CVE-2017-13087 WNM 睡眠模式响应重装 GTK；CVE-2017-13088 WNM 睡眠模式响应重装 IGTK。
- 与“WPA2-PSK 握手离线爆破”“PMKID 离线爆破”类卡不同：那些是还原 Wi-Fi 口令；KRACK 不破解口令，打的是握手状态机的密钥重装与 nonce 复位。
- 同族思路：协议在可重传/可重放的消息上重复执行密钥安装或状态初始化，导致 nonce/计数器复用（crypto/protocol 下 nonce 相关协议缺陷卡）。
- 受影响端实现差异（原文）：Windows/iOS 不受消息 3 重传这一点影响但 group key 握手仍受影响；Android 6.0 受影响更大（全零密钥）。

## 检测与防御

- 客户端/AP 打补丁：升级 wpa_supplicant/hostapd 与操作系统（原文提到 Linux hostapd/wpa_supplicant 补丁、Windows 10 KB4041676、iOS beta 修复等）；AP 侧也需更新。
- 无线环境监测：部署无线入侵防御系统，监测恶意钓鱼 Wi-Fi/evil twin、异常重复重放的消息 3 与异常握手行为，禁止私搭 AP。
- 传输保护：条件允许时使用 VPN 加密业务流量（即使链路被解密也无法读内容）；公共场合尽量用蜂窝移动网络；不用 Wi-Fi 时关闭以缩小攻击面。
- 仅连接可信 Wi-Fi；企业侧对 WPA2 客户端做补丁/合规基线管理。
