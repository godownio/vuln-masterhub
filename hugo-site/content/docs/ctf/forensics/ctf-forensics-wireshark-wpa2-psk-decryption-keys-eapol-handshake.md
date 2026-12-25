---
id: ctf-forensics-wireshark-wpa2-psk-decryption-keys-eapol-handshake
title: Wireshark 解密 WPA2 无线抓包：口令+SSID 经 WPA-PSK (Raw Key) Generator 派生 256 位 PSK 后填进 IEEE 802.11 Decryption Keys（wpa-psk），并用 EAPOL Key Message 1/4–4/4 定位四次握手与完成时间
type: scenario
domain: ctf
path: ctf/forensics
technique: wireshark-ieee80211-wpa-psk-decryption-key-eapol-message-timing
tags:
- ctf
- forensics
- wifi
- wpa2
- wireshark
- eapol
- pcap
- psk
- traffic-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1481
  verified_at: '2026-12-21T16:52:36+08:00'
  notes: 已对照原文与 4 张截图核对：PBKDF2-HMAC-SHA1 4096 派生 PSK、Wireshark IEEE 802.11 Decryption Keys 填 wpa-psk、EAPOL Key Message 1/4-4/4 字节数与到达时间均一致；SSID/口令已脱敏为占位符；无受影响版本表述
url: /docs/ctf/forensics/ctf-forensics-wireshark-wpa2-psk-decryption-keys-eapol-handshake/
draft: false
kb_aliases:
- Wireshark 解密 WPA2 流量
- IEEE 802.11 Decryption Keys
- WPA PSK Raw Key Generator
- wpa-psk 导入 Wireshark
- EAPOL Key Message 1 of 4
- 四次握手时间定位
- 无线数据包解密
- WPA2-PSK 抓包解密
- 口令+SSID 派生 PSK
---

## 一句话结论

手上有 WPA2-PSK 的 802.11 抓包且知道无线 SSID 与口令（passphrase）时无需爆破：先用 Wireshark 官方 WPA PSK (Raw Key) Generator（PBKDF2）把「口令 + SSID」算成 64 位十六进制 PSK，再到 Wireshark 编辑 → 首选项 → Protocols → IEEE 802.11 → Decryption Keys 里新增一行 key type `wpa-psk`、值填该 PSK（或直接写 `口令[SSID]` 明文形式），重新载入 pcap，四次握手之后的数据帧即被解密成 DHCP/DNS/TCP/HTTP 等可读流量；握手层面按 `eapol` 过滤，Wireshark 会把 EAPOL-Key 帧直接标成 `Key (Message 1 of 4)`…`Key (Message 4 of 4)`，第 4 条消息帧的 `Frame → Arrival Time` 就是“客户端与路由完成密钥交换”的时间点（原文取其 2016-12-05 22:45）。

## 原理

- **WPA2-Personal 的加密与解密前提**：数据帧用四次握手协商出的会话密钥加密；只要抓包里有**完整一组 EAPOL 4-way handshake**且知道 PSK，Wireshark 就能自行派生 PTK 并解密后续数据帧，不需要知道 AP/客户端各自派生过程的任何中间量。
- **PSK 不是口令**：`PSK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 256 bit)`，输出 64 个十六进制字符。Wireshark 官网的 *WPA PSK (Raw Key) Generator* 页（`wireshark.org/tools/wpa-psk.html`，页面用 pbkdf2.js 在浏览器本地计算）就是做这件事：填 Passphrase 与 SSID → 得 PSK。
- **Wireshark 的 802.11 解密 key 写法**（IEEE 802.11 首选项界面原文提示）：
  - `01:02:03:04:05` —— 40/64-bit WEP
  - `01020304050607080910111213` —— 104/128-bit WEP
  - `MyPassword[MyAP]` —— WPA + plaintext password [+ SSID]
  - `01020304…`（64 hex）—— WPA + 256-bit key（`wpa-psk`）
  本卡用最后一种：`wpa-psk <64 hex PSK>`。
- **EAPOL 四次握手（基于 802.1X，用 eapol key 封装）**：
  1. Authenticator → Supplicant：key 描述（AES 加密、HMAC-SHA1 MIC 验证）、ANonce 等 —— Message 1 of 4
  2. Supplicant → Authenticator：SNonce、key 描述、key MIC（除第一条外每条都有 MIC 字段） —— Message 2 of 4
  3. Authenticator → Supplicant：Install（安装生成共享密钥）、Key ACK、Key MIC、加密 Key Data —— Message 3 of 4
  4. Supplicant → Authenticator：确认可以进行加密通信 —— Message 4 of 4
  Wireshark 依据 key-information 的顺序把 EAPOL Key 帧解析成 `Key (Message N of 4)`，展开 `802.1X Authentication` 还能看到 Key Descriptor Type: EAPOL RSN Key (2)、Key Information（如 0x030a）、Key Length、Replay Counter、WPA Key Nonce 等字段。
- **Deauthentication 的作用**：802.11 的解除认证帧无加密、任何人可发、源 MAC 易伪造，可强制客户端掉线重连；抓包时往往先制造大量 Deauthentication 帧逼客户端重新发起四次握手，才抓得到完整握手（原文只在协议层面描述该攻击，未给工具参数）。
- **解密后**：四次握手之后的 802.11 数据帧在 Wireshark 中显示为普通的上层协议（DHCP、ARP、DNS、TCP、HTTP 等），可直接 Follow Stream 继续取证。

## 触发条件

- 已取得 WPA2-PSK 无线抓包，且含至少一组完整的 EAPOL 四次握手（Message 1/4–4/4 齐全）。
- 已知无线 SSID 与口令（passphrase），或已知 64 hex PSK。
- Wireshark 支持 IEEE 802.11 解密（常规版本默认支持），并在首选项勾选 Enable decryption。
- 抓包所在的无线网络是 WPA/WPA2-Personal（PSK），不是 WPA2-Enterprise/WPA3-SAE。

## 利用步骤

1. Wireshark 打开 pcap，过滤 `eapol`：能看到成对的 EAPOL Key 帧，Info 列显示 `Key (Message 1 of 4)`、`Key (Message 2 of 4)`、`Key (Message 3 of 4)`、`Key (Message 4 of 4)`（原文抓包中 1/4=133 字节、2/4=155 字节、3/4=189 字节、4/4=133 字节）。
2. 要“完成密钥交换的时间”：点开第 4 条 Key 消息，看 `Frame → Arrival Time`（原文为 Dec 5, 2016 22:45:02，答案取其到分钟：2016-12-05-22:45）；展开 `802.1X Authentication` 可核对 EAPOL RSN Key 等字段。
3. 算 PSK：把 Passphrase 与 SSID 填入 Wireshark 的 *WPA PSK (Raw Key) Generator* 页面（或本地 PBKDF2-HMAC-SHA1 4096 轮）→ 得到 64 hex PSK。
4. Wireshark：编辑 → 首选项 → Protocols → IEEE 802.11 → 勾选 `Enable decryption` → `Decryption Keys` → Edit → `+` 新增：Key type 选 `wpa-psk`，Key 填 64 hex PSK（或直接写 `口令[SSID]`）。
5. 确定后重新打开/重新载入 pcap（Ctrl+Shift+R）。
6. 四次握手之后的帧被解密：可见 DHCP、DNS、TCP 及 `HTTP GET /...` 等上层内容，继续按需过滤分析。

## PoC

```text
# 1) 过滤四次握手并定位完成时间
显示过滤器: eapol
# Info 列: Key (Message 1 of 4) → Key (Message 2 of 4) → Key (Message 3 of 4) → Key (Message 4 of 4)
# 选中 Message 4 of 4: Frame -> Arrival Time = “完成密钥交换”的时间（原文 2016-12-05 22:45:02）
# 展开 802.1X Authentication: Key Descriptor Type: EAPOL RSN Key (2); Key Information: 0x030a; ...

# 2) 口令 + SSID -> PSK（WPA PSK (Raw Key) Generator / 本地 PBKDF2）
PSK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32 bytes)   # -> 64 hex chars
# 例: Passphrase=<口令>, SSID=<SSID> -> PSK=27d0…（64 hex）

# 3) Wireshark: 编辑 -> 首选项 -> Protocols -> IEEE 802.11
#    [x] Enable decryption -> Decryption Keys -> Edit -> +
#    Key type: wpa-psk
#    Key:      <64 hex PSK>            （明文写法: <口令>[<SSID>]）
#    确定后重新载入 pcap

# 4) 解密后可见的上层流量
dhcp
dns
tcp
http
```

## 变体与关联

- 关联：[[ctf-forensics-wifi-wlansvc-profile-psk-airdecap]]（从 Windows 内存镜像的 Wlansvc 配置取 PSK，用 `airdecap-ng` 解密 WPA 抓包——本卡是已知口令时在 Wireshark 内直接导入 `wpa-psk`）。
- 关联：[[ctf-forensics-pcap-wifi-router-takeover-chain]]（用 EAPOL 四次握手 + SSID 在 Wireshark/tshark 中还原 WiFi 入侵链）。
- 关联：[[ctf-crypto-wpa2-psk-pbkdf2-prf512-ptk-ccmp-aes-ctr-frame-decrypt]]（不走 Wireshark，脚本按 PBKDF2 → PRF-512 → CCMP/AES-CTR 手动解帧）。
- 关联：[[pentest-initial-access-wpa2-psk-deauth-handshake-crack]]（不知道口令时：deauth 逼客户端重连抓握手 + 离线爆破 PSK）、[[pentest-initial-access-wpa2-psk-pmkid-offline-crack]]（PMKID 无握手爆破）。
- 变体：Wireshark 的 Decryption Keys 还接受 `口令[SSID]` 明文写法（WPA + plaintext password [+ SSID]）和 WEP 的 40/104-bit 写法；没有 Passphrase 只有 PSK 时直接填 64 hex。
- 边界：抓包缺任一握手消息（尤其没有 Message 1/2 的 ANonce/SNonce）时无法完成 PTK 派生、解密失败；口令错 / SSID 不匹配 / 隐藏 SSID 时也失败；WPA2-Enterprise（802.1X/EAP）和 WPA3-SAE 不走 PSK，不能用这一套；PMKID 抓包需另走爆破路径。

## 检测与防御

- 取证侧：拿到无线抓包先 `eapol` 确认握手是否完整；解不出流量时先核对 SSID 是否带隐藏/非标准编码、口令是否含空格等特殊字符。
- 防御侧：使用高熵长口令（握手一旦被抓，离线爆破/字典的成本取决于 passphrase 强度）；启用 WPA3-SAE 或 WPA2-Enterprise；关闭 WPS；部署 WIDS/WIPS 监测 deauth 洪水与异常重连；不要在抓包可得的日志里明文记录 PSK。
