---
id: ctf-crypto-wpa2-psk-pbkdf2-prf512-ptk-ccmp-aes-ctr-frame-decrypt
title: WPA2-PSK 密钥推导 + CCMP 帧解密：PBKDF2-SHA1 4096 得 PMK，PRF-512（Pairwise key expansion）得 PTK 取 TK，按 QoS||SA||PN 构造 nonce 用 AES-CTR 解 802.11 密文帧取明文 challenge
type: scenario
domain: ctf
path: ctf/crypto
technique: wpa2-psk-pmk-ptk-ccmp-aes-ctr-frame-decrypt
tags:
- ctf
- crypto
- wpa2
- ccmp
- pbkdf2
- hmac-sha1
- prf
- aes-ctr
- ieee80211
- psk
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:15:45+08:00'
  notes: 已对照原文脚本核对：PBKDF2-SHA1 4096、PRF-512、PTK 切分、CCMP 头与 PN 字节序、nonce=0x00||SA||PN、counter=0x01||nonce||be16、AES-CTR 解密去掉 8 字节 MIC、Challenge Vlaue 拼写均一致；未复跑
url: /docs/ctf/crypto/ctf-crypto-wpa2-psk-pbkdf2-prf512-ptk-ccmp-aes-ctr-frame-decrypt/
draft: false
kb_aliases:
- WPA2 CCMP 解密
- PMK PBKDF2 4096
- PTK PRF-512
- Pairwise key expansion
- CCMP nonce QoS SA PN
- 802.11 数据帧解密
- WPA2 四次握手密钥推导
---

## 一句话结论

题目给出 SSID、PSK、AP_MAC、STA_MAC、AP_Nonce、STA_Nonce 和一段 CCMP 加密的 802.11 数据帧，按 WPA2-PSK 标准离线推密钥：`PMK = PBKDF2-HMAC-SHA1(PSK, SSID, 4096, 32)`，`PTK = PRF-512(PMK, "Pairwise key expansion\0", min/max(MAC)||min/max(Nonce))`（64 字节，第 3 段 16 字节是 TK）；再从 CCMP 头取 PN，按 `nonce = 0x00(QoS) || 源 MAC || PN5..PN0` 组 13 字节 nonce，counter block = `0x01 || nonce || counter(2 字节大端，从 1 起)`，用 AES-CTR(TK) 解密密文（去掉末尾 8 字节 MIC）得到明文，捞出 `Challenge Vlaue: <值>` 回传即可拿 flag。

## 原理

- **WPA2-PSK 密钥层次**：
  - `PMK = PBKDF2(password=PSK, salt=SSID, iterations=4096, dkLen=32)`（HMAC-SHA1）。
  - `PTK = PRF-512(PMK, A, B)`，其中 `A = "Pairwise key expansion" + "\x00"`，`B = min(AP_MAC, STA_MAC) || max(AP_MAC, STA_MAC) || min(AP_Nonce, STA_Nonce) || max(AP_Nonce, STA_Nonce)`（按字节数值比较排序，各 6 字节 MAC 与 32 字节 nonce）。
  - PRF-512：`R = HMAC-SHA1(PMK, A||B||chr(0)) || ... || chr(3)`，取前 64 字节。
  - PTK 切分：KCK=PTK[0:16]（MIC 校验）、KEK=PTK[16:32]、**TK=PTK[32:48]**（CCMP 加密）、MIC 认证键 PTK[48:64]。
- **CCMP 帧结构**（本题给出的帧）：802.11 头 `[0:26]`，CCMP 头 `[26:34]`，密文 `[34:34+84]`（最后 8 字节是 MIC），明文密文长度 = 76。
  - CCMP 头里的 PN：`PN0=b[0], PN1=b[1], PN2=b[4], PN3=b[5], PN4=b[6], PN5=b[7]`；组 nonce 用 `PN5||PN4||PN3||PN2||PN1||PN0`。
  - 源地址 SA 取 802.11 头 `[10:16]`（STA MAC）。
  - **CCMP nonce（13 字节）= 优先级/QoS 1 字节（0x00） || SA 6 字节 || PN 6 字节**。
  - **counter block（16 字节）= flag 0x01 || nonce(13) || counter 2 字节大端**（从 1 开始每块 +1）。
- **解密**：AES-CTR（key=TK，counter 如上）解 `密文[0:-8]`（去掉尾部 8 字节 MIC）→ 明文里含 `Challenge Vlaue: <随机串>`（题目的拼写原样如此），把该值发回服务端换 flag。
- **可选校验**：用 KCK 对握手帧（MIC 字段置 0）算 HMAC-SHA1-128 与帧里 MIC 对比，可验证 PTK 是否正确（writeup 算了 MIC 但直接跳到解密）。
- **为什么能直接算**：PSK 已知（题目直接给出 passphrase），不需要抓包跑字典；剩下的只是标准密钥派生 + CCMP 解密（脚本基于现成 802.11 密码学实现改写）。

## 触发条件

- 已知 SSID、PSK（passphrase）、AP/STA 双方 MAC 与 nonce，以及 CCMP 加密的 802.11 数据帧（或四次握手包）。
- 目标帧用 CCMP（AES-CTR + CBC-MAC MIC），不是 TKIP/GCMP。
- 有能跑 PBKDF2-HMAC-SHA1 与 AES-CTR 的库（pycryptodome、pbkdf2 等）。

## 利用步骤

1. 从服务端/文件解析 SSID、PSK、AP_MAC、STA_MAC、AP_Nonce、STA_Nonce、CCMP 加密包（hex）。
2. `PMK = PBKDF2(psk, ssid, 4096).read(32)`。
3. 组 `A = b"Pairwise key expansion\x00"`；`B = min(ap_mac, sta_mac)+max(ap_mac, sta_mac)+min(ap_nonce, sta_nonce)+max(ap_nonce, sta_nonce)`。
4. `PTK = PRF512(PMK, A, B)`；`kck=PTK[0:16]; kek=PTK[16:32]; tk=PTK[32:48]`。
5. 解析 CCMP 帧：802.11 头 `[0:26]`、CCMP 头 `[26:34]`、密文 `[34:34+84]`；从 CCMP 头取 PN 组 13 字节 nonce，counter 从 1 开始大端递增。
6. `AES-CTR(tk).decrypt(密文[:-8])` → 明文里取 `Challenge Vlaue: ` 后的串回传。

## PoC

```python
from pbkdf2 import PBKDF2
from Crypto.Cipher import AES
from binascii import a2b_hex
from hashlib import sha1
import hmac, struct

def PRF512(key, A, B):
    R = b""
    for i in range(4):
        R += hmac.new(key, A + B + bytes([i]), sha1).digest()
    return R[:64]

ssid      = b"<SSID>"
psk       = b"<PSK>"
ap_mac    = a2b_hex("<AP_MAC 去冒号>")
sta_mac   = a2b_hex("<STA_MAC 去冒号>")
ap_nonce  = a2b_hex("<AP_Nonce>")
sta_nonce = a2b_hex("<STA_Nonce>")
pkt       = a2b_hex("<CCMP Encrypted Packet>")

pmk = PBKDF2(psk, ssid, 4096).read(32)
A = b"Pairwise key expansion\x00"
B = min(ap_mac, sta_mac) + max(ap_mac, sta_mac) + min(ap_nonce, sta_nonce) + max(ap_nonce, sta_nonce)
ptk = PRF512(pmk, A, B)
kck, kek, tk = ptk[0:16], ptk[16:32], ptk[32:48]

ccmp_hdr = pkt[26:34]
enc_data = pkt[34:34 + 84]
src_addr = pkt[10:16]                       # 802.11 头 [10:16] = SA（STA MAC）
pn = bytes([ccmp_hdr[7], ccmp_hdr[6], ccmp_hdr[5], ccmp_hdr[4], ccmp_hdr[1], ccmp_hdr[0]])  # PN5..PN0
nonce = b"\x00" + src_addr + pn            # QoS/优先级 0x00 || SA || PN

class Counter:
    def __init__(self, iv): self.iv = iv; self.n = 1
    def __call__(self):
        blk = b"\x01" + self.iv + struct.pack(">H", self.n)
        self.n += 1
        return blk

cipher = AES.new(tk, AES.MODE_CTR, counter=Counter(nonce))
plain = cipher.decrypt(enc_data[:-8])      # 去掉尾部 8 字节 MIC
print(plain)                               # 里面含 "Challenge Vlaue: <随机串>"
```

（writeup 的 MIC 计算 `hmac.new(ptk[0:16], data, sha1).digest()[:16]` 可用来校验 PTK；实际利用直接用 TK 解密即可。）

## 变体与关联

- **WPA/无线相关卡**：[[pentest-initial-access-wpa2-psk-deauth-handshake-crack]]（Deauth 抓握手 + 字典爆破 PSK）、[[pentest-initial-access-wpa2-psk-pmkid-offline-crack]]（PMKID 无握手爆破）、[[ctf-forensics-wifi-wlansvc-profile-psk-airdecap]]（已知 PSK 时用 airdecap-ng 解密抓包）。
- **变体**：若只给握手包而不给 PSK，则先爆破口令再走本流程（PMK/PTK 推导相同）；解密数据帧也可用 Wireshark 配 `wpa-pwd:密码:SSID` 或 scapy；其它帧类型（管理帧/GCM/TKIP）密钥与 nonce 构造不同；PMKID 校验用 PMK 派生的 `HMAC-SHA1(PMK, "PMK Name"||AP_MAC||STA_MAC)`。
- **边界**：PSK 未知时只能爆破；nonce/PN 解析偏移随加密组播 QoS 头等变化；本题服务端曾一度提交正确 challenge 也不返回 flag（题目自身问题，修复后才拿到）。

## 检测与防御

- **检测（分析方）**：拿到 PSK + nonce/MAC + 加密帧即可离线解密，不需要抓完整四次握手；Wireshark 里设置 WPA-PWD 也能直接解。
- **防御（协议/运维）**：PSK 泄露即全流量可解——用强随机 passphrase、定期更换；升级 WPA3-SAE 抗离线字典；关闭 WPS；用 Enterprise(EAP) 避免共享 PSK。
- **出题注意**：challenge 校验逻辑要正确返回 flag，否则像本题一样提交正确值也不给分。
