---
id: crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect
title: AES-CFB 已知明文密文伪造：改写 Shadowsocks 首块密文让服务端连接攻击者指定地址
type: scenario
domain: crypto
path: crypto/aes
technique: aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect
tags:
- crypto
- aes
- cfb
- known-plaintext
- malleability
- shadowsocks
- redirect
- unauthenticated-encryption
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:44:05+08:00'
  notes: 已对照原文与 04.png 核对 CFB 结构、K=ct xor pt、ct'=pt' xor K 与 SS 的 IV+AES-CFB 数据格式；修正了已知明文的来源表述：原文 PoC 用首块明文为 HTTP/1. 的捕获密流（HTTP 响应即满足），原卡误写为地址头之后的 HTTP/1.，已改为响应首块/请求首块两种口径。原文未给版本区间，未设 versions；PoC（含硬编码密文）未实跑。
url: /docs/crypto/aes/crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect/
draft: false
kb_aliases:
- Shadowsocks 密文伪造
- CFB 已知明文伪造
- ss-redirect 漏洞
- 无认证流密码位翻转
- Shadowsocks 连接重定向
---

## 一句话结论

经典 Shadowsocks 使用 `IV + AES-CFB(key, IV, data)` 且没有 MAC/签名，属于可延展的无认证加密：攻击者在已知某条捕获密流的首块明文（如 HTTP 响应/请求首行固定以 `HTTP/1.` 开头）和密文时，可求出该块的密钥流 `K = C1 xor P1`，再构造 `C1' = P1' xor K` 把明文前缀改成任意目标地址，服务端解密后就会按伪造地址发起连接，形成连接重定向。

## 原理

- **CFB 的结构**：CFB 加密时 `C_i = P_i xor E_K(前一组密文)`，解密时 `P_i = C_i xor E_K(前一组密文)`；分组加密的输出只用作密钥流，与明文异或。加解密是同一异或过程，末步没有认证。
- **首块密钥流固定**：第一组的密钥流是 `E_K(IV)`，只取决于 IV 与 key，与明文无关。因此只要知道首块明文 `P1` 和密文 `C1`，就能算出 `K = C1 xor P1`；想伪造明文 `P1'`，令 `C1' = P1' xor K`，服务端解密必然得到 `P1'`。
- **Shadowsocks 协议给足已知明文**：服务端收到密文后，先用 `password` 经 `EVP_BytesToKey`（OpenSSL count=1 的 MD5 迭代）派生 key，取前 16 字节为 IV，之后用 AES-CFB 解密；客户端→服务端的明文为「目标地址头（IPv4 7 字节/IPv6 19 字节/域名变长）+ 应用层数据」，HTTP 请求/响应首行又以 `HTTP/1.` 开头，均可预测。原文 PoC 直接截取一条首块明文以 `HTTP/1.` 开头的 HTTP 密流（服务端→客户端的响应流即满足），用首块明密文求出密钥流 `E_K(IV)` 的前 7 字节。
- **攻击效果**：把首块明文前缀伪造为新的 `ATYP + IP + PORT`，服务端（ssserver）就会向该地址建立连接并转发数据，攻击者可借此做内网探测、访问仅服务端可达的服务，或把连接引到自己控制的监听端口。
- **前提与现实性**：攻击者要能把伪造密文发给 ssserver（MITM 篡改、恶意出口节点、或直接可达 server 端口）；经典 Shadowsocks 默认使用 `aes-256-cfb` 等流密码，正是无认证加密。AEAD 类加密（AES-GCM、ChaCha20-Poly1305）对每个报文做认证，篡改会直接失败。
- **为什么不需要密钥**：整个伪造只利用 CFB 的线性/异或结构与已知明文，不求解 AES 密钥；密码只影响 `E_K(IV)` 的值，而该值可由一对已知明密文直接消掉。

## 触发条件

- 目标运行经典 Shadowsocks（ss-server），使用 `aes-*-cfb`、`rc4-md5` 等无认证流密码，未启用 AEAD。
- 攻击者能向 ssserver 发送任意 TCP/UDP 报文（或能 MITM 篡改客户端与 server 之间流量）。
- 攻击者已知或能推测首块明文（如捕获 HTTP 响应密流首块 `HTTP/1.`；或用已知原目标地址头 + 请求前缀还原请求首块），并已捕获一段对应的合法密文。

## 利用步骤

1. 捕获一段正常代理请求的密文流，确认服务端加密方式为 CFB 系（抓包里可见 IV + 密文，长度比明文多出 16 字节 IV 与地址头）。
2. 确定首块明文 `P1`：最省事的是取一条捕获到的 HTTP 响应密流，其首块明文以 `HTTP/1.` 开头（原文 PoC 即用此法）；若用客户端→服务端请求密流，则需知道原目标地址头（`ATYP + 原 IP + 原 PORT`，IPv4 共 7 字节）及紧随的请求前缀，才能还原整块 16 字节明文。
3. 计算密钥流 `K = C1 xor P1`（取与目标前缀同长的字节）。
4. 构造伪造明文前缀 `P1'`：`ATYP=0x01` + 目标 IPv4 四字节 + 两字节端口（可换成域名/可达的内网地址）。
5. 生成伪造密文 `C1' = P1' xor K`，再用零字节补齐到 16 字节分组边界，拼成 `IV + C1' + 填充 + 原密文`，发送给 ssserver。
6. 在伪造的目标地址上监听，观察到 ssserver 主动连接即验证成功；可进一步把目标指向内网主机/端口做可达性探测。
7. 记录原始密文、伪造明文、发送内容与连接结果作为证据。

## PoC

```python
import socket, binascii

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# 捕获到的原始密文流（前 16 字节为 IV，之后为第一块密文）
c = binascii.unhexlify("212aba32327c579d239a405770677e2a...")

# 已知的首块明文前缀：HTTP 响应/请求首行固定以 HTTP/1. 开头（原文 PoC 使用首块明文为 HTTP/1. 的捕获密流）
plain = b"HTTP/1."

# 想伪造的新目标：ATYP=0x01, 10.19.4.171, 端口 7777
target = b"\x01" + bytes([10, 19, 4, 171]) + (7777).to_bytes(2, "big")

# 由已知明密文求密钥流，再把首块密文改写为伪造前缀，补零对齐 16 字节分组
k = xor(plain, target)
new_c = c[:16] + xor(k, c[16:16 + 7]) + b"\x00" * (16 - 7) + c

s = socket.socket()
s.connect(("127.0.0.1", 20002))  # ssserver 端口
s.send(new_c)
```

执行后 ssserver 会尝试连接 `10.19.4.171:7777`；在该地址监听或抓包即可确认重定向成功。原始密文、偏移与目标地址按实际抓包替换，上述为最小化结构示意。

## 变体与关联

- 变体：UDP 转发同样按 `IV + CFB` 处理，可对 UDP 报文做同等伪造；目标地址头支持域名（`ATYP=0x03` + 长度 + 域名）与 IPv6（`ATYP=0x04`），可把连接引向任意可达地址。
- 变体：其他无认证流密码（RC4、ChaCha20 无 MAC 用法）同样存在已知明文伪造/位翻转；有 MAC 但 MAC-then-encrypt 或 MAC 可预测的实现另需考虑。
- 关联：[[crypto-aes-cbc-known-key-constraint-plaintext-forgery]]（已知 KEY/IV 的 CBC 明文伪造，思路相近但不需要密钥）、[[crypto-aes-gcm-nonce-reuse-keystream-xor]]（AEAD 的 nonce 复用问题）、[[crypto-aes-ctr-fixed-nonce-keystream-dek-unwrap]]（CTR 密钥流复用）。
- 边界：使用 AEAD（AES-256-GCM、ChaCha20-Poly1305）的现代 Shadowsocks 实现无法用此方法篡改；没有已知明文时需要先猜/诱导明文，或转向流量分析；伪造只能改变服务端连接目标与数据，不能直接读取加密内容。

## 检测与防御

- 协议侧：改用带认证的 AEAD 加密（`aes-256-gcm`、`chacha20-ietf-poly1305`），禁止 `aes-*-cfb`/`rc4-md5` 等无认证流密码。
- 部署侧：ssserver 只监听必要地址、限制来源 IP；对服务端产生的异常外联（尤其向内网地址/非常见端口）做监控与告警。
- 检测：流量侧识别 Shadowsocks 特征（固定 IV 长度、无 MAC、地址头结构）；主机侧审计代理服务进程与配置中的加密方式，发现仍在使用 CFB 系 cipher 的实例应升级/更换配置。
