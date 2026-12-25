---
id: mobile-android-tcp-port-search-rc4-base64-decrypt
title: Android 自定义 TCP 协议加密定位：Burp 抓不到登录包时用热点 + Wireshark 抓 Base64 密文，smali 搜端口号（十进制 8866 / 十六进制 0x22a2）定位 ServerConfig/PushManager.sendMessage → MyTimeUtils.data_encrypt 的 RC4（硬编码 key）+ Base64，写解密工具并用 nc 重放验证
type: scenario
domain: mobile
path: mobile/android
technique: android-tcp-port-search-rc4-base64-encrypt
tags:
- android
- mobile
- reverse
- tcp
- protocol
- rc4
- base64
- smali
- jeb
- wireshark
- decrypt
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T22:55:38+08:00'
  notes: 已对照原文全文与 19 张截图核对：04.png POST /mobile/verify?mobile=…&appid=AndroidWear&sn=…&t=1512438403；05/06.png Wireshark 抓到 58926→8866 的 273 字节 Base64 TCP 载荷；14.png smali 搜 0x22a2 命中 PushManager$1 const/16 v5,0x22a2 与 ServerConfig PORT:I=0x22a2（包名已改 com.example）；15/16.png connect(new InetSocketAddress(ServerConfig.getHostName(),8866)) 与 sendMessage 中 data_encrypt 后 session.write；17.png data_encrypt 为 Cipher.getInstance("RC4") + SecretKeySpec("22690dfba7ab83b4") + Base64.encode(...,2)；18/19.png 图形化解密工具与 nc 重放解密出 r=login、n=-10、登录已过期。卡片将原文的短信验证码说法修正为注册流程 /mobile/verify 接口（原文仅称注册数据包、getVerify + sendCheckCodeCallBack）；厂商/应用域名/IP/作者已匿名化，salt 与 RC4 key 作为算法常量保留；原文无受影响版本。dedup 仅命中自身，related 均为不同加密/抓包链；未在本机复现。
url: /docs/mobile/android/mobile-android-tcp-port-search-rc4-base64-decrypt/
draft: false
kb_aliases:
- 0x22a2 端口定位
- smali 搜端口号定位加密函数
- Android TCP 协议 RC4
- data_encrypt RC4 Base64
- 热点 + Wireshark 抓安卓流量
- nc 重放验证协议
- Base64.encode NO_WRAP
---

## 一句话结论

App 登录走自定义 TCP、Burp 代理抓不到时：电脑开热点让手机连上、用 Wireshark 抓热点网卡，看到一条 273 字节、纯 Base64 文本的 TCP 包（目的端口 8866）；把 dex 转 smali 后用 Android Killer 同时搜端口号的十进制 `8866` 与十六进制 `0x22a2`，命中 `ServerConfig.PORT = 0x22a2` 和 `PushManager` 的连接/发送函数；跟进 `sendMessage` → `MyTimeUtils.data_encrypt`，发现是 `Cipher.getInstance("RC4")` + 硬编码 16 字节 key，再 `Base64.encode(..., 2)`（NO_WRAP）——据此写 RC4+Base64 解密小工具解开抓到的密文，并用 `nc <ip> 8866` 重放密文、解密响应，协议就通了。

## 原理

- **为什么 Burp 抓不到**：Burp 只能代理 HTTP(S)；登录请求走 App 自己的 TCP 客户端（`PushManager` 用 `connector.connect(new InetSocketAddress(ServerConfig.getHostName(), 8866))` 直连），不经过 HTTP 代理。
- **抓包环境**：电脑起热点、手机连热点，Wireshark 抓热点网卡（原文建议抓包时间短一些，方便找包）；逐个 TCP 包翻，找「特殊」的包——一条 273 字节、内容全是 Base64 可打印字符的 TCP 载荷（源端口 58926 → 目的 8866）很可疑；对该 IP 反查域名确认是目标应用的域名。
- **端口号搜索（关键：两种进制都搜）**：程序里端口可能以十进制或十六进制常量出现，JEB 反编译会把 `0x22a2` 显示成 8866。所以在 smali 里 `8866` 和 `0x22a2` 都要搜：
  - `smali/com/example/minapush/PushManager$1.smali`：`const/16 v5, 0x22a2`；
  - `smali/com/example/minapush/ServerConfig.smali`：`.field public static final PORT:I = 0x22a2`。
- **定位发送与加密**：JEB 看 `PushManager` 的 `connect`：`connector.connect(new InetSocketAddress(ServerConfig.getHostName(), 8866))`（连接处没有有用信息）；继续翻这个类找到 `sendMessage(String arg9)`：`arg9 = MyTimeUtils.data_encrypt(arg9); this.session.write(arg9);`——写到 socket 之前先加密。
- **加密算法**（`MyTimeUtils.data_encrypt`）：
  ```java
  Cipher cipher = Cipher.getInstance("RC4");
  cipher.init(1, new SecretKeySpec("22690dfba7ab83b4".getBytes("UTF-8"), "RC4"));
  return new String(Base64.encode(cipher.update(raw_data.getBytes(Charset.forName("UTF-8"))), 2), Charset.forName("UTF-8"));
  ```
  即 RC4（key 是硬编码 16 字节字符串）→ Base64；`Base64.encode(..., 2)` 的 flag 2 是 Android 的 `NO_WRAP`，输出单行不折行。
- **验证闭环**：原文写了图形化解密工具（左 JSON 明文、右 Base64 密文，加密/解密按钮）解开登录密文，得到如 `{"q":"login","o":"...","username":"...","auth":"...","t":"...","v":"...","device_id":"...","device_name":"..."}` 的明文 JSON；再用 `nc <ip> 8866` 把密文字符串原样发过去，收到响应密文，解密得 `{"r":"login","o":"...","t":"...","n":"-10","data":"对不起，登录已过期，请检查后再试。"}`，说明协议理解正确。
- **原文未说明**：8866 上的应用层是否有长度前缀/分隔符（原文直接 `session.write(str)`，nc 直接发密文字符串即可收到响应）；除 login 外还有哪些命令字。

## 触发条件

- App 存在非 HTTP(S) 的自定义 TCP 协议（Burp 代理抓不到对应功能的流量）。
- 能抓手机流量：手机连电脑热点，Wireshark 抓热点网卡（或等价抓包环境）。
- 能拿到 dex/smali 做静态分析（Android Killer / jadx / JEB）。
- 加密为对称算法且 key 硬编码在客户端（本例 RC4）。

## 利用步骤

1. Burp 代理下先抓 HTTP：注册流程的 `/mobile/verify` 接口（`getVerify`，回调为 `sendCheckCodeCallBack`）能抓到；点登录没有任何包 → 怀疑走 TCP。
2. 电脑开热点，手机连上；Wireshark 抓热点网卡（尽量短），过滤 TCP。
3. 逐包看载荷：发现一条 273 字节、纯 Base64 文本的 TCP 包（目的端口 8866）；IP 反查确认应用域名。
4. dex 转 smali，Android Killer 搜 `8866` 与 `0x22a2`（两种进制都搜）→ `PushManager$1.smali` 的 `const/16 v5, 0x22a2`、`ServerConfig.smali` 的 `PORT:I = 0x22a2`。
5. JEB 跟 `PushManager.connect`（`InetSocketAddress(host, 8866)`）→ 翻到 `sendMessage` → `MyTimeUtils.data_encrypt`（RC4 + 硬编码 key + Base64 NO_WRAP）。
6. 写 RC4+Base64 解密工具（见 PoC），解开抓到的密文 → 得到明文 JSON 结构。
7. `nc <ip> 8866`，粘贴 Base64 密文发送 → 解密响应（如「登录已过期」），确认字段名与协议。
8. 之后可按同样算法加密任意明文 JSON 发送/重放。

## PoC

```java
// 源码关键（原文 16/17.png）
// PushManager.sendMessage:
//   arg9 = MyTimeUtils.data_encrypt(arg9);
//   this.session.write(arg9);
public static String data_encrypt(String raw_data) throws Exception {
    Cipher cipher = Cipher.getInstance("RC4");
    cipher.init(1, new SecretKeySpec("22690dfba7ab83b4".getBytes("UTF-8"), "RC4"));
    return new String(Base64.encode(cipher.update(raw_data.getBytes(Charset.forName("UTF-8"))), 2),
                       Charset.forName("UTF-8"));
}
```

```python
# 等价的 RC4 + Base64 解密/重放（标准 RC4，key 为源码中的 16 字节字符串）
import base64

KEY = b"22690dfba7ab83b4"

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

def decrypt(b64: str) -> str:      # 服务端/抓包来的密文
    return rc4(KEY, base64.b64decode(b64)).decode("utf-8")

def encrypt(plain: str) -> str:    # 构造新请求（等价 Base64.encode(..., 2) = NO_WRAP）
    return base64.b64encode(rc4(KEY, plain.encode("utf-8"))).decode()
```

原文流程：GUI 工具解密抓到的密文 → `nc <ip> 8866` 粘贴 Base64 密文 → 收到响应密文 → 再用工具解密验证。

## 变体与关联

- **抓包替代**：不走 Wireshark 时可用 Frida hook socket（[[mobile-android-frida-libc-sendto-recvfrom-native-socket-capture]]、[[mobile-android-java-layer-socket-jni-hook-traffic-capture]]）。
- **同类协议加密还原**：[[mobile-android-apk-aes-cbc-random-iv-prepend-request-protocol-replay]]、[[mobile-android-hardcoded-des-key-static-decrypt-traffic]]。
- **同文 HTTP 签名部分**：注册流程 `/mobile/verify` 接口的 `t`/`sn` 查询参数签名与 Burp 扩展自动重算（同类场景的既有卡：[[mobile-android-login-codesign-md5-burp-auto-resign]]）。
- **边界**：如协议走 TLS 或 key 是 native/动态派生，需改走脱壳/hook 定位；若应用层带长度头/魔数，nc 重放要按同样格式补全。

## 检测与防御

- **检测特征**：APK 内硬编码 RC4 key/端口常量；明文 JSON 直接经裸 TCP 发送；载荷是可打印 Base64 文本。
- **防御**：用 TLS + 证书绑定防抓包；密钥动态协商/不硬编码；用 AEAD 加密并加时间戳/nonce 防重放；不要使用 RC4。
