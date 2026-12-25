---
id: mobile-android-encrypted-body-sign-nonce-timestamp-replay-bypass
title: Android APP 防重放报文透明化改包：Java 层 hook 逆向 AES 体加密与 HMAC(body+timestamp+nonce) 签名，每次改包重生成 nonce/时间戳并重签后再加密
type: scenario
domain: mobile
path: mobile/android
technique: android-aes-hmac-nonce-timestamp-resign-burp-automation
tags:
- android
- app
- hmac
- sha1
- aes-cbc
- sign
- nonce
- timestamp
- anti-replay
- burp
- autodecoder
- api-testing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T08:06:24+08:00'
  notes: 已对照原文与13张图核对；修正Signature为40位十六进制、PoC改为图11的精确正则（去(?i)）；确认返回格式图09为5组CRLF；未对真实APP操作
url: /docs/mobile/android/mobile-android-encrypted-body-sign-nonce-timestamp-replay-bypass/
draft: false
kb_aliases:
- sign+nonce+timestamp 防重放绕过
- APP 加密报文改包
- HMAC-SHA1 请求重签
- AutoDecoder 接口加解密
- 算法助手 hook 加密算法
- 加密 APP Intruder 自动化
---

## 一句话结论

Android APP 把请求体做成 AES/CBC/PKCS5（Base64）密文，并在请求头里带上 `Signature`、`Nonce`（UUID）与 `Timestamp`，签名算法为 `HmacSHA1(key, 请求体 + timestamp + nonce)`——这套"加密 + 防重放"只防住了原样重放：在 Java 层 hook 或反编译拿到 AES 密钥与 HMAC key 后，实现一个本地加解密接口挂到 Burp 的 AutoDecoder 插件上，每次修改请求体都重新生成 nonce 与时间戳、按同一公式重算签名、再整体 AES 加密，就得到一份"内容任意、签名与新鲜度全部合法"的新请求，可透明改包并用 Intruder 批量自动化（如短信验证码接口枚举）。

## 原理

- **报文结构**：请求头 `Signature`（HMAC-SHA1 结果的 40 位十六进制串）、`Nonce`（每次随机的 UUID）、`Timestamp`（毫秒时间戳），请求体整体 AES/CBC/PKCS5Padding 后 Base64；响应对应加密。服务端校验 `HmacSHA1(key, body + timestamp + nonce) == Signature`，并用时间窗与 nonce 唯一性防重放。
- **为什么防重放挡不住改包**：防重放校验的是"签名与请求内容一致 + 时间戳新鲜 + nonce 未用过"，而签名 key 与算法完全在客户端（本例在 Java 层，不在 so/js）。攻击者不需要重放旧包，而是为每个新包重新生成 nonce（UUID）与当前时间戳，按同一拼接顺序重算 HMAC——三要素天然自洽，服务端无法区分"APP 生成"与"脚本生成"。
- **客户端加密不是安全边界**：APP 必须在本地完成加解密与签名，key/iv 必然存在于代码或运行时内存中；Java 层算法可用 hook 工具全局挂载（如算法助手）直接打印 AES/HMAC 的入参与 key，也可反编译 APK 静态定位，逆向成本远低于 so/js 层（Flutter/ObjC 端反而更难，可直接放弃改打 Android 端）。
- **透明化载体**：Burp 的 AutoDecoder 插件以"接口加解密"模式把每个请求体交给本地 Flask 接口 `/decode` 解密、把编辑后的明文交给 `/encode` 重新加密并重签。必须在插件里勾选"对数据头进行处理"——否则插件传给接口的 headers 为空，无法重放/替换 Signature、Nonce、Timestamp；接口返回格式固定为 `header + "\r\n"*5 + body`。
- **为什么要真机**：部分 APP 检测 root 与虚拟机环境，模拟器/云机容易被拒；实机 + 代理/VPN 模式抓包最稳。本例 iOS 端还有 fingerprintHash 风控，Android 端对抗弱，优先 Android。
- **落地效果**：改包后 Intruder 每条 payload（如手机号）都自动获得新的签名与时间戳，验证码发送等接口可批量爆破/枚举。

## 触发条件

- 已能抓到 APP 流量（代理/VPN 透明转发均可），报文为整体加密且带签名、nonce、时间戳头。
- 加解密与签名在 Java 层（或可 hook/反编译拿到 key 与拼接顺序）；若在 so 层且强混淆，成本升高。
- 服务端只校验签名一致性、时间窗与 nonce 唯一性，未绑定设备指纹或账号一次性挑战。
- 目标接口可被反复调用（无强频控/验证码），否则签名绕过也只是前置条件。

## 利用步骤

1. 抓包确认结构：请求头 `Signature/Nonce/Timestamp`，请求体/响应体为 Base64 加密串；记录一条合法请求作模板。
2. 逆向加密与签名：
   - 动态：用算法助手一类 hook 工具全局挂载 Java 加密算法，直接读取 AES 的 mode/padding/key/iv 与 HMAC 的入参、key；
   - 静态：jadx 搜索 `HmacSHA1`、`AES`、`Signature`、`uuid`，核对 `sign = HmacSHA1(body + timestamp + nonce)` 的拼接顺序。
3. 用同一密钥在本地验证能解密抓到的报文；对照源码确认 `nonce` 为 UUID、`timestamp` 为毫秒时间戳。
4. 编写 Flask 加解密接口：
   - `/decode`：取 `dataBody`（先 `strip()` 去掉表单转义/多余引号），AES 解密返回明文；有 `dataHeaders` 时按 `headers + "\r\n"*5 + body` 返回。
   - `/encode`：取修改后的 `dataBody` 与 `dataHeaders`，按 header 实际大小写用精确正则提取旧 `Timestamp/Signature/Nonce`（签名与 nonce 按十六进制字符集匹配，原文踩坑点为不要自作主张放宽大小写匹配）；生成新时间戳与 UUID；`message = body + new_timestamp + new_nonce`；`sign = HmacSHA1(key, message)`；在 headers 中替换旧值；AES 加密 body；按固定格式返回。
5. 在 AutoDecoder 中以"接口加解密"模式配置 `/decode`、`/encode`，勾选请求数据包与"对数据头进行处理"，设置加解密域名/明文关键字。
6. 验证 Burp 内已能查看明文、改包后重放成功（服务端不再报签名/时间戳错误）。
7. 对目标接口用 Intruder 批量发送 payload，每条请求由插件自动重签加密，完成枚举/爆破。

## PoC

```python
# Flask 加解密接口骨架（key/iv 为占位；不要记录真实密钥）
import re, uuid, time, base64
from flask import Flask, request
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hmac, hashlib

app = Flask(__name__)
KEY_IV = b"<client-side key/iv>"
HMAC_KEY = b"<client-side hmac key>"

def dec(body):
    return unpad(AES.new(KEY_IV, AES.MODE_CBC, b"<iv>").decrypt(base64.b64decode(body)), 16)

def enc(body):
    return base64.b64encode(
        AES.new(KEY_IV, AES.MODE_CBC, b"<iv>").encrypt(pad(body.strip().encode(), 16))
    ).decode()

@app.route("/decode", methods=["POST"])
def decode():
    body = dec(request.form.get("dataBody").strip())
    headers = request.form.get("dataHeaders")
    return headers + "\r\n"*5 + body.decode() if headers else body.decode()

@app.route("/encode", methods=["POST"])
def encode():
    body = request.form.get("dataBody")
    headers = request.form.get("dataHeaders")
    ts = str(int(time.time()*1000)); nonce = str(uuid.uuid4())
    msg = f"{body}{ts}{nonce}".encode()
    sign = hmac.new(HMAC_KEY, msg, hashlib.sha1).hexdigest()
    headers = re.sub(r"Timestamp:\s*\d+", f"Timestamp: {ts}", headers)
    headers = re.sub(r"Nonce:\s*[a-fA-F0-9\-]+", f"Nonce: {nonce}", headers)
    headers = re.sub(r"Signature:\s*[a-fA-F0-9]+", f"Signature: {sign}", headers)
    return headers + "\r\n"*5 + enc(body)
```

AutoDecoder 侧：接口模式填 `/decode`、`/encode`，勾选"请求数据包"与"对数据头进行处理"；接口调试的返回格式必须为 `header + "\r\n"*5 + body`。

## 变体与关联

- 前端/小程序同类"签名逆向 + autoDecoder 重签"：见 [[code-analysis-reverse-obfuscation-frontend-request-sign-reverse-resign]]（MD5/HMAC 拼接、timestamp 重算、越权/短信轰炸）。
- Android 静态逆向签名（SHA-256 重排 + AES-CBC 生成 sign 头）：见 [[mobile-android-aes-cbc-sign-header-hash-rotate]]；随机密钥 hook 固定 IV 解密见 [[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]。
- 小程序 AES 体 + 签名 + 重放：见 [[mobile-miniprogram-aes-cbc-rsa-wrapped-iv-key-sign-replay]]；自定义 AES + sign 重算 + id 枚举见 [[mobile-miniprogram-custom-aes-key-sign-recompute-id-enumeration]]。
- 请求/响应双层加密的自动化框架：见 [[code-analysis-reverse-frontend-request-response-encryption-automation]]。
- 移动端抓包环境：真机 + VPN/透明代理绕过 root/VM 检测见 [[mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy]]、[[mobile-android-anti-detection-root-emulator-proxy]]；算法助手屏蔽代理弹窗见 [[mobile-android-algorithm-aide-hide-proxy-vpn-dialog-block]]。
- 边界：若签名算法/密钥移到 so 层强混淆、或服务端把 nonce 与设备/会话绑定并下发一次性挑战，则本流程需先解决取 key 或挑战同步问题。

## 检测与防御

- 防御：客户端持有的 key 不能视为秘密——敏感接口应加服务端侧风控与业务频控（短信/登录接口限速、验证码一次性）；nonce 在服务端存储并校验一次性、时间戳窗口收紧，同时绑定会话/设备证明；关键操作引入服务端挑战或硬件/系统级证明（Play Integrity）。
- 检测：同一账号/设备在短时间内大量请求且 nonce 全为新值、请求体模式高度相似（自动化枚举特征）；签名/加密实现与官方 APP 版本行为不一致（如 UA/TLS 指纹与 APP 不符）。
- 响应：封禁异常来源、提高该接口风控等级，并对客户端加密方案做白盒评估而非依赖"加密不可逆"的假设。
