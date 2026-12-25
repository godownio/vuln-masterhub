---
id: mobile-android-react-native-hybrid-aes-ecb-rsa-envelope-key-extract
title: React Native 混合 App 协议 data/key 信封加密：Method Profiling 判定加密层并从 assets JS 提取时间戳派生 AES-ECB 密钥与 RSA 密钥解密流量
type: scenario
domain: mobile
path: mobile/android
technique: react-native-hybrid-protocol-aes-rsa-envelope-key-extract
tags:
- android
- react-native
- hybrid
- reverse
- method-profiling
- frida
- aes-ecb
- rsa
- jsencrypt
- cryptojs
- hardcoded-key
- traffic-decrypt
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1258
  verified_at: '2026-12-14T15:59:08+08:00'
  notes: 已对照原文与 5 张图片核对：ReactActivity 识别 RN、jadx 搜 key 仅命中 Facebook/Google SDK、alipay.security Cipher 硬编码诱饵、Method Profiling 栈 com.loc.n.a→q/w、断点与 Cipher Hook 均未命中、assets js 中 jsencrypt.js/aes.js/utils.js 与 AES-ECB 时间戳+123 派生密钥、RSA 公私钥硬编码、data/key 信封结构与响应解密逻辑均与原文一致；原文未标注受影响版本，卡片未设 affected_versions；dedup 与 dup-scan 无同链重复；PoC 为按原文逻辑重写，未实际复跑。
url: /docs/mobile/android/mobile-android-react-native-hybrid-aes-ecb-rsa-envelope-key-extract/
draft: false
kb_aliases:
- Hybrid App 加解密分析
- data/key 双字段加密
- Method Profiling 定位加密函数
- ReactActivity 识别 React Native
- JSEncrypt 公钥加密 AES key
- 时间戳派生 AES 密钥
- CryptoJS AES ECB 解密
- assets js utils.js 硬编码密钥
---

## 一句话结论

面对请求/响应整体加密的 Hybrid（React Native）Android App，抓包看到 `data`/`key` 双字段且 `key` 明显长于 `data`，即可判断为"AES 加密数据 + RSA 封装 AES 密钥"的信封结构；Java 层静态搜索只命中第三方 SDK 时，用 Method Profiling 采样调用栈定位候选函数，再以动态断点与 `Cipher` Hook 均无命中排除 Java 层，转向 APK 的 `assets` 目录按 `jsencrypt.js`/`utils.js` 与 `AESencrypt`/`RSAencrypt` 等函数名定位，可提取硬编码的 RSA 公/私钥与时间戳派生 AES 密钥的完整加解密逻辑，离线解密、构造与篡改任意报文。

## 原理

- **信封加密的结构识别**：`data` 是业务 JSON 的 AES 密文，`key` 是用 RSA 公钥加密后的 AES 会话密钥；AES 密文与原文同量级，而 RSA 密文固定长度（如 2048 位 = 256 字节 Base64 后 344 字符），所以 `key` 字段远长于短报文的 `data` 是混合加密的典型特征。
- **客户端密钥必然可达**：加密在客户端完成，AES 密钥要么硬编码在 JS，要么由客户端可复现的输入（时间戳、随机数、设备号）派生，RSA 公钥也必须内置；持有 APK 即具备还原算法的全部材料。应用层加密只提高抓包阅读成本，不构成机密性。
- **为什么 Java 层静态搜索无果**：`MainActivity extends ReactActivity` 表明业务逻辑跑在 React Native 的 JS bundle 里，DEX 中只有 RN 桥接与第三方 SDK；直接搜路由（如 `getAllFsOrderListByUser`）无结果、搜 `key`/`data`/`AES`/`RSA` 只命中 SDK 引用（如 alipay.security 的 `Cipher` 硬编码诱饵）都是这一架构的正常现象。
- **Method Profiling 的黑盒定位作用**：Android Studio Profiler 按 CPU 采样抓取调用栈，在登录等必然触发加密的操作期间观察，可按调用链找到 `toByteArray` → `PublicKey`/`Cipher` 一类可疑函数（原文为 `com.loc.n.a` 等混淆类，多为地图/定位 SDK 的同类加密，属诱饵）；这是"没有字符串线索时定位函数"的实用手段，但候选必须动态验证。
- **加密层的判定证据**：对候选函数下断点、同时 Hook `javax.crypto.Cipher` 记录算法与密钥；若断点不命中且 Hook 无任何输出，说明 Java 层未执行加解密，结合 RN 架构即可判定加密在 JS 层。
- **JS 侧还原**：解包 APK 后在 `assets` 中按文件名（`jsencrypt.js`、`aes.js`）和函数名（`AESencrypt`、`RSAencrypt`、`CryptoJS.AES.encrypt`）全局 grep，可定位 `utils.js` 中的加解密函数与请求封装；原文逻辑为：AES 密钥 = 13 位毫秒时间戳 + 固定盐拼接后截取前 16 字符（实际为时间戳 + `"123"`），`data` = AES-ECB/PKCS7(业务 JSON, 该密钥)，`key` = RSA/PKCS1v1.5(该密钥, 硬编码公钥)；响应同构，客户端用 JS 中硬编码的 RSA 私钥解出响应 `key` 字段后再 AES 解密 `data`。
- **为什么整条链成立**：算法、密钥、密钥派生规则全部位于客户端明文 JS 资源中，服务端只是用对应私钥解 `key` 再解 `data`，任何拿到 APK 的人都能离线重建加密器；当响应解密用的 RSA 私钥也内置在 JS 时，响应机密性同样失效，流量可任意解密、篡改与重放。
- **JSEncrypt 的命名陷阱**：原文 JS 中 `RSAencrypt` 对公钥调用 `setPrivateKey`、`RSAdecrypt` 对私钥调用 `setPublicKey`，变量名与实际密钥类型相反；应按 PEM 内容（是否含私钥参数）判断用途，不要按变量名或 API 名推断，否则会误用私钥去解请求方向而失败。

## 触发条件

- 目标为 Hybrid/React Native（或类似由 JS 引擎承载业务）的 Android App，APK 的 `assets` 目录含未加密的 JS bundle。
- 请求/响应使用客户端应用层加密，抓包可见密文字段（`data`/`key` 双字段或单一加密 body）。
- 密钥硬编码在 JS，或由时间戳/随机数/设备信息等客户端可复现输入派生。
- 动态验证（断点/Hook）需要设备可 root、应用可调试或可重打包；纯静态提取 JS 则不依赖设备。

## 利用步骤

1. 抓包分析字段结构：记录请求头 `timestamp` 与 body 中 `data`/`key` 的长度关系，判断为 AES 数据 + RSA 封装密钥的信封加密。
2. Java 层静态搜索：jadx 搜路由、`key`/`data`、`AES`/`DES`/`RSA`、`Cipher`；若结果全是第三方 SDK 且入口 Activity 继承 `ReactActivity`，判定为 React Native 混合开发，转向 `assets`。
3. Method Profiling：在登录等触发加密的操作期间抓取调用栈，定位可疑加解密函数（关注 `toByteArray`、`PublicKey`、`Cipher`、`arraycopy` 等调用链）。
4. 动态验证：对候选函数下断点，并 Frida Hook `javax.crypto.Cipher`（打印 `getInstance` 算法与 key）；断点不命中、Hook 无输出则排除 Java 层。
5. JS 定位：解包 APK，在 `assets` 中按 `jsencrypt.js`、`aes.js` 等文件名与 `AESencrypt`、`RSAencrypt`、`CryptoJS.AES.encrypt`、`setPublicKey` 等函数名 grep，定位 `utils.js` 一类工具文件；同时检查抓包中是否存在从服务端拉取 JS bundle 的请求，排除远程下发场景。
6. 还原算法：阅读加解密函数与请求封装，确认 AES 模式/填充、密钥派生规则（时间戳拼接与截断）、请求方向 RSA 公钥与响应方向 RSA 私钥；按 JS 逻辑本地重实现并验证能解密抓包密文。
7. 构造加解密工具（脚本或 Burp 加解密插件），解密流量、修改业务字段后重新加密重放，进入越权、重放、参数篡改等业务漏洞测试。
8. 原文案例参数：AES 密钥 = `(13 位毫秒时间戳 + "123sadsof313r24rsd")[:16]`（即时间戳 + `"123"`），与请求头 `timestamp` 同源；AES/ECB/PKCS7，RSA/PKCS1v1.5。

## PoC

```python
import base64, json
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

# 从 assets JS（jsencrypt.js/utils.js）中提取
RSA_PUB = RSA.import_key(open("request_pub.pem").read())    # 加密请求 key 字段
RSA_PRV = RSA.import_key(open("response_prv.pem").read())   # 解密响应 key 字段（客户端内置私钥）
SALT = "123sadsof313r24rsd"

def derive_key(ts_ms: str) -> bytes:
    return (ts_ms + SALT)[:16].encode()   # 13 位毫秒时间戳 + 盐，截前 16 字节

def encrypt_request(obj: dict, ts_ms: str) -> dict:
    key = derive_key(ts_ms)
    body = json.dumps(obj, separators=(",", ":")).encode()
    data = base64.b64encode(AES.new(key, AES.MODE_ECB).encrypt(pad(body, 16))).decode()
    rsa_key = base64.b64encode(PKCS1_v1_5.new(RSA_PUB).encrypt(key)).decode()
    return {"data": data, "key": rsa_key}   # 请求头 timestamp 与 ts_ms 一致

def decrypt_response(resp: dict) -> dict:
    aes_key = PKCS1_v1_5.new(RSA_PRV).decrypt(base64.b64decode(resp["key"]), None)
    plain = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(base64.b64decode(resp["data"])), 16)
    return json.loads(plain)

# 解密原始请求：私钥不在客户端时，请求方向只能加密不能解密；
# 响应方向因客户端持有私钥，可离线解密任意响应密文
```

```javascript
// 定位参考：Hook javax.crypto.Cipher，若整个登录流程无任何输出，即可判定加密不在 Java 层
Java.perform(function () {
  var Cipher = Java.use("javax.crypto.Cipher");
  Cipher.getInstance.overload("java.lang.String").implementation = function (alg) {
    console.log("[Cipher.getInstance] " + alg);
    return this.getInstance(alg);
  };
});
```

## 变体与关联

- 变体：加密在 native SO 中实现时，`Cipher` Hook 或断点会命中，转 SO 逆向（见 native key Hook 类卡片）。
- 变体：AES 密钥由随机数而非时间戳派生时，需在 JS 中复现随机源，或 Hook JS 引擎（Hermes/JSC）中的随机与加密函数。
- 变体：业务 JS 由服务端远程下发时本地 `assets` 无加密逻辑，需从抓包中找 bundle 下载请求并分析远端 bundle。
- 关联：[[mobile-android-uniapp-traffic-capture-okhttp-hook-encryption-locate]]（uni-app 抓包与 JS 侧加密定位）、[[mobile-android-hybrid-apk-assets-www-js-aes-key-method-idor-enumeration]]（Hybrid assets/www 前端密钥泄露与越权链）、[[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]（随机 key 的 Hook 解密）、[[mobile-android-hardcoded-des-key-static-decrypt-traffic]]（硬编码密钥静态解密流量）。
- 边界：JS 加密/混淆且密钥服务端动态下发并绑定设备认证、服务端强制签名与防重放时，单纯还原加密不足以篡改业务；原文止步于协议解密能力，未展示具体服务端漏洞利用。

## 检测与防御

- 检测（测试视角）：`assets` 内 JS bundle 出现 CryptoJS/JSEncrypt 引用与密钥常量；流量呈现 `data`/`key` 双字段信封结构且 `key` 长度恒定；请求头时间戳与密文成对出现。
- 防御：不要把长期 AES 密钥与 RSA 私钥放在客户端；响应密钥改用服务端会话密钥或 TLS 层保障，避免客户端内置私钥；服务端对业务请求做会话绑定签名与防重放，授权校验必须在服务端完成。
- 加固：JS 资源混淆/加密、密钥分片与运行时拼装只能提高逆向成本；检测 Frida/调试器可延缓动态分析，但都不能替代服务端侧的安全设计。
