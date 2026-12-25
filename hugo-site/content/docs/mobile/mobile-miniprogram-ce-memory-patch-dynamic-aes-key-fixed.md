---
id: mobile-miniprogram-ce-memory-patch-dynamic-aes-key-fixed
title: 小程序每请求随机 AES 密钥经 RSA 包裹进 token 头且重打包被完整性校验拦截：用 Cheat Engine 改内存把随机源固定为 32 个 A，再借 Galaxy 脚本自动化加解密
type: scenario
domain: mobile
path: mobile
technique: miniprogram-ce-memory-patch-dynamic-aes-fixed-key
tags:
- mobile
- miniprogram
- wechat
- reverse
- cheat-engine
- memory-patch
- aes
- ecb
- dynamic-key
- burp
- galaxy
- mitm
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1025
  verified_at: '2026-12-10T05:10:54+08:00'
  notes: 已对照原文与抽验图核对：img02 AES_EN 为 ECB+Pkcs7，img04 randomString(t||32) 字母表 ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678 与卡 PoC 完全一致，img03 token=(0,e.RSAencrypt)(g) 确认随机密钥 RSA 包裹进 token 头，img05 抓包请求/响应均为 AES 密文，img09 CE 进程列表附加小程序进程（显示为小程序名），img13/14/15/16 地址 413C00992ED2 值 72→30（十六进制、Byte、激活红叉）与卡步骤一致，img20 the-x.cn 以 ECB/PKCS7/256bit/32 个 A 解密出 businessKey/businessParams/hospitalCode，img31 Galaxy X-Galaxy-Http-Hook 明文请求/响应与卡一致。与 Galaxy 工具卡、H5 Match/Replace 固定密钥卡、其他小程序 RSA/CDP 取钥卡均非同链，独立成卡成立。未验证点：WeChatAppEx.exe 为 PC 微信运行时通识推断，原文仅表述「进程名基本就是小程序名」；PoC 未在本机执行。另 worker notes 图号有小误（randomString 源码实为 img04，img05 为请求/响应抓包），不影响卡片内容。
url: /docs/mobile/mobile-miniprogram-ce-memory-patch-dynamic-aes-key-fixed/
draft: false
kb_aliases:
- Cheat Engine 固定小程序密钥
- CE 修改小程序内存固定 AES key
- 动态密钥固定为常量
- token 头 RSA 包裹 AES 密钥
- 小程序完整性校验绕过
- 重打包失败改内存
- Galaxy 自动化加解密小程序
---

## 一句话结论

当小程序每次请求随机生成 AES 密钥、用 RSA 公钥加密后放进请求头 `token` 参与传输（攻击者没有私钥、无法从流量反推密钥），且重新打包小程序会被完整性校验发现并自动回滚时，可用 Cheat Engine 附加到小程序进程，在内存的 JS 源码里把随机取字符表达式 `Math.random()*r` 的 `r`（字节 0x72）改成 `0`（字节 0x30），使随机串退化为固定值「32 个 A」，重启小程序让补丁生效后，全部请求/响应即变成用已知密钥的 AES-ECB 流量，再配 Burp Galaxy 插件 + 本地 FastAPI 脚本实现双向自动加解密与扫描。

## 原理

- **协议结构**：小程序用 `AES-ECB/PKCS7` 加密请求与响应体（Base64 传输，请求 body 外包一对双引号）。每次请求调用 `randomString(32)` 生成 32 字符随机串作为 AES 密钥，再用服务端 RSA 公钥加密成请求头 `token`；服务端用 RSA 私钥解出 AES 密钥后解密请求体，并用同一密钥加密响应。密钥不出现在明文流量中，没有 RSA 私钥就无法解出，所以「监听流量自行解密」这条路走不通。
- **为什么改内存可行**：加密函数运行在小程序客户端进程里（PC 微信的小程序运行时进程 `WeChatAppEx.exe`，进程名常显示为小程序名），客户端必须持有每次生成的明文密钥。小程序 JS 由运行时加载执行，其脚本源码以字节形式驻留在进程内存中；`randomString` 的实现是 `s += e.charAt(Math.floor(Math.random() * r))`，其中 `r = e.length`（字母表 32 个字符）。把内存里 `*r` 的字符 `r`（0x72）改成 `0`（0x30）后，表达式变成 `Math.random()*0 = 0`，`charAt(0)` 恒取字母表首字符 `A`，密钥恒为 `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`（32 字节 = AES-256 密钥）。
- **为什么必须重启小程序**：补丁改的是内存中的脚本文本，当前已加载/编译的代码不会即时重编；重新进入小程序触发脚本重新加载读取被改后的源码，补丁才生效（有概率多次重启才命中，判断标准是 CE 地址列表中的值保持为改后的 0x30 而非 `??`，也可右键浏览该内存区域确认字节已是 `30`）。
- **为什么重打包不行而改内存行**：重打包会破坏小程序包完整性，客户端检测到「小程序损坏」后自动重新下载原始包，改动被回滚；CE 改的是运行内存，不落盘、不改变包签名，完整性校验看不到。
- **自动化侧**：密钥固定后算法与密钥均已知，用 Burp 插件 Galaxy 的四个 HTTP hook（请求进 Burp 前解密、发往服务端前加密、响应进 Burp 前解密、返回客户端前加密）+ 本地 FastAPI 脚本即可透明加解密；Galaxy 还能把解密后请求转发给 xray/sqlmap 做后续漏洞扫描，解决「看得见明文之后」的利用问题。

## 触发条件

- 目标为 PC 微信运行的小程序，请求/响应体由 JS 层完成 AES 加密（非 WASM/原生插件实现，否则内存里没有可改的 JS 源码文本）。
- 密钥每请求随机生成、经 RSA 公钥加密后随请求头下发，攻击者不掌握 RSA 私钥，无法从流量直接解出密钥。
- 小程序存在完整性校验/防篡改，重打包固定密钥的改法会被发现回滚。
- 能在测试机以管理员权限运行 Cheat Engine 并附加到小程序进程；小程序进程内存可写（无强反调试/内存保护）。
- 授权测试场景，改包流量仅用于自身测试账号。

## 利用步骤

1. 反编译小程序包定位加密实现：确认 `AES-ECB/PKCS7`、`randomString(32)` 生成密钥、请求头 `token = RSAencrypt(随机串)`，并抓一条请求/响应确认 body 为 Base64 密文（请求体带双引号）。
2. 打开小程序，启动 Cheat Engine（选进程列表里的小程序进程，通常显示为小程序名，实际为 `WeChatAppEx.exe`），Open 附加。
3. 打开 Memory Viewer，右键 `Find memory`，Type 选 Text，搜索 `exports.randomString`，在内存 dump 中定位到 `Math.floor(Math.random()*r)` 所在字节区域（`r` 的字节值 0x72，位于 `* r` 两字节之间）。
4. 右键 `Add this address to the list`，类型 Byte、勾选 Hexadecimal，添加该地址（形如 `413C00992ED2`，值显示为 72）；双击 Value 改为 `30`，点击 Active 列使其出现红叉（激活冻结）。
5. 重新进入小程序（小程序右上角菜单 → 重新进入）；在 CE 地址列表中确认值仍为 `30`。若显示 `??` 或内存区域一堆 `??`，直接多次重启小程序；仍不行则重启 CE 后重新搜索、修改。
6. 验证密钥：抓一条密文 body，用在线/本地 AES 工具（ECB、PKCS7、256bit、密钥 32 个 `A`）解密，应得到 `businessKey/businessParams/hospitalCode` 等业务 JSON。
7. 部署自动化：Burp 安装 Galaxy 插件（需 AWS Corretto JDK 启动 Burp），Http Hook 页配置 host 表达式（如 `!request.isStaticExtension() && request.host=='目标域名'`）与本地脚本地址 `http://127.0.0.1:9000`，勾选 Hook Response 与 Auto Scan Decrypted Request；Setting 页配置 xray 被动扫描端口与 sqlmap 路径。
8. 从 GalaxyHttpHooker 的 `aes_ecb.py` 复制改写：`KEY = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`；`hookRequestToBurp` 去掉 body 两端双引号→Base64 解码→AES 解密；`hookRequestToServer` 加密→Base64→加双引号；响应方向同理（响应无引号）。
9. `uvicorn modify_aes_ecb:app --host 0.0.0.0 --port 9000 --workers 4` 启动脚本；此后 Proxy history/Repeater 中请求与响应均为明文（X-Galaxy-Http-Hook 头标识），改参重放自动重新加密，xray/sqlmap 可对解密流量做扫描。

## PoC

小程序侧随机密钥实现（内存中被 patch 的目标，示意）：

```javascript
exports.randomString = function (t) {
  t = t || 32;
  for (var e = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678",
           r = e.length, s = "", n = 0; n < t; n++)
    s += e.charAt(Math.floor(Math.random() * r));   // 把 *r 的 r 字节 0x72 改为 0x30
  return s;                                          // 密钥恒为 32 个 'A'
};
```

Galaxy 本地脚本核心（FastAPI，双向 AES-256-ECB/PKCS7）：

```python
KEY = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

def decrypt(content: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_ECB)
    return unpad(cipher.decrypt(content), AES.block_size)

def encrypt(content: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(content, AES.block_size))

@app.post("/hookRequestToBurp", response_model=RequestModel)
async def hook_request_to_burp(request: RequestModel):
    raw = request.content.decode().replace('"', '').encode()
    request.content = decrypt(base64.b64decode(raw))
    return request
```

启动：`uvicorn modify_aes_ecb:app --host 0.0.0.0 --port 9000 --workers 4`

说明：地址、GUID 类值随环境变化；PoC 为流程结构化复现，未在本机执行。

## 变体与关联

- **变体（改写返回值而非改随机源）**：也可直接把整个 `randomString` 的返回值固定写死，但需保持与原函数返回等长，缺的字节用注释等方式填充，避免破坏后续代码/内存布局。
- **变体（无完整性校验时）**：若小程序没有包完整性校验，重打包把密钥改为固定值更简单直接；本卡针对「重打包被回滚」的加固场景。
- **变体（密钥可在运行时获取时）**：若可通过开发者工具 CDP/MCP 注入 hook 或 JsRpc 在客户端上下文取到每次的明文密钥，则不需要改内存，见 [[mobile-miniprogram-sm-crypto-protocol-burp-transparent]]。
- **关联**：[[web-generic-auth-frontend-js-random-key-fixation-autodecoder]]（同为「把随机表达式乘 0 固定密钥」，但那边是 H5/公众号、借 Burp Match/Replace 改写 JS 响应，要求无 JS 完整性校验；本卡是小程序完整性校验会回滚改动、无法改包/改流量的场景，退而改进程内存，并换用 Galaxy 自动化）；[[mobile-miniprogram-aes-cbc-rsa-wrapped-iv-key-sign-replay]]（同是 RSA 包裹密钥随头下发，但 RSA 私钥硬编码在前端，可直接解出 key/iv，无需改内存）；[[mobile-miniprogram-custom-aes-key-sign-recompute-id-enumeration]]（AES-ECB 但密钥由常量派生，无需 patch）；[[tools-burp-galaxy-http-hook-dynamic-key-capture]]、[[tools-burp-galaxy-jsrpc-auto-encrypt-decrypt-sign]]（Galaxy 自动化加解密的工具侧用法，本卡是「密钥不可得」场景下的客户端内存补丁前提）。
- **边界**：加密实现下沉到 WASM/原生插件时内存中无可改的 JS 源码文本，本链失效；服务端若对 token 里的密钥做额外绑定校验或要求密钥与登录态一致，固定密钥可能被拒；内存补丁只解决「看得见」，业务漏洞（越权、注入等）仍需单独测试。

## 检测与防御

- **检测（防守方/蓝队）**：小程序客户端进程出现外部进程挂起/跨进程内存写入（Cheat Engine 类调试器附加 `WeChatAppEx.exe`、内存中脚本文本被改字节）；客户端版本/包哈希正常但请求密钥恒为常量（同一账号所有请求 token 解密后密钥相同——服务端可校验 token 内密钥是否符合随机性），或出现大量 ECB 相同明文分组的密文。
- **防御**：不要把客户端传输加密当作安全边界，业务鉴权、输入校验、对象级授权必须在服务端完成；服务端可在 token 中记录密钥并校验其随机性与一次性，拒绝重复密钥；小程序启用代码加固/完整性校验与反调试，提高内存篡改成本；对固定密钥产生的可重放密文（ECB 确定性）做风控；异常客户端流量（非官方 UA/环境、请求体格式细微差异）可作监控信号。
- **测试侧安全**：CE 为通用调试器，仅对授权目标使用；固定密钥与解密脚本按敏感信息处理，测试结束清理。
