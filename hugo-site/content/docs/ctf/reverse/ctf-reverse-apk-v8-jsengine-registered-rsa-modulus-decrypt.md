---
id: ctf-reverse-apk-v8-jsengine-registered-rsa-modulus-decrypt
title: APK 内嵌 V8 执行远程 JS：自注册 my_encryption→RSA 加密，逆出模数分解后解密外传文件内容
type: scenario
domain: ctf
path: ctf/reverse
technique: v8-jsengine-registered-rsa-modulus-decrypt
tags:
- ctf
- reverse
- apk
- v8
- jsengine
- jni
- rsa
- modulus-factorization
- traffic-decrypt
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:23:24+08:00'
  notes: 已对照原文与图 31-35 核对：MainFunction 构造调用 native execJS、HexUtils::fromHex 后按 20 字节 XOR key Qh!7Yf1r0rnj62 解出 JS、字符串 my_encryption 匹配后 FunctionTemplate::SetCallHandler 绑定 rsa_encrypt、RSAEncrypt 回调加载硬编码模数，PoC 中 p/n/enc 与原文一致；与既有 AutoJS AES、签名 RSA、混合 RSA-AES 卡链路不同，独立成立。
url: /docs/ctf/reverse/ctf-reverse-apk-v8-jsengine-registered-rsa-modulus-decrypt/
draft: false
kb_aliases:
- V8 JsExecutor 自注册加密函数
- JsExecutor rsa_encrypt
- APK V8 执行远程 JS
- 提取 RSA 模数分解解密
- FunctionTemplate SetCallHandler 逆向
- malapp V8
---

## 一句话结论

恶意 APK 把远程下发的 JavaScript 交给内嵌 V8 执行（JS 负责列目录/读文件并用自注册函数 `encryption.my_encryption` 加密外传），该函数在 `JsExecutor` 初始化时经 `FunctionTemplate::SetCallHandler` 绑定到 native `rsa_encrypt`；逆向 handler 找到硬编码 RSA 模数 `n`，因其含小素因子可直接分解，取 `e=0x10001` 算出私钥后解密流量中 hex 编码的文件内容，即得 `flag{V8_Js_engin3_i5_Awes0m3!}`。

## 原理

- **执行框架**：`MainFunction` 构造时把服务端地址交给 native `execJS`；native 侧向服务器发 HTTP GET 取回十六进制文本，`HexUtils::fromHex` 转字节，再用硬编码 XOR 密钥（本案反编译可见 `"Qh!7Yf1r0rnj62"`）解密出 JS 源码，随后在 V8 isolate 中执行（`N6St6...` 线程封装）。
- **JS 侧行为**：脚本生成 `session_id`，循环 `heartbeat()` 调 `httpPost(url+"/heartbeat")`；服务端返回命令 `list_dir`/`read_file`。读文件时调用 `encryption.my_encryption(file_content)`，把返回值 hex 后 POST 回 `/result`——外传数据就是 RSA 加密后的内容。
- **自注册函数定位**：`my_encryption` 并非 JS 内建，而是宿主注入的全局函数。`JsExecutor` 在初始化时按函数名匹配，用 `FunctionTemplate::SetCallHandler(&rsa_encrypt, ...)` 把它绑定到 C++ handler；逆向时可从字符串 `my_encryption`/`encrypt`/`rsa` 交叉引用找到该注册点，再跟进 handler。
- **RSA 实现缺陷**：`rsa_encrypt` 内部加载固定模数 `n` 与指数 `e=0x10001` 做教科书式 RSA（无填充/简单填充）。该 `n` 是 256 位且含小素因子 `p`（本案 `p=267080459792164810304149285205541345709`），用 gcd/试除即可分解 `n=p*q`，`d=e^{-1} mod (p-1)(q-1)`，对密文 `pow(c,d,n)` 还原明文。
- **为什么成立**：JS 引擎只负责执行，真正的加密在宿主 native handler；而 RSA 的安全性依赖模数难分解，小模数/小因子使私钥可现算。V8 注册函数的调用链（FunctionTemplate→SetCallHandler→handler）是确定性的，可从注册名直接定位。
- **链路还原**：解 XOR 得到 JS → 从流量找到 `read_file` 返回的 hex 密文 → 用分解出的私钥解密 → flag。

## 触发条件

- 目标 APK 使用 V8/JsEngine 执行远程或资产内 JS，并注入自定义函数（加密/网络/文件）。
- 自定义函数在 native 侧注册（`SetCallHandler`/`SetNativeDataProperty`/`FunctionCallbackInfo`）。
- 加密为 RSA，模数硬编码且可分解（小模数、共享素因子、小指数、无填充），或可被已知明文攻击。
- 流量中可见 hex/base64 密文与命令交互。

## 利用步骤

1. 反编译 APK，定位 native 库与 `execJS`；逆向取远程 JS 的请求、XOR/解码方式，还原出 JS 源码与分析命令协议。
2. 在 JS 中找 `encryption.my_encryption` 等宿主函数名，在 so 中字符串搜索该名称，交叉引用到 `JsExecutor` 注册逻辑，确认对应 handler（如 `rsa_encrypt`）。
3. 逆向 handler：定位模数 `n`（大整数常量/内存加载）、指数 `e`、填充方式；本案 `e=0x10001`。
4. 尝试分解 `n`：小因子试除/gcd（多模数共享素因子）/在线因子库；得到 `p,q` 后算 `d`。
5. 从流量提取 `read_file` 结果的 hex 密文，`pow(c,d,n)` 转字节解出明文 flag。

## PoC

```python
from Crypto.Util.number import long_to_bytes

enc = 0x00458c2ba99e8f209cbe6105df0f789ef056f1e4906139407320e2e0d46cd2db
n   = 0xC8B752FA2DA66A4B463495AEFF4AC4745072B5935B8F7DF6FECD3CCBBA42B8A5
p   = 267080459792164810304149285205541345709     # 小因子（试除/gcd 得到）
q   = n // p
assert p * q == n

e = 0x10001
d = pow(e, -1, (p - 1) * (q - 1))
m = pow(enc, d, n)
print(long_to_bytes(m).decode())   # flag{V8_Js_engin3_i5_Awes0m3!}
```

```python
# 还原远程 JS（native 侧：hex -> XOR 固定 key）
print(bytes(b ^ k for b, k in zip(bytes.fromhex(traffic_hex), key)).decode())
```

## 变体与关联

- 注册方式变体：`SetCallHandler` 之外还有 `SetNativeDataProperty`、`SetAccessor`、QuickJS/Lua 的 `lua_register`/`lua_pushcfunction`；按"JS 里调用的函数名 → 宿主注册表"定位。
- RSA 缺陷变体：共享素因子（批量 gcd）、小指数广播、无填充导致小明文、模数过短可 ECM 分解；解密入口都是先恢复 `n,e` 再找弱点。
- 关联：APK RSA+AES 混合登录协议的逆向见 [[web-java-deser-fastjson-apk-hybrid-rsa-aes-gcm-login]]；Lua/wasm 多层加载见 [[ctf-reverse-apk-lua-bytecode-dex-wasm-rc4-chain]]。
- 局限：本案远程 JS 的 XOR 密钥与命令协议需从 so 与流量还原；若模数足够大且无弱点，RSA 不可破，只能转向窃取设备内明文。

## 检测与防御

- 检测（恶意样本分析）：APK 含 V8/QuickJS 引擎与远程 JS 下发、注册加密回调、硬编码 RSA 模数；外传流量为 hex 大整数。
- 防御（应用/系统）：不要用可分解的小模数或教科书 RSA；使用标准库 RSA-OAEP + 足够长度密钥；监控应用动态加载脚本与将文件内容 RSA 外传的行为。
