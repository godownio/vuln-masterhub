---
id: mobile-android-cocos2d-lua-xxtea-http-sign-forge
title: Cocos2d-lua 游戏 APK 脚本 xxtea 还原：从 luac 取 sign、从 so 取 key 解密出硬编码密钥与 HTTP 签名算法
type: scenario
domain: mobile
path: mobile/android
technique: cocos2d-lua-xxtea-http-sign-forge
tags:
- android
- cocos2d
- lua
- xxtea
- apk
- reverse
- sign
- hardcoded-secret
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1140
  verified_at: '2026-12-13T09:27:15+08:00'
  notes: 已对照原文与图片核对：sign取法、strings找key、签名算法md5形式与X-Signature头、硬编码APPID/SECRET截图均一致；与既有魔改xtea卡为不同场景，保留
url: /docs/mobile/android/mobile-android-cocos2d-lua-xxtea-http-sign-forge/
draft: false
kb_aliases:
- cocos_decrypt
- luac 解密
- xxtea key 提取
- libcocos2dcpp.so 密钥
- 游戏 Lua 脚本解密
- 接口签名还原
---

## 一句话结论

Cocos2d-x/lua 游戏常把 assets 下的 `.luac` 用 xxtea 加密；从密文头部读出 sign、从 `libcocos2dcpp.so` 的字符串中提取加密 key，用 cocos_decrypt 类脚本还原 Lua 源码后，可直接读到硬编码的 AppSecret/接口密钥与 HTTP 请求签名算法，从而自算签名头，正常抓包改包并继续挖接口漏洞。

## 原理

- Cocos2d-x 对 lua 加密的官方轻量级方案是 xxtea：编译后的 luac 被加密，文件头带 sign（加密标记/签名值），密钥固化在引擎 so（如 `libcocos2dcpp.so`）中。
- 引擎启动时必须用同一 key 解密 assets 脚本再交给 Lua 虚拟机执行，因此 key 必然存在于 so 中，且通常紧邻 sign 字符串，可用 `strings` 检索定位。
- 解密后的 Lua 是明文业务逻辑：`wxapi.lua` 一类文件含 APPID/SECRET，`httpxxx.lua` 一类文件封装 HTTP 请求与签名算法；硬编码密钥和签名拼接方式可直接阅读。
- 常见签名形态：`md5("request_key=" + key + "&request_time=" + time + "&request_secret=" + secret + "||" + url)` 放入 `X-Signature` 头，同时携带 `X-Request-Key`/`X-Request-Time`。拿到 key/secret 后可对任意改包请求重算签名，绕过客户端防篡改。
- 为什么成立：对称加密的密钥必须随客户端分发；只要脚本仅用标准 xxtea 且密钥未运行时派生/白盒化，静态提取即可还原全部明文逻辑。

## 触发条件

- APK 使用 Cocos2d-x（含 lua 绑定）：assets 下有 `.luac`/`.luaxxxx` 等编译脚本，并存在 `libcocos2dcpp.so` 等引擎 so。
- 脚本仅使用标准 xxtea 加密，未二次魔改；key 未做运行时派生或白盒保护。
- 能获取 APK 并离线解密。

## 利用步骤

1. 解包 APK，确认 assets 下的 luac 文件（如 `main.luac`、`LuaDebug.luac`，后缀可自定义为 luax/luaxxxx）。
2. 取加密 sign：`hexdump -C xxx.luac | head -n 5` 读取文件头标记值。
3. 找 key：`strings libcocos2dcpp.so | grep -i <sign值> -A 3 -B 3`，在 sign 附近定位 xxtea key。
4. 用 cocos_decrypt 类工具输入文件路径、sign、key 解密；或用标准 xxtea 解密脚本自行复刻。
5. 解密后在脚本中检索关键文件与关键字：`wxapi.lua`（APPID/SECRET）、`httpxxx.lua`（请求封装与签名）、`apihubKey`/`apihubSecret` 等。
6. 复刻签名：按算法对改后的参数串计算 md5 填入 `X-Signature`，连同 `X-Request-Key`/`X-Request-Time` 发送，即可自由改包测试接口逻辑漏洞。

## PoC

无独立 PoC（原文给出签名算法形态，未提供完整脚本）：

```
md5("request_key=" + apihubKey + "&request_time=" + time + "&request_secret=" + apihubSecret + "||" + laterurl)
```

其中 `laterurl` 为按 key 排序拼接并 urlencode 的请求参数；`X-Signature` 头即该 md5 值，请求同时携带 `X-Request-Key` 与 `X-Request-Time`。

## 变体与关联

- 二次魔改 xxtea（改 delta/轮数/字序）需按 Lua/so 中实现自定义解密（见关联的魔改 XTEA 逆向卡）。
- 非 xxtea：脚本可能被自定义 XOR/RC4 加密，可在 `luaL_loadbuffer` 处动态 dump 明文（见加密 Lua 提取卡）。
- JS 技术栈小游戏可从 assets 的 js bundle 直接提取 key 与签名逻辑（见 Hybrid APK assets JS key 卡）。

## 检测与防御

- 不要把长期有效的 AppSecret/签名密钥硬编码在客户端；签名密钥应服务端下发或动态派生，并绑定设备与时效。
- 使用服务端可校验的 HMAC + 时间窗 + nonce 防重放；关键业务依赖服务端风控，不要以客户端签名作为防篡改手段。
- 客户端加固（so 加壳、字符串加密、白盒）只提高逆向成本；监控异常签名重放与批量接口访问。
