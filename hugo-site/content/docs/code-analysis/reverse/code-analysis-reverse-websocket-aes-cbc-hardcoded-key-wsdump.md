---
id: code-analysis-reverse-websocket-aes-cbc-hardcoded-key-wsdump
title: 桌面客户端本地 WebSocket 私有协议逆向：密文跨重启跨系统不变推出硬编码密钥，KANAL 定位服务 DLL 中 AES，IDA 找请求/响应两把十六进制密钥（CBC）并改造 wsdump 加解密
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: websocket-aes-cbc-hardcoded-key-wsdump
tags:
- code-analysis
- reverse
- websocket
- aes-cbc
- hardcoded-key
- crypto
- windows-dll
- ida
- wsdump
- protocol-reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:44:26+08:00'
  notes: 已对照原文与图 05-08 核对：密文跨应用重启/设备重启/换系统不变推硬编码密钥；PEiD 插件 KANAL 检出 RIJNDAEL 等 8 个加密签名；IDA 中 QByteArray 构造两把十六进制密钥 0c7d11ec8a047e334c9e6b39d8055ed6（请求）与 d28ab6bbebf3d513068bff2a2f2e633a（响应），图 07 逐字一致（32 个十六进制字符，原文正文称 32 字节，卡内已注明）；对照开源 AES 实现确认 CBC；改造 wsdump 加解密后 /general 得明文 JSON（APP_VERSION 1.1.6）。grep 确认卡内无品牌/型号/厂商/公司名。dedup 仅自身自比，余为 related（前端 RSA+AES 登录、autoDecoder、CTF 流量解密等）非同链。cve []、无 affected_versions 正确；未实测复现。
url: /docs/code-analysis/reverse/code-analysis-reverse-websocket-aes-cbc-hardcoded-key-wsdump/
draft: false
kb_aliases:
- 硬编码 AES 密钥 客户端 DLL 逆向
- WebSocket 私有协议 AES-CBC 解密
- 请求/响应 两把硬编码密钥
- KANAL RIJNDAEL 识别
- wsdump 加解密改造
- 密文跨重启不变 硬编码 key
---

## 一句话结论

分析桌面客户端与设备的本地 WebSocket 私有协议时，密文在应用重启、设备重启甚至换操作系统后都不变即可推出密钥硬编码；用 PEiD 插件 KANAL 在服务端 DLL 里扫出 AES（RIJNDAEL）实现，IDA 交叉引用到密钥初始化处找到请求/响应两把十六进制字符串密钥，对照开源实现确认 CBC 模式后给 wsdump.py 加上加解密，即可读写该协议。

## 原理

- 密文在每次应用重启后都一样、设备重启不影响、换操作系统运行结果相同 → 密钥不依赖会话与操作系统 → 硬编码在客户端里。
- 硬编码密钥多见于实现加解密的服务 DLL（原文为安装目录下的 WebSocket 服务 DLL，WebSocketServer.dll），其数据段里有 AES 常量/S 盒，签名工具可识别。
- KANAL（Krypto ANALyzer）列出 RIJNDAEL 相关条目（`RIJNDAEL [S] [char]`、`RIJNDAEL [S-inv] [char]`、Big number 等）及地址，据此在 IDA 定位加密函数。
- 模式判定：把反编译的轮函数/调用方式与开源 AES 实现对比，原文对比后确认 CBC。
- 密钥初始化：交叉引用到 QByteArray 构造，两串十六进制字符串即请求密钥与响应密钥（原文截图：`0c7d11ec8a047e334c9e6b39d8055ed6` 与 `d28ab6bbebf3d513068bff2a2f2e633a`）。
- 把加解密接入 wsdump 后，发往服务器的明文要加密、收到的密文要解密，即可用 wsdump 交互查看协议 JSON、枚举服务接口。
- 意义：协议"加密"只防明文窥探、不提供认证；密钥硬编码在可分发客户端里等于公开。

## 触发条件

- 桌面客户端与设备/本地服务之间走 WebSocket 私有协议，报文非明文；
- 客户端可获取（安装包/DLL），可做静态分析与抓包；
- 密文跨会话稳定（说明密钥硬编码而非协商）。

## 利用步骤

1. 抓包对比：多次重启应用/设备、换机器执行同一操作，密文一致 → 硬编码密钥。
2. 在安装目录找协议相关的 DLL（原文为 WebSocketServer.dll）。
3. 用 PEiD + KANAL（或 FindCrypt 类签名）扫加密特征，得到 RIJNDAEL 表条目及地址。
4. IDA 跟进加密函数，与开源 AES 实现比对确认 CBC；交叉引用找密钥初始化（QByteArray 构造参数即两串十六进制字符串）。
5. 用两把密钥分别处理请求/响应，改造 wsdump：发送前加密、接收后解密。
6. 连接 ws://victim:19870/general 等接口，阅读协议 JSON、枚举服务接口并进一步调用。

## PoC

原文截图（IDA）显示密钥初始化：

```c
QByteArray::QByteArray((QByteArray *)&a3, "0c7d11ec8a047e334c9e6b39d8055ed6", -1); // 原文称第一把用于请求
...
QByteArray::QByteArray((QByteArray *)&a3, "d28ab6bbebf3d513068bff2a2f2e633a", -1); // 原文称第二把用于响应
```

工具识别：KANAL 报 "Detected 8 crypto signatures"，列出 RIJNDAEL [S] / [S-inv] 等 8 条（1.2s）。

解密效果：wsdump 加解密后 `/general` 返回明文 JSON（APP_VERSION 1.1.6、FILE 哈希、服务 URL 列表）。

两把密钥字符串为 32 个十六进制字符（原文正文称"32 字节的字符串"），只对应原分析的应用版本；正文与截图还提到请求/响应各用一把。

## 变体与关联

- 拿到密钥后的实际攻击链见 [[iot-drone-assistant-websocket-wifi-password-hijack]]。
- 通用算法/密钥识别：[[code-analysis-reverse-crypto-encoding-identification-decrypt]]；前端硬编码 AES 流量解密：[[front-end-hardcoded-aes-ecb-traffic-decrypt]]；AES-CBC 接口还原：[[tools-burp-mitmproxy-dual-chain-aes-cbc-yakit-hotload-phone-bruteforce]]。

## 检测与防御

- 检测：客户端内是否内置对称密钥（可被提取，天然不安全）；本机服务监听端口上出现自研客户端工具连接。
- 防御：不要用硬编码密钥做协议安全；改用设备侧协商的会话密钥或设备认证；本地服务只绑回环地址并做认证。
