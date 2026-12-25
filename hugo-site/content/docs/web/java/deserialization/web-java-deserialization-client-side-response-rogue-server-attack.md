---
id: web-java-deserialization-client-side-response-rogue-server-attack
title: C/S 双端反序列化打客户端：服务端响应同样是序列化流，控制服务端后改开恶意服务端返回恶意序列化响应（ysoserial CommonsCollections3 calc.exe）或直连客户端本地接收端口
type: scenario
domain: web
path: web/java/deserialization
technique: client-side-response-deserialization-rogue-server
tags:
- java
- deserialization
- client-side
- cs-architecture
- rogue-server
- ysoserial
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:49:21+08:00'
  notes: 已对照原文全文与关键图（07 ysoserial CommonsCollections3 calc.exe 打客户端弹出计算器、03 响应 Content-Type application/x-serialization）核对：C/S 双端序列化、客户端本地 80/81 端口 HTTP 接收反序列化对象、控制服务端后返回恶意序列化响应/反弹 shell 攻击场景、ysoserial CC3 命令均与原文一致；无作者/机构/厂商名。dedup related（WebLogic T3、gRPC bytes、HSQLDB 伪服务端等）非同链，保留。未本地复跑。
url: /docs/web/java/deserialization/web-java-deserialization-client-side-response-rogue-server-attack/
draft: false
kb_aliases:
- 客户端反序列化攻击
- 响应包反序列化 RCE
- C/S 双端反序列化
- 客户端本地 80/81 端口 反序列化
- ysoserial CC3 打客户端
---

## 一句话结论

当 C/S 架构的客户端不仅发送序列化请求、还把服务端返回的序列化响应交给同一个反序列化逻辑解析时，攻击面就从服务端扩展到每一个客户端：攻击者控制服务端（或伪装服务端）后，对反序列化请求一律返回恶意序列化响应，客户端 `readObject` 即在本机执行 gadget；原文对安装版 Java 桌面客户端用 `ysoserial CommonsCollections3 "calc.exe"` 生成响应 payload 验证成功（弹出计算器），并指出该客户端还在本地 80/81 端口起 HTTP 服务接收反序列化对象，是同等性质的本地入口。

## 原理

- **双端对等反序列化**：原文系统是典型 C/S 模式——客户端为安装版 Windows 桌面程序（安装目录大量 Jar），服务端基于 JBoss；两端通信流量是序列化数据，客户端解析数据流量的模式和服务端一样（同样经 HTTP、同样 `ObjectInputStream` 反序列化），本地还起 80、81 端口接收反序列化对象。
- **响应也是序列化流**：作者回头想到「返回包也是序列化格式的」，于是把服务端返回包作为攻击输入——客户端反序列化响应的位置与服务端如出一辙，用 ysoserial 生成 CommonsCollections3 链的 `calc.exe` payload 打客户端，验证成功。
- **攻击场景**：攻击者控制服务器后，干掉原服务、自己开一个恶意服务端；凡有反序列化请求进来，都返回恶意响应包（如反弹 shell），所有使用该客户端的用户都会被攻击（原文原话）。
- **为什么成立**：客户端对服务端响应的信任度通常高于对请求的信任——服务端往往在边界做了加固，而客户端把来自远端的序列化对象直接 `readObject`，没有类型白名单；客户端 classpath 上有 CommonsCollections 等 gadget 库时直接可控。
- **本地端口的另一面**：客户端在本地监听 80/81 端口接收反序列化对象，本机同用户/低权限进程也可向该端口投递恶意序列化数据（需本地访问或浏览器/其他本机程序触发）。

## 触发条件

- 目标为 C/S 或富客户端架构，客户端会反序列化来自服务端（或本地 HTTP 端口）的 Java 原生序列化数据。
- 攻击者已控制服务端，或能实施中间人篡改响应，或能以伪服务端响应客户端请求 / 能访问客户端本地接收端口。
- 客户端 classpath 存在可用 gadget 库（如 CommonsCollections3）。

## 利用步骤

1. 抓包确认服务端响应体也是 Java 序列化流（`sr` 类名开头 / `ac ed 00 05` / `Content-Type: application/x-serialization` 等，见关联卡）。
2. 生成客户端侧 payload：`java -jar ysoserial-master.jar CommonsCollections3 "calc.exe" > CC3-desktop`（原文命令）。
3. 控制服务端（停掉原服务、开恶意服务端）或做响应篡改，把 payload 作为响应体返回给客户端。
4. 客户端解析响应触发反序列化 → 命令执行（原文验证为弹出计算器）；换成反弹 shell 载荷即可拿到桌面权限。
5. 同时检查客户端本地监听的 80/81 端口（HTTP 接收序列化对象），可作第二入口。

## PoC

```bash
# 原文命令：生成打客户端的 CommonsCollections3 载荷
java -jar ysoserial-master.jar CommonsCollections3 "calc.exe" > CC3-desktop
```

```text
# 投递方式：控制服务端后，对客户端请求返回该序列化 payload（HTTP 响应体）
HTTP/1.1 200 OK
Content-Type: application/x-serialization

<CC3-desktop 的序列化字节流>
```

## 变体与关联

- **关联**：流量识别见 [[web-java-deserialization-serialized-traffic-identification-signatures]]；服务端侧复现（Jdk7u21 ping DNS）见 [[web-java-deserialization-ysoserial-gadget-chain-switch-ids-signature-bypass]]；同类「伪服务端反打客户端」案例：[[web-java-component-hsqldb-rogue-server-object-column-client-deser]]、[[web-java-deserialization-fake-mysql-server-protocol-greeting-warnings-blob]]、[[web-java-deser-dubbo-registry-hijack-rogue-provider-consumer-rce]]、[[web-java-rmi-jrmp-listener-fake-registry-scanner-counterattack]]。
- **变体**：响应载体可为 HTTP 响应体、RMI 返回值、数据库结果集等任何客户端会反序列化的远端数据；gadget 链按客户端 classpath 选择。

## 检测与防御

- **防御**：客户端与服务端一样必须对反序列化做白名单（resolveClass 子类 / JEP 290）——不能只加固服务端；用 TLS + 证书校验/固定防响应被篡改。
- **检测**：客户端反序列化异常/崩溃，以及响应体含序列化魔数（`ac ed 00 05`/`rO0A`）后客户端派生子进程（calc/powershell/cmd）的关联告警；服务端行为突然变化（端口、证书）或网络指向未知 IP。
- **加固**：客户端本地监听端口只绑定 127.0.0.1 或直接取消本地反序列化端口；限制本机其他用户的连接。
