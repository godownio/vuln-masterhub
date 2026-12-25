---
id: web-java-component-weblogic-iiop-nat-raw-giop-key-nonexistent-channel
title: 'WebLogic IIOP NAT 环境原始 GIOP 三步利用：LocationRequest 取 KeyAddr + ServiceContext 填公网 iiop 地址 + op=_non_existent 开通道后再 bind_any；LDAP URL 用 # 填充定长'
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-iiop-nat-raw-giop-key-nonexistent-channel
tags:
- weblogic
- iiop
- giop
- nat
- corba
- cve-2020-2551
- exploit-dev
- jndi
cve:
- CVE-2020-2551
severity: critical
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: 10.3.6.0.0（原文明确受影响；测试矩阵另覆盖 12.1.3.0.0、12.2.1.3.0、12.2.1.4.0）
verification:
  verified_by: V1208
  verified_at: '2026-12-14T03:06:26+08:00'
  notes: '已对照原文全文与关键 13 张图片核对：NAT 下 LocateReply 返回 172.18.0.2 内网地址与客户端 NameService 解析失败、原始 GIOP 时序 LocateRequest/LocateReply/op=_non_existent/Location Forward/No Exception/op=bind_any、KeyAddr 长度 120、ServiceContext CodeBase iiop://10.10.10.168:7001、LDAP URL 用 # 填充到 0x60 均与原文及抓包截图一致。affected_versions 10.3.6.0.0 为原文明确。dedup 与既有 NAT javassist/IOR 改写卡相比多了 KeyAddr 复用、_non_existent 开通道与定长填充，PoC 不同，--force 理由成立。无 source 字段、无比赛名。'
url: /docs/web/java/component/weblogic/web-java-component-weblogic-iiop-nat-raw-giop-key-nonexistent-channel/
draft: false
kb_aliases:
- IIOP NAT 三步发包
- _non_existent 打开 IIOP 通道
- KeyAddr 复用
- ServiceContext CodeBase 公网地址
- LDAP URL
- 手写 GIOP bind_any
- Docker NAT IIOP 利用
---

## 一句话结论

当 WebLogic 处于 Docker/NAT 端口映射环境、客户端按 `LocateReply` 里的容器内网 IOR 建连失败时，可用原始 socket 手写 GIOP 绕过：先发 `LocationRequest` 取得 `KeyAddr`，再构造 `TargetAddress=KeyAddr`、`ServiceContext` 的 `SendingContext/CodeBase` 填公网 `iiop://host:port` 的 Request，以 `op=_non_existent` 打开/验证 IIOP 通道（服务端回 No Exception 或 Location Forward），随后以同一 KeyAddr 为目标发送 `op=bind_any` 携带恶意序列化 Any；替换 LDAP URL 时用 `#` 填充到固定长度（0x60）保持报文尺寸。

## 原理

- **NAT 下客户端失败的原因**：IIOP 的 `LocateReply`/IOR 里携带的是服务端视角的地址（容器内网 IP，如 `http://172.18.0.2:7001/...`），WebLogic 客户端按该地址建连会超时或反复 redirect；原始 GIOP 不解析 IOR、由攻击者直接指定目标与地址，因而可绕开。
- **KeyAddr 的作用**：GIOP Request 的 `TargetAddress` 可以是 `KeyAddr` 形式，值来自 `LocateRequest` 返回的命名服务 key（有有效期）。带 key 的请求可被命名服务正确路由到目标对象；若 key 过期，服务端会一直回 `Location Forward`，需要重新获取 key。
- **ServiceContext 填公网地址**：请求的 ServiceContext 中携带 `IDL:omg.org/SendingContext/CodeBase:1.0`，值为攻击者可达的 `iiop://公网IP:7001`，让服务端后续通信使用该地址，而不是容器内网地址。
- **op=_non_existent 开通道**：先以 KeyAddr 发送不存在操作的 Request，服务端回 `No Exception`（或 Location Forward），说明 key 与通道有效；随后再发 `bind_any`，避免直接发 bind_any 时因通道/地址问题失败。
- **为什么成立（本质）**：GIOP 是明文结构化协议，Request 的目标地址、ServiceContext 与 operation 都由攻击者自控；NAT 只是让 WebLogic 客户端库的 IOR 跟随逻辑失效，不影响攻击者按协议直接与公网映射端口对话。
- **LDAP URL 定长填充**：原始包中序列化 stub 的 URL 字段长度固定（原文按 0x60 处理），替换为真实 LDAP URL 时用 `#` 补齐到原长度，保持报文长度/字段对齐，否则发包会一直报错。`#` 在 URL 中作为 fragment 不影响 JNDI 解析。

## 触发条件

- 目标 WebLogic 未打 CVE-2020-2551 补丁，IIOP 命名服务经 NAT/端口映射对攻击者可达。
- 攻击者能发送原始 TCP/GIOP 报文（不受 WebLogic 客户端库 IOR 跟随限制）。
- 能先通过 `LocationRequest` 取得有效 key，并在有效期内完成后续请求。
- 序列化 payload 需带合法 TypeCode（可用同族 WebLogic 客户端库生成后拼接）。

## 利用步骤

1. 向公网映射端口发送 `LocationRequest`（GIOP msgType 3），从 `LocateReply` 中取得命名服务 `KeyAddr`（及 IOR，供参考）。
2. 构造 GIOP Request：`TargetAddress=KeyAddr`、`Operation=_non_existent`、ServiceContext 的 `SendingContext/CodeBase` 填 `iiop://公网IP:7001`；发送后确认服务端回 `No Exception`（或 Location Forward），表示通道可用。
3. 构造第二个 Request：同样 `TargetAddress=KeyAddr`，`Operation=bind_any`，body 为命名服务 `bind_any` 的 WName + Any（含 JtaTransactionManager 序列化数据与合法 TypeCode）。
4. 若需替换包内 LDAP URL，用 `#` 填充到固定长度（原文 0x60），保持包长一致。
5. 服务端反序列化 `JtaTransactionManager` 触发 JNDI lookup，按远程类加载或本地 gadget 完成利用（见关联卡）。

## PoC

GIOP Request 关键字段（原文抓包，`_non_existent` 阶段）：

```text
General Inter-ORB Protocol Request
  Request id: 4
  Response flags: SyncScope WITH_TARGET (3)
  TargetAddress: KeyAddr (0)
  Key Address Length: 120
  Key Address: .BEA.........AdminServer.........3IDL:weblogic/corba/cos/naming/NamingContextAny:1.0.........
  Operation length: 13
  Request operation: _non_existent
```

ServiceContext 中的公网地址（原文抓包）：

```text
ServiceContext
  IDL:omg.org/SendingContext/CodeBase:1.0
  value: iiop://10.10.10.168:7001
```

LDAP URL 定长填充（原文代码）：

```java
String append = "";
for (int i = ldapUrl.length(); i < 0x60; i++) {
    append += "#";
}
String url = ldapUrl + append;
```

抓包时序（原文）：`LocateRequest → LocateReply → op=_non_existent → Location Forward → op=_non_existent → No Exception → op=bind_any`。

说明：原文在 Docker NAT 环境验证了该发包流程与通道打开（No Exception），最终 RCE 依赖后续 JNDI/本地 gadget；未展示命令回显截图，故 confidence 定为 medium。

## 变体与关联

- **同场景不同实现**：[[web-java-component-weblogic-iiop-nat-giop-javassist-src-bypass]] 用 LocateRequest + rebind_any 直接手写 GIOP，或用 Javassist 改 `MuxableSocketIIOP.newSocket`、源码改 `locateIORForRequest`；[[web-java-component-weblogic-cve-2020-2551-iiop-nat-ior-host-bypass]] 用同名类覆盖/反射改写 `IOPProfile`/`ConnectionKey` 修正 IOR host。本卡的差异是 KeyAddr 复用、ServiceContext 填公网 CodeBase、以 `_non_existent` 先开通道，以及 LDAP URL `#` 定长填充。
- **核心反序列化链与探测**：见 [[web-java-component-weblogic-cve-2020-2551-iiop-bind-any-deserialization]] 与 [[web-java-component-weblogic-cve-2020-2551-iiop-exception-probe-version-match]]。
- **变体**：`_non_existent` 也可换成其他无害 operation 探测通道；key 过期时需重新 LocationRequest；不同 WebLogic 版本的 KeyAddr 结构与 Key 长度不同，需按抓包调整。
- **边界**：目标修补、IIOP 关闭、映射端口不稳定或中间设备改写 GIOP 时失效；`#` 填充长度需与目标版本 stub 一致。

## 检测与防御

- **检测**：IIOP 端口出现 `LocateRequest` 后紧跟 `op=_non_existent` 与 `bind_any` 的原始 GIOP 流量；ServiceContext 中出现外部 `iiop://` CodeBase 地址；请求 TargetAddress 为 KeyAddr 且 Key 长度/内容异常；payload 含 `JtaTransactionManager`、`aced0005`。
- **防御**：安装 Oracle CPU 修复 CVE-2020-2551；关闭或限制 IIOP 命名服务；启用 JEP290 反序列化过滤；网络层限制对 IIOP 端口的来源与异常 GIOP 报文；监控 WebLogic 对外的 LDAP/RMI 连接。
