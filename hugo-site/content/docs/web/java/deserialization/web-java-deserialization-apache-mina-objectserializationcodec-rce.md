---
id: web-java-deserialization-apache-mina-objectserializationcodec-rce
title: Apache MINA ObjectSerializationCodecFactory 原生反序列化 RCE（CVE-2024-52046）：解码器直接 IoBuffer.getObject 且无类白名单
type: scenario
domain: web
path: web/java/deserialization
technique: mina-objectserializationcodec-native-deserialization
tags:
- java
- apache-mina
- deserialization
- objectinputstream
- rce
- codec
- cve
cve:
- CVE-2024-52046
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: 2.0.X < 2.0.27；2.1.X < 2.1.10；2.2.X < 2.2.4（文章 16360 明确）
verification:
  verified_by: verifier-V1033
  verified_at: '2026-12-10T07:34:48+08:00'
  notes: 已对照原文核对；图01-08与正文一致（ProtocolCodecFilter解码断点、ObjectSerializationDecoder/AbstractIoBuffer.getObject、Evil readObject弹计算器、2.0.27 acceptMatchers白名单默认拒绝）；原文未写CVE编号，卡内已注明按修复版本对应的CVE-2024-52046；affected_versions按原文修复对比设置，未扩写区间；未执行PoC
  additional_notes: 2026-12-12 依文章 16360 补录完整影响区间（2.0.X<2.0.27、2.1.X<2.1.10、2.2.X<2.2.4），替换原先仅含 2.0.26 的表述。
url: /docs/web/java/deserialization/web-java-deserialization-apache-mina-objectserializationcodec-rce/
draft: false
kb_aliases:
- CVE-2024-52046
- Apache MINA 反序列化
- ObjectSerializationCodecFactory
- ObjectSerializationDecoder
- AbstractIoBuffer.getObject
---

## 一句话结论

使用 `ObjectSerializationCodecFactory` 的 Apache MINA 服务端，会把网络字节流经 `ObjectSerializationDecoder` → `AbstractIoBuffer.getObject()` 直接交给 Java 原生反序列化（`readObject`），且旧版本不限制可反序列化的类；攻击者向 MINA 端口发送恶意序列化对象（自定义 `readObject` 或服务端 classpath 上的 gadget 链）即可在服务端执行命令，2.0.27 起修复为需手动配置允许类、默认拒绝所有类。

## 原理

- **编解码器在业务判断前就反序列化**：MINA 的 `ProtocolCodecFilter` 在 `messageReceived` 中调用 `decoder.decode(session, in, decoderOut)`；`ObjectSerializationCodecFactory` 创建的 `ObjectSerializationDecoder` 实现 `ProtocolDecoder`，负责把字节流还原为 Java 对象。
- **无类过滤的原生反序列化**：`ObjectSerializationDecoder` 最终在 `AbstractIoBuffer.getObject()` 里做 Java 原生反序列化（`ObjectInputStream.readObject`）；旧版本（如 2.0.26）没有 `ObjectInputFilter`/允许类白名单，流里声明什么类就实例化什么类，`readObject` 在类型检查之前已被执行。
- **业务层 instanceof 拦不住**：示例服务端在 `messageReceived` 里判断 `message instanceof Message`，但反序列化发生在过滤器链解码阶段，恶意对象的 `readObject` 早已执行，`instanceof` 只是事后检查。
- **利用形态**：演示用自定义 `Evil` 类的 `readObject` 直接 `Runtime.getRuntime().exec("calc")`；真实目标上没有攻击者的类，需使用服务端 classpath 上已有的 gadget 链（如 CommonsCollections 等可被 `readObject` 触发的链）构造序列化流。原文修复对比 `2.0.26...2.0.27`（对应 CVE-2024-52046）：白名单需在 `ObjectSerializationDecoder` 手动设置允许的类，否则默认拒绝所有类。

## 触发条件

- 目标使用 Apache MINA，并在 filter chain 中启用了 `ObjectSerializationCodecFactory`（处理 Java 对象序列化的 TCP 服务）。
- 使用受影响版本（原文以修复 diff 2.0.26→2.0.27 标注；未给出完整版本区间）。
- MINA 监听端口可从攻击者侧访问，且服务端 classpath 存在可触发命令执行的 gadget 链，或业务本身允许反序列化任意类。
- 未配置允许类白名单（旧版本无此能力）。

## 利用步骤

1. 识别 MINA 服务端口与协议：服务端使用 `ObjectSerializationCodecFactory` 时，通信内容为 Java 序列化流（魔数 `AC ED 00 05`）。
2. 在服务端 classpath 条件下选择 gadget 链（或复现环境把自定义 `Evil` 类同时放进服务端）并用序列化工具生成 payload 字节。
3. 通过 TCP 向 MINA 端口发送序列化流；解码阶段触发 `readObject`，命令在服务端执行。
4. 验证：复现环境中客户端 `session.write(new Evil(...))` 发送对象，服务端断点停在 `calc()`/命令执行处即成功。

## PoC

恶意类（复现环境，服务端 classpath 需存在该类）：

```java
public class Evil implements Serializable {
    private static final long serialVersionUID = 1L;
    private Object content;

    public Evil(Object content) { this.content = content; }
    public Object getContent() { return content; }

    public void calc() throws IOException {
        Runtime.getRuntime().exec("calc");
    }

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        calc();
    }
}
```

客户端用同一 codec 发送：

```java
session.write(new Evil("x"));
```

服务端配置（脆弱点）：

```java
acceptor.getFilterChain().addLast("codec",
    new ProtocolCodecFilter(new ObjectSerializationCodecFactory()));
acceptor.bind(new InetSocketAddress(9123));
```

真实目标将 `new Evil(...)` 换成 ysoserial 等生成的 gadget 序列化字节，直接写入 socket。

## 变体与关联

- 同类“原生反序列化触发点”卡：[[web-java-deserialization-nifi-getasanaobject-cache-state-deser]]（缓存可写即触发 ObjectInputStream.readObject）、[[web-java-deserialization-camel-jms-objectmessage-rce]]（JMS ObjectMessage 自动反序列化）。
- 修复方式对照：[[web-java-component-ofbiz-cve-2021-26295-java-rmi-whitelist-bypass-jrmp-echo]] 的 SafeObjectInputStream 白名单被 `java.*` 放行绕过——白名单需严格限制具体类，不能只放行包前缀。
- 关联 CVE：CVE-2024-52046（原文未写编号，按修复版本 2.0.26→2.0.27 与行为对应）。

## 检测与防御

- 检测：MINA 端口流量出现 `AC ED 00 05`（Java 序列化魔数）；反序列化异常堆栈（`ObjectInputStream`、`readObject`）与随后的进程创建；非业务类出现在反序列化流中。
- 防御：升级到修复版本（2.0.27+，原文对比 2.0.26...2.0.27）；在 `ObjectSerializationDecoder` 显式配置允许类白名单（默认拒绝）；不要在暴露于不可信网络的端口使用 `ObjectSerializationCodecFactory`，改用 JSON/Protobuf 等安全协议；对 classpath 做 gadget 清理与 `ObjectInputFilter` 全局防护；网络隔离与端口访问控制。
