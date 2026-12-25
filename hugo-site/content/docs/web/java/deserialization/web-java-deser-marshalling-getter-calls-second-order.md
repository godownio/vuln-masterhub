---
id: web-java-deser-marshalling-getter-calls-second-order
title: 二次 marshalling 触发 getter：已被反序列化的对象再进入序列化时被调用全部 getter，撞 TemplatesImpl.getOutputProperties/JdbcRowSet.getDatabaseMetaData/SignedObject.getObject 等 sink
type: scenario
domain: web
path: web/java/deserialization
technique: marshalling-getter-calls-second-order
tags:
- java
- deserialization
- marshalling
- getter
- second-order
- templatesimpl
- jndi
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:18:07+08:00'
  notes: 已对照原文 5.1 Marshalling Getter Calls 节核对：基于 Bean 属性的 marshaller 在 marshalling 时调用对象所有属性 getter、预先 unmarshal 的对象（不一定是同一机制）再进入 marshalling 会触发新方法调用、四个 sink（Xalan TemplatesImpl.getOutputProperties 执行字节码、JdbcRowSetImpl.getDatabaseMetaData 触发 JNDI lookup、org.apache.xalan.lib.sql.JNDIConnectionPool.getConnection 触发 JNDI lookup、java.security.SignedObject.getObject 触发 Java 反序列化）均与原文一致；原文为论述加 sink 列表、未给完整异步入链 PoC，卡片已注明无 PoC；无版本声明；无未验证点
url: /docs/web/java/deserialization/web-java-deser-marshalling-getter-calls-second-order/
draft: false
kb_aliases:
- marshalling getter calls
- 序列化时调用 getter
- 二次序列化 getter 触发
- 序列化阶段 getter sink
- unmarshal 后 marshal 触发
---

## 一句话结论

基于 Bean 属性的 marshaller 在 marshalling（序列化）一个对象时会对它的所有属性调用 getter；攻击者经任一机制 unmarshal 得到的对象若没有被丢弃、最终又到达某条 marshalling 流程（写回响应/缓存/session 存储等），就会在序列化阶段触发一批新方法——`TemplatesImpl.getOutputProperties()` 执行提供的字节码、`JdbcRowSetImpl.getDatabaseMetaData()` 发出 JNDI lookup、`JNDIConnectionPool.getConnection()` 发出 JNDI lookup、`SignedObject.getObject()` 触发内层数据的 Java 反序列化；这是“只关注 unmarshalling 阶段会漏掉”的第二类执行面。

## 原理

- **marshaller 读属性即调 getter**：基于 Bean 属性（JavaBean 约定）的 marshaller 序列化对象时，要调用所有声明属性的 getter 来读取当前值。与 unmarshal 阶段的 setter 对称，marshalling 阶段会反射调用攻击者控制类型的 getter。
- **两条链的组合**：攻击者先在某个反序列化入口（不一定是同一机制，甚至可以是另一种 marshaller）unmarshal 出一个对象图（其中含恶意类型实例），该对象随后被应用序列化输出（响应 JSON/XML、缓存、写入 session、转发给下游等）。一旦 marshaller 对这些实例调用 getter，就触发 sink。
- **原文列出的具体 getter sink**：
  - Xalan `TemplatesImpl`：执行 `getOutputProperties()` 时提供字节码 → 定义并初始化类（RCE 类路径）；
  - `com.sun.rowset.JdbcRowSetImpl`：`getDatabaseMetaData()` 时触发 JNDI lookup；
  - `org.apache.xalan.lib.sql.JNDIConnectionPool`：`getConnection()` 触发 JNDI lookup；
  - `java.security.SignedObject`：`getObject()` 触发对内部提供数据的 Java 反序列化。
- **与 unmarshalling 攻击面不同**：即使应用不对“bad”类型直接做任何交互（不调用它的方法）也可能中招——只要对象越过了可能的类型检查并且之后进入了 marshalling 流程；注入 proxy 的能力几乎可打破对对象行为的预期。
- **触发前提**：类型可区分恢复（多态类型信息存在）；对象的 getter 被 marshaller 调用；应用对象图在 unmarshal 与 marshal 之间被透传。

## 触发条件

- 应用存在“先反序列化（任意本卡讨论的 marshaller/JSON/XML 等）后序列化”的对象流转：转发原对象、缓存、session/token 等。
- marshalling 使用 bean getter 反射读写属性；攻击者可控制反序列化对象的具体类型（多态/类型信息）。
- classpath 存在对应 sink 类（JDK 内置 TemplatesImpl/JdbcRowSetImpl/SignedObject 即可）。
- 没有从 root type 开始的严格类型白名单约束。

## 利用步骤

1. 找出应用“unmarshal → 对象原样 marshal”的链路（如接收 JSON 对象后重新序列化返回、写入 session/缓存等）。
2. 选择 getter 型 sink 并构造对象图（例如用支持 non-public 字段的 marshaller 填好 `TemplatesImpl._bytecodes` 等字段）。
3. 提交 payload，在 unmarshal 阶段构造对象（若该阶段本身不触发），等待 marshal 阶段：
4. 应用序列化该对象时调用 getter → TemplatesImpl 执行字节码 / JdbcRowSetImpl 发起 JNDI / SignedObject 触发二次反序列化。

## PoC

无 PoC（原文 5.1 节为论述 + 上述四个 getter sink 列表，未提供完整异步入链样例）。

## 变体与关联

- 与“unmarshal 阶段 setter/readObject 触发”的链互补；常见实战：把模板注入/挑类型后由应用序列化回写触发 getter。
- 相关：fastjson/Jackson 序列化 getter 触发 TemplatesImpl 的已有卡；`SignedObject.getObject()` 二阶反序列化；Spring `HotSwappableTargetSource`/`XString` 等 toString 触发链（字符串化也是隐式调用面）。
- 相关概念：Java “re”serialization（session 钝化/激活）是同一思想在 session 对象图上的体现。

## 检测与防御

- 从 root type 开始对 fields/properties/collections 做完全类型校验，使用带多态类型注册的 marshaller（如 Jackson @JsonTypeInfo+Id.NAME 白名单、GSON 显式注册）；不要反序列化任意类型后再透传序列化。
- 对象在层间传递前转换为白名单 DTO，不把请求对象直接回显/缓存。
- 检测：响应/日志序列化时出现异常类名或超大 Base64（TemplatesImpl 字节码）；JNDI/反序列化外联告警。

