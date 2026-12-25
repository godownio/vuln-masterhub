---
id: web-java-deser-castor-xml-unmarshaller-springbfadv-c3p0
title: Castor XML 反序列化：原始类型属性先于对象设定导致 JdbcRowset 不可用，SpringBFAdv/C3P0WrapDS 仍可触发；无白名单选项
type: scenario
domain: web
path: web/java/deserialization
technique: castor-xml-unmarshaller-springbfadv-c3p0
tags:
- java
- deserialization
- xml
- castor
- unmarshaller
- c3p0
- jndi
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:17:51+08:00'
  notes: 已对照原文 3.1.7 Castor 节核对：需 public 默认构造器、支持 addXYZ(Object)/createXYZ() 访问器并按声明类型过滤属性、调用顺序不完全可控（原始属性先于对象设定）阻 JdbcRowset、替代路径 CachedRowSetImpl->addRowSet()->JdbcRowSetImpl->getMetaData()、指定顶层类型但不检查嵌套、可用 payload SpringBFAdv(4.12)/C3P0WrapDS(4.9)、NMS-9100 OpenNMS 参考、无配置白名单选项，均与原文一致；XML class 属性属 Castor 常识性补充（原文未展开）；原文未给完整 XML PoC；无版本声明；无未验证点
url: /docs/web/java/deserialization/web-java-deser-castor-xml-unmarshaller-springbfadv-c3p0/
draft: false
kb_aliases:
- Castor 反序列化
- Castor XML unmarshalling
- Castor C3P0WrapDS
- NMS-9100
- Castor BeanFactoryAdv
---

## 一句话结论

Castor XML unmarshaller 需要 public 默认构造器，支持按当前类型过滤属性并调用额外访问器（`addXYZ(Object)`、`createXYZ()`），且只校验指定的顶层类型而不检查嵌套类型；它设定属性的顺序不完全可控（原文：原始类型/基础属性先于对象设定，使需要先设字符串 dataSourceName 再设 autoCommit 的 JdbcRowset 链被阻止），但 `SpringBFAdv`（4.12）与 `C3P0WrapDS`（4.9，userOverridesAsString 二次反序列化）仍能利用，且 Castor 没有可配置的白名单选项（曾有 OpenNMS NMS-9100 受影响）。

## 原理

- **Castor 的 unmarshalling 行为**：需要一个 public 默认构造函数；它支持额外的属性访问方法调用 `addXYZ(java.lang.Object)` 与 `createXYZ()`，并会根据声明的类型过滤部分属性。
- **调用顺序约束**：原文指出其属性调用顺序不完全由攻击者确定——原始/基础属性总是在对象属性之前设定，这一策略阻止了 JdbcRowset 的利用（JdbcRowsetImpl 需要 autoCommit 之前先设置字符串 dataSourceName 才能触发连接）。原文也提到另一条替代路径 `com.sun.rowset.CachedRowSetImpl -> addRowSet() -> com.sun.rowset.JdbcRowSetImpl -> getMetaData()`。此外，原文顺带点评了一个疑似的 Castor 自身 bug（对非抽象类型无 public 默认构造器时即使子类型有也会忽略该属性，使 `javax.management.loading.MLet` 构造 URLClassLoader 后无法为其注入属性）。
- **仍可用的 payloads**：`SpringBFAdv`（Spring AOP AbstractBeanFactoryPointcutAdvisor 链，4.12）、`C3P0WrapDS`（C3P0 WrapperConnectionPoolDataSource 的 userOverridesAsString，4.9）；均为 marshalsec payload 编号。
- **类型检查缺陷**：使用特定的 top-level 类型，但不检查嵌套类型——嵌套字段具体类可被攻击者指定，从而实例化任意可用 gadget 类型。
- **修复/缓解**：原文称 Castor 没有配置白名单的选项，实现起来有些棘手；受影响参考为 OpenNMS NMS-9100。

## 触发条件

- 应用使用 Castor XML unmarshalling（`Unmarshaller.unmarshal`）处理不可信 XML。
- 允许 XML 中包含自定义类名/类映射（Castor 支持在 XML 中指定 class 属性），且 classpath 有 Spring AOP/AspectJ 或 c3p0 等所需库。
- 指定了（或未限制）顶层可反序列化的类型。

## 利用步骤

1. 确认目标是 Castor XML 反序列化入口，且未启用严格类映射白名单。
2. 选择可用 payload：Spring AOP `AbstractBeanFactoryPointcutAdvisor`（4.12，需要默认构造器调用或恢复 transient 字段）或 C3P0 `WrapperConnectionPoolDataSource`（4.9，设置 userOverridesAsString 二次 Java 反序列化）。
3. 构造 Castor XML，使用 `class` 属性（或 class 映射）指定 gadget 类型并填好属性（C3P0 payload 的 `userOverridesAsString: HexAsciiSerializedMap:<hex>`）。
4. unmarshal 时属性 setter 触发 JNDI lookup / 二次反序列化，执行代码。

## PoC

无完整 PoC（原文仅给出 marshalsec 4.9 / 4.12 payload 适用列表与原理说明，XML 样例未附）。

C3P0 形属性载荷核心：
```
WrapperConnectionPoolDataSource
  userOverridesAsString = HexAsciiSerializedMap:<hex(Java 序列化 gadget 流)>
```

## 变体与关联

- 同为 XML unmarshaller 的 Java XMLDecoder（任意构造函数/方法调用）风险更高；XStream 的 XML 形态可用 21 个 gadget（见相关卡）。
- C3P0 userOverridesAsString 链（4.9）在 SnakeYAML/jYAML/YamlBeans/Jackson/BlazeDS/Red5/Castor 多库均适用——跨 marshaller 的通用 secondary deserialization payload。
- 调用顺序依赖类：JdbcRowset 受限但 CachedRowSetImpl->addRowSet 替代路径存在。

## 检测与防御

- 不使用 Castor 处理不可信 XML，或限制 class 映射为白名单（仅允许预期业务类，禁用动态类名属性/class 属性）。
- 从 root 类型开始对 fields/properties 进行完全类型校验；不要信任嵌套类型。
- 检测：XML 中出现 `com.mchange`、`AbstractBeanFactoryPointcutAdvisor`、`class=` 自定义映射；JNDI/反序列化外联监控。

