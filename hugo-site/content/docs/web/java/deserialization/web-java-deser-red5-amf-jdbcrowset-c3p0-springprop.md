---
id: web-java-deser-red5-amf-jdbcrowset-c3p0-springprop
title: Red5 IO AMF 反序列化：自定义 AMF unmarshaller 仅需默认 public 构造器与 public setter，JdbcRowSetImpl/C3P0WrapDS/SpringPropertyPathFactoryBean 可打（CVE-2017-5878）
type: scenario
domain: web
path: web/java/deserialization
technique: red5-amf-unmarshaller-jdbcrowset-c3p0-springprop
tags:
- java
- deserialization
- amf
- red5
- jdbcrowset
- c3p0
- cve
cve:
- CVE-2017-5878
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:17:59+08:00'
  notes: 已对照原文 3.1.5 Red5 IO AMF 节核对：Red5 自定义 AMF unmarshallers 需默认 public 构造器与 public setters、与 BlazeDS 略有差别、仅通过自定义标记接口支持外部化类型、未实现 javax.sql.RowSet 自定义逻辑故 JdbcRowset 可打、可用 payload JdbcRowset(4.2)/C3P0WrapDS(4.9)/SpringPropFac(4.10)、References CVE-2017-5878 Red5 与 Apache OpenMeetings，均与原文一致；原文未给 Red5 请求样例 PoC；无版本声明；无未验证点
url: /docs/web/java/deserialization/web-java-deser-red5-amf-jdbcrowset-c3p0-springprop/
draft: false
kb_aliases:
- Red5 反序列化
- Red5 AMF JdbcRowSet
- CVE-2017-5878
- Red5 IO AMF
---

## 一句话结论

Red5 使用自定义的 AMF unmarshallers（与 BlazeDS 有几处不同）：只需要一个默认 public 构造器 + public setter；它没有实现 BlazeDS 针对 `javax.sql.RowSet` 自定义子类的转换规则，因此 `JdbcRowSetImpl`（dataSourceName/autoCommit 触发 JNDI）、`C3P0WrapDS`（userOverridesAsString 二次反序列化）、`SpringPropertyPathFactoryBean`（Spring JNDI lookup）等 payload 都能在 Red5 服务上利用（CVE-2017-5878，影响 Red5 与 Apache OpenMeetings）。

## 原理

- **Red5 AMF unmarshalling**：Red5 有自己的 AMF unmarshallers（与 BlazeDS 略有差别），需要默认 public 构造器和 public setters；仅通过自定义标记接口支持外部化（Externalizable）类型。
- **与 BlazeDS 的关键差异**：BlazeDS 内置了针对 `javax.sql.RowSet` 自定义子类的转换规则（令 JdbcRowset 无法被 unmarshall）；Red5 没有实现该逻辑 → JdbcRowset 可打。
- **可用 payloads（marshalsec 编号）**：
  - `JdbcRowset`（4.2，`com.sun.rowset.JdbcRowSetImpl`：dataSourceName = JNDI URI，autoCommit = true → InitialContext.lookup）；
  - `C3P0WrapDS`（4.9，`com.mchange.v2.c3p0.WrapperConnectionPoolDataSource.userOverridesAsString = HexAsciiSerializedMap:<payload>` → 二次 Java 反序列化）；
  - `SpringPropFac`（4.10，`org.springframework.beans.factory.config.PropertyPathFactoryBean` + SimpleJndiBeanFactory → JNDI lookup）。
  它们都依赖 Red5 服务端存在对应 classpath。
- **References**：CVE-2017-5878 Red5 / Apache OpenMeetings（原文列出的受影响引用）。

## 触发条件

- 目标运行 Red5（或内嵌 Red5 AMF 反序列化的服务），并暴露 AMF 端点、处理不可信输入。
- classpath 含 JDK 内置 JdbcRowSetImpl，或 c3p0 / spring-beans+spring-context 等对应 payload 依赖（取决于选哪种链）。
- 目标 JVM 的 JNDI 可出网或可完成远程类加载/二次反序列化。

## 利用步骤

1. 确认 Red5 服务端的 AMF 反序列化入口与可用的 classpath。
2. 用 marshalsec 生成相应 payload：JdbcRowset（4.2）最直接（JDK 内置类）；或 C3P0WrapDS（4.9）、SpringPropFac（4.10）。
3. 将 payload 放入 AMF 请求体/消息对象中触发 Red5 unmarshal：属性 setter 依次设置 → `connect()`/`lookup()`/`parseUserOverridesAsString()`。
4. 攻击者 LDAP/RMI 返回恶意 Reference/序列化数据完成代码执行。

## PoC

无 PoC（原文只列 marshalsec payload 编号与适用关系，未附 Red5 请求样例）。

## 变体与关联

- BlazeDS 的同名 unmarshaller 内置 RowSet 规则会挡 JdbcRowset，但仍可 RMIRef/C3P0WrapDS/SpringPropFac（另卡）。
- JdbcRowSetImpl JNDI 链也是 SnakeYAML/jYAML/Jackson 等的通用 payload（marshalsec 4.2）。
- 相关 CVE：CVE-2017-5878 Red5。

## 检测与防御

- 升级/限制 Red5 AMF 反序列化：配置类白名单（只允许预期 DTO/bean 类型），不要接受任意类名/任意类（AMF typed object）。
- 不暴露 AMF 端点到公网；JNDI 出网限制 + 关闭远程代码库。
- 检测：AMF 请求体中非业务类名（`com.sun.rowset`、`com.mchange`、`org.springframework`）；JNDI 外联告警。

