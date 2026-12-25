---
id: web-java-deser-blazeds-amf-rmiref-springprop-c3p0-validator
title: Apache Flex BlazeDS AMF 反序列化：AMF3/AMFx Externalizable 走 RMIRef 接 Java 反序列化，内置 RowSet 规则挡 JdbcRowset，4.7.3+ 白名单默认开启
type: scenario
domain: web
path: web/java/deserialization
technique: blazeds-amf-unmarshaller-rmiref-springprop-c3p0
tags:
- java
- deserialization
- amf
- blazeds
- coldfusion
- rmiref
- c3p0
- cve
cve:
- CVE-2017-3066
- CVE-2017-5641
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:18:03+08:00'
  notes: 已对照原文 3.1.4 BlazeDS 节与 4.20 核对：需 public 默认构造函数与 public setters、marshalling 需 getters（无 getter 的 payload 可用自定义 BeanProxy）、AMF3/AMFx 支持 java.io.Externalizable 经 RMIRef 接 Java 反序列化、内置 javax.sql.RowSet 子类转换规则挡 JdbcRowset、可用 payload RMIRef(4.20)/C3P0WrapDS(4.9)/SpringPropFac(4.10)、不允许指定根类型也不检查嵌套、CVE-2017-3066 与 CVE-2017-5641、DeserializationValidator 白名单 4.7.3 起默认开启，均与原文一致；已把误字 evidence 路径 改为 RMIRef（Externalizable）路径；端点路径 /messagebroker/amf 为补充（原文未提）；原文未给 AMF 报文 PoC；无版本声明；无未验证点
url: /docs/web/java/deserialization/web-java-deser-blazeds-amf-rmiref-springprop-c3p0-validator/
draft: false
kb_aliases:
- BlazeDS AMF 反序列化
- BlazeDS RMIRef
- Adobe ColdFusion AMF
- CVE-2017-3066
- CVE-2017-5641
- BlazeDS DeserializationValidator
---

## 一句话结论

Apache Flex BlazeDS 的 AMF unmarshaller 需要 public 默认构造器和 public setter；AMF3/AMFx 支持 `java.io.Externalizable` 类型，可经 `RMIRef` 直达 Java 原生反序列化；它内置 `javax.sql.RowSet` 子类转换规则所以 JdbcRowset 被挡，但 `RMIRef`、`C3P0WrapDS`、`SpringPropFac` 等 payload 仍可利用（影响 Adobe ColdFusion、BlazeDS/vCenter 等，CVE-2017-3066/CVE-2017-5641），缓解是 4.7.3 起默认开启的 DeserializationValidator 白名单。

## 原理

- **BlazeDS AMF unmarshallers**：需要一个 public 默认构造函数和 public setters（marshalling 实现需要 getters；没有 getter 的 payload 可通过自定义 BeanProxy 构建，需要知晓某些类型的属性排序）。均不允许指定根类型、也不检查嵌套的属性类型。
- **Externalizable → Java 反序列化**：AMF3/AMFx unmarshallers 支持 `java.io.Externalizable` 类型，可通过 `RMIRef`（marshalsec 4.20 类 payload）来到达 Java 原生反序列化（`readExternal` 路径），在 rmi/二次反序列化中继续利用。
- **被阻挡的 payload**：BlazeDS 内置了针对 `javax.sql.RowSet` 自定义子类的转换规则，因此 JdbcRowset 不能被 unmarshalled。
- **仍可用的 payloads（marshalsec 编号）**：RMIRef（4.20）、C3P0WrapDS（4.9，WrapperConnectionPoolDataSource.userOverridesAsString → 二次 Java 反序列化）、SpringPropFac（4.10，PropertyPathFactoryBean + SimpleJndiBeanFactory → JNDI lookup）。
- **References**：CVE-2017-3066 Adobe ColdFusion、CVE-2017-5641 Apache BlazeDS / VMware vCenter。
- **修复/缓解**：可用 `DeserializationValidator` 实现类型白名单；4.7.3 版本起默认开启白名单。

## 触发条件

- 目标部署 BlazeDS / Flex AMF 端点（`/messagebroker/amf`、AMFX 网关等）并处理不可信 AMF 请求；或受影响的 Adobe ColdFusion / vCenter。
- 版本低于 4.7.3 或自定义配置未启用 DeserializationValidator 白名单。
- classpath 含 c3p0/Spring 等对应 payload 依赖，或可用 RMIRef 等 Externalizable 类型触发 Java 反序列化。

## 利用步骤

1. 确认 AMF 端点可达，版本/白名单状态（<4.7.3 默认无白名单）。
2. 用 marshalsec 生成 payload：`RMIRef`（4.20）对接 Java 反序列化，或 `C3P0WrapDS`（4.9）、`SpringPropFac`（4.10）。
3. 构造 AMF 序列化请求（typed object / bean 属性），让 BlazeDS unmarshaller 实例化目标类并调用 setter。
4. 触发 userOverridesAsString 二次反序列化 / PropertyPathFactoryBean JNDI lookup / RMIRef（Externalizable）路径，完成 RCE。

## PoC

无 PoC（原文只列 marshalsec 适用 payload 编号与库行为，未附 AMF 报文样例）。

## 变体与关联

- Red5 的自定义 AMF unmarshaller 无 RowSet 规则，JdbcRowset 也可打（CVE-2017-5878，另卡）。
- 受影响 CVE：CVE-2017-3066（Adobe ColdFusion）、CVE-2017-5641（BlazeDS/VMware vCenter）。
- 白名单绕过：SolarWinds SEM BlazeDS 的 services-config 通配白名单绕过（另一卡）。

## 检测与防御

- 升级 BlazeDS 至 4.7.3+ 并使用 DeserializationValidator 白名单；检查 services-config 的白名单配置不是通配。
- 禁止 AMF 反序列化任意类型（只允许声明 DTO）；关闭远程代码库与限制 JNDI 出网。
- 检测：AMF 请求含非业务类名（`com.mchange`、`org.springframework`、Externalizable 类型）；反序列化异常告警。

