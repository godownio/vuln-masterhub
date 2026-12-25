---
id: web-java-deser-jsonio-unmarshaller-brute-force-twostage-templatesimpl
title: json-io 反序列化：Brute-Force-Construction 试构造器 + Two-Stage-Reconstruction，可恢复 TemplatesImpl/DefaultListableBeanFactory 执行字节码（无白名单）
type: scenario
domain: web
path: web/java/deserialization
technique: jsonio-unmarshaller-bruteforce-twostage-templatesimpl
tags:
- java
- deserialization
- json
- json-io
- unmarshaller
- templatesimpl
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:17:55+08:00'
  notes: 已对照原文 3.2.4 json-io 节核对：调用近乎任意构造函数、Brute-Force-Construction（无默认构造器时用默认参数/空参数逐个试构造器）、Two-Stage-Reconstruction（依赖 hashCode 的集合延后到其它对象恢复后）、transient 默认不保持但手动设置可恢复、可恢复 TemplatesImpl 与 Spring DefaultListableBeanFactory、不支持代理、root 类型不能指定、可用 payload LazySearchEnum(4.5)/SpringBFAdv(4.12)/Groovy(4.19)/ROME(4.18)/XBean(4.14)/Resin(4.15)/RMIRef(4.20)/RMIRemoteObj(4.21)、References MGNLCACHE-165 与无白名单维护者未回应，均与原文一致；@type 类型字段属 json-io 常识性补充（原文未明说）；原文未给 JSON 样例 PoC；无版本声明；无未验证点
url: /docs/web/java/deserialization/web-java-deser-jsonio-unmarshaller-brute-force-twostage-templatesimpl/
draft: false
kb_aliases:
- json-io 反序列化
- json-io Brute-Force-Construction
- json-io Two-Stage-Reconstruction
- json-io TemplatesImpl
- json-io 无白名单
---

## 一句话结论

json-io 的 JSON unmarshaller 会调用（近乎）任意构造函数：无默认构造器时用 Brute-Force-Construction（默认参数/空参数逐个尝试构造器直至成功）；它可恢复 `TemplatesImpl` 与 Spring `DefaultListableBeanFactory` 这类类，因此某些 gadget 可直接执行攻击者字节码；同时不支持代理、root 类型不能指定且无白名单机制（维护者未回应窗口），属于高风险泛型 unmarshaller。

## 原理

- **构造器策略**：json-io 调用或多或少的任意构造函数；「Brute-Force-Construction」——如果没有默认构造器，json-io 会用默认参数或空参数尝试其它构造器直到有一次成功。这意味着需要构造函数调用才能完成初始化的类也可被恢复。
- **Two-Stage-Reconstruction**：依赖 `hashCode()` 的集合只有在所有其他对象都恢复之后才会恢复（因为恢复早期调用 hashCode() 时嵌套集合可能尚未恢复）；如果 gadget 通过集合插入被调用且自身需要集合字段，就需要安排恢复顺序/构造技巧（但该机制本身给攻击者恢复顺序控制）。
- **transient 字段**：默认不保持 transient 字段，但若手动设置了（通过 setter/反射）则会进行恢复。
- **可执行字节码的 payload**：可恢复 `TemplatesImpl` 与 Spring 的 `DefaultListableBeanFactory`，因此某些 gadget（如 TemplatesImpl.newTransformer/getOutputProperties 路径）可能可以执行字节码。
- **不支持代理**，**root 类型不能被指定**（不能限定顶层类型），故任意类都可成为顶层对象——攻击面大。
- **可用 payloads（marshalsec 编号）**：LazySearchEnum (4.5)、SpringBFAdv (4.12)、Groovy (4.19)、ROME (4.18)、XBean (4.14)、Resin (4.15)、RMIRef (4.20)、RMIRemoteObj (4.21)。
- **References**：MGNLCACHE-165 Magnolia CMS、json-command-servlet；**修复/缓解**：暂时没有白名单，维护人员没有回应。

## 触发条件

- 应用使用 json-io（`JsonReader` 等）把不可信 JSON 反序列化为 Java 对象，且未限定目标类型。
- classpath 中存在可用 gadget 依赖（ROME/Groovy/XBean/Resin/Spring 等）。
- 输入的 JSON 可携带类型名（json-io 默认启用通过 @type 等字段指定类名）。

## 利用步骤

1. 确认入口使用 json-io 读取用户可控 JSON（未关闭类型信息/未限制类）。
2. 选择 marshalsec 对应 payload：如 ROME（EqualsBean/ToStringBean 触发 TemplatesImpl）、Groovy（Expando/MethodClosure）、SpringBFAdv（AbstractBeanFactoryPointcutAdvisor→SimpleJndiBeanFactory lookup）等。
3. 按 json-io 语法（`@type` 字段 + 属性）构造 JSON；若 gadget 需要非常规构造器（如 TemplatesImpl 系列）依赖 Brute-Force-Construction 尝试成功；依赖集合 hashCode 的链则利用 Two-Stage-Reconstruction 顺序。
4. 服务端反序列化后，通过 readObject/toString/hashCode/getter 等路径触发 TemplatesImpl 字节码执行或 JNDI。

## PoC

无 PoC（原文仅给 marshalsec 适用 payload 清单与机制描述，未给 JSON 样例）。

## 变体与关联

- 同生态中的 JSON 型 unmarshaller：Jackson（默认 strict，需 enableDefaultTyping/多态）、Fastjson、GSON；json-io 因其“任意构造器 + 无 root 类型限制 + 无白名单”风险更高。
- Two-Stage-Reconstruction 与 hashCode 触发的 gadget 恢复顺序相关；TemplatesImpl 恢复要求（Java 8u45 后 _tfactory 等）参见其它 templatesimpl 卡。

## 检测与防御

- 不要把 json-io 用作不可信 JSON 的反序列化器；若必须使用，限制到具体声明类型（不要在输入的 JSON 中信任类名），并配置白名单或上游过滤 @type。
- 仅允许纯数据 DTO，禁用任意类实例化；移除不必要的 gadget 依赖库。
- 检测：JSON 中出现 `@type`/`@class` 类似字段指向非预期类名；反序列化异常/远程类加载告警。

