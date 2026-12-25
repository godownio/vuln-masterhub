---
id: web-java-component-hertzbeat-jmx-url-stub-deserialization-rce
title: Apache Hertzbeat /api/monitor/detect 用户可控 JMX url 注入：JMXServiceURL 的 /stub/ Base64 段经 RMIConnector 客户端原生反序列化执行 CommonsBeanutils 链（CVE-2024-45505）
type: scenario
domain: web
path: web/java/component
technique: hertzbeat-jmxserviceurl-stub-client-deserialization-rce
tags:
- java
- hertzbeat
- jmx
- deserialization
- rmiconnector
- jmxserviceurl
- stub
- commons-beanutils
- templatesimpl
- rce
cve:
- CVE-2024-45505
severity: critical
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1085
  verified_at: '2026-12-12T19:17:59+08:00'
  notes: 已对照原文与11张图核对；JmxCollectImpl url注入、RMIConnector /stub/ findRMIServerJRMP原生反序列化、CB192 touch /tmp/cccc均与原文一致；原文未给版本区间，affected_versions留空
url: /docs/web/java/component/web-java-component-hertzbeat-jmx-url-stub-deserialization-rce/
draft: false
kb_aliases:
- Hertzbeat Native Deser RCE
- CVE-2024-45505
- JMX url 反序列化
- JMXConnectorFactory /stub/ Base64
- findRMIServerJRMP stub
- RMIConnector 客户端反序列化
- service:jmx:rmi stub payload
---

## 一句话结论

Hertzbeat 的 `/api/monitor/detect` 把用户提交的 jvm 监控参数 `url` 直接交给 `new JMXServiceURL(url)` 与 `JMXConnectorFactory.connect`；把 url 构造成 `service:jmx:rmi:///stub/<Base64 序列化对象>` 后，`RMIConnector.connect → findRMIServer` 命中 `/stub/` 分支，`findRMIServerJRMP` 对 Base64 解码并 `new ObjectInputStream(...).readObject()`，攻击者提供的序列化数据在目标侧被原生反序列化；classpath 自带 commons-beanutils，可用 CB192（PriorityQueue + BeanComparator + TemplatesImpl）直接执行命令。

## 原理

- **入口**：`JmxCollectImpl#getConnectSession` 读取监控参数 `url`，执行 `JMXServiceURL jmxServiceUrl = new JMXServiceURL(url)` 后调用 `JMXConnectorFactory.connect(jmxServiceUrl, environment)`；`url` 来自 `/api/monitor/detect` 的 params，完全由用户控制。
- **协议分发**：`JMXConnectorFactory.newJMXConnector` 按协议前缀分发，`rmi` 协议返回 `javax.management.remote.rmi.RMIConnector`（构造器即 `(null, url, environment)`，rmiServer 为 null）。
- **RMIConnector.connect 的 stub 分支**：`connect` 时若 rmiServer 为空则调用 `findRMIServer`，取 `url.getURLPath()` 并按前缀分流：
  - `/jndi/` → `findRMIServerJNDI`（JNDI lookup）；
  - `/stub/` → `findRMIServerJRMP(path.substring(6), env)`：**Base64 解码字符串 → `new ObjectInputStream(ByteArrayInputStream).readObject()` → 强转 RMIServer**；
  - `/ior/` → IIOP。
- **为什么是客户端反序列化**：`findRMIServerJRMP` 新建的是普通 JDK 原生流，直接反序列化 URL 中携带的字节；攻击者不需要搭建 RMI 服务，`/stub/<Base64>` 内嵌完整序列化对象即可。强转 `(RMIServer) stub` 发生在 `readObject()` 之后，即使对象不是 RMIServer，gadget 的副作用（命令执行）也已在反序列化阶段发生，随后抛 ClassCastException 不影响结果。
- **内层 gadget（CB192）**：项目 classpath 自带 commons-beanutils，可用 `PriorityQueue` + `BeanComparator("outputProperties")` + 填好 `_bytecodes` 的 `TemplatesImpl` 的经典 CommonsBeanutils 链；`PriorityQueue.readObject` 在堆化元素时调用 `comparator.compare`，触发 `TemplatesImpl.getOutputProperties()` → `newTransformer()` → `defineTransletClasses` 加载恶意 `AbstractTranslet` 字节码执行命令（文章 payload 为 `touch /tmp/cccc`）。
- **无需出网**：stub 数据内嵌在 URL 中，序列化即触发，字节码由 TemplatesImpl 本地定义，RCE 阶段不依赖目标连接攻击者服务。

## 触发条件

- 目标为存在该接口的 Hertzbeat 版本（2024 年报告，项目当时尚未进入 Apache 孵化），`/api/monitor/detect` 可用。
- 攻击者能登录后台或持有可用 Bearer Token（默认管理员口令未改时门槛很低），能提交 jvm 监控检测请求。
- classpath 存在 commons-beanutils（文章确认项目自带 cb 依赖）与可用的 Xalan `TemplatesImpl`。
- `url` 参数未做协议/格式白名单（未修复版本）；未启用反序列化类白名单。

## 利用步骤

1. 用 ysoserial/自写工具生成 CommonsBeanutils 链 payload（`PriorityQueue` + `BeanComparator("outputProperties")` + `TemplatesImpl`，字节码为继承 `AbstractTranslet` 的命令类），Base64 编码。
2. 拼出 `service:jmx:rmi:///stub/<Base64>`，作为 params 中 `field=url` 的 value。
3. 向 `/api/monitor/detect` 提交 `{"detected":true,"collector":"","monitor":{"app":"jvm",...},"params":[...{"field":"url","value":"service:jmx:rmi:///stub/..."}]}`，携带 Authorization。
4. 服务端解析 url 后进入 RMIConnector /stub/ 分支反序列化，命令执行（文章验证 `/tmp/cccc` 被创建）。
5. 可按需换成反弹 shell 或内存马字节码；后续连接失败/异常可忽略。

## PoC

请求体关键部分（Base64 省略）：

```json
{
  "detected": true,
  "collector": "",
  "monitor": {"intervals": 60, "tags": [], "app": "jvm", "host": "127.0.0.1", "name": "JVM_127.0.0.1"},
  "params": [
    {"field": "host", "type": 1, "value": "127.0.0.1"},
    {"field": "port", "type": 0, "value": 9999},
    {"field": "url", "type": 1, "value": "service:jmx:rmi:///stub/rO0ABXNy...<CB192 序列化数据的 Base64>..."},
    {"field": "username", "type": 1, "value": "admin"},
    {"field": "password", "type": 1, "value": "2"}
  ]
}
```

说明：Base64 为 CommonsBeanutils 链的序列化数据，命令 `touch /tmp/cccc`；url 形如 `service:jmx:rmi:///stub/<base64>`，无需真实 RMI 服务存在。

## 变体与关联

- RMIConnector `/stub/` 二次反序列化原语：[[web-java-deser-serialkiller-blacklist-cc7-invoker-rmiconnector-secondary]]、[[web-java-deser-readobject-reflection-rmiconnector-secondary]]、[[web-java-deser-resolveclass-urlclassloader-array-class-secondary-bypass]]；`/jndi/` 分支见 [[web-java-deser-rmiconnector-jndi-findrmiserverjndi]]；同类"应用把用户可控字符串当 JMX URL"的入口见 [[web-java-deser-jndi-ngrinder-monitor-jmx-url]]。
- 变体：内层 gadget 换 CC 链、Jackson POJONode、SignedObject 等（取决于 classpath）；`/stub/` 换 `/jndi/`（JNDI）或 `/ior/`（IIOP）；其它监控/APM 平台（Kafka UI 等）把 JMX 地址交给用户配置时同构。
- 组件内其它入口：[[web-java-component-hertzbeat-h2-jdbc-url-bypass-rce]]（同产品 JDBC URL 注入）、[[web-java-component-hertzbeat-snakeyaml-define-classpathxml-rce]]。

## 检测与防御

- 原文修复：禁止参数可控（不把用户输入直接作为 JMX 服务地址）、添加反序列化类白名单。
- 防御：对监控参数中的 JMX url 做协议与格式白名单（禁止 `/stub/`、内嵌 Base64、外部 urlPath）；升级到修复版本；启用 JEP 290 `ObjectInputFilter` 白名单并覆盖 `RMIConnector` 内部新建的流（`setSerialFilterFactory` 合并全局策略）。
- 检测：请求参数中出现 `service:jmx:` 且 urlPath 为 `/stub/` 后跟长 Base64；反序列化栈出现 `RMIConnector.findRMIServerJRMP`、`ObjectInputStream.readObject`；监控检测请求后进程派生异常子进程或出现 `TemplatesImpl.defineClass`。
