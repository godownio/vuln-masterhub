---
id: web-java-deserialization-jms-objectmessage-getobject-message-listener-rce
title: JMS ObjectMessage 反序列化：向 Broker 投递含 gadget 的 ObjectMessage，消费端 MessageListener 调 getObject() 触发 RCE
type: scenario
domain: web
path: web/java/deserialization
technique: jms-objectmessage-consumer-getobject-deserialization-rce
tags:
- java
- jms
- objectmessage
- deserialization
- rce
- jms-broker
- message-listener
- hornetq
- jboss
- activemq
- gadget
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1539
  verified_at: '2026-12-22T16:40:27+08:00'
  notes: 已对照原文与 13/17/19/20/21 等图核对：ObjectMessage 接口 setObject/getObject（图10）、onMessage 中 (DemandRequest)demandMessage.getObject() 触发点（图19）、JMET 投递命令与内置 gadget 列表（图20）、消费端弹出大量 SYSTEM 权限 calc.exe（图21）、漏洞面清单（图11）均与卡一致；实战目标已匿名化为某网络管理软件，卡内无目标厂商/产品名与作者名。dedup 复核：related 候选均为特定产品/CVE 卡（Camel/Artemis/ActiveMQ OpenWire），触发点与组件不同，非同链，new 判定成立。原文未给通用受影响版本，不设 affected_versions。未在目标环境复跑。
url: /docs/web/java/deserialization/web-java-deserialization-jms-objectmessage-getobject-message-listener-rce/
draft: false
kb_aliases:
- JMS 反序列化
- ObjectMessage getObject
- javax.jms.ObjectMessage 反序列化
- MessageListener 反序列化
- JMS 消息队列 RCE
- HornetQ ObjectMessage 反序列化
- JMS ObjectMessage 利用
- JMET 投递 ObjectMessage
---

## 一句话结论

JMS 的 ObjectMessage 消息体是一个可序列化的 Java 对象，消费端在 MessageListener.onMessage 里对收到的 ObjectMessage 调 getObject() 时会对消息体做 Java 反序列化。攻击者只要能以 JMS 生产者身份连上 Broker（有任意有效账号，或 Broker 允许匿名/弱口令），把 gadget 对象塞进 ObjectMessage 发到消费端监听的队列/主题，消息经 Broker 分发后由消费端反序列化触发 gadget 链，即可在消费端应用进程内执行任意代码；若是 Topic，所有订阅者都会各自反序列化。

## 原理

- Java 序列化：实现 Serializable/Externalizable 的对象可被 ObjectOutputStream 序列化、ObjectInputStream 反序列化；反序列化过程中会调用 readObject()/readResolve() 等回调，POP 链（gadget）正是利用这些回调完成 Runtime.exec 等操作。
- JMS 消息体类型有 BytesMessage、MapMessage、ObjectMessage、StreamMessage、TextMessage；其中 javax.jms.ObjectMessage 专门承载 Serializable 对象，接口只有 setObject(Serializable) 与 getObject()。
- ObjectMessage.getObject() 的实现（各 broker 客户端库）会在被调用时对消息体字节做 ObjectInputStream.readObject() 反序列化。大量 JMS 应用（MessageListener/MDB）拿到消息后直接 `((ObjectMessage) message).getObject()` 并强转为业务对象，把来自 Broker 的消息当成可信数据，没有对消息内容做任何校验。
- 攻击链：攻击者伪装成 JMS Producer → 向 Broker 的队列/主题投递一条 ObjectMessage（内容为 gadget 序列化对象）→ Broker 按队列/主题分发给 JMS Consumer → Consumer 的 onMessage 调 getObject() → 反序列化 → gadget 链执行任意命令。
- Topic 场景会放大：一条恶意消息会被分发给所有订阅者（原文示意图为 Publisher → Broker(Topic) → 多个 Subscriber 同时弹出计算器）。
- 根因是「消息中间件通道被当作可信边界」：Broker 只做消息路由，不校验消息体内容；只要生产者权限到位（哪怕只是某个应用账号或匿名账号），就能向队列投递任意序列化对象。原文指出基本所有实现 ObjectMessage 的组件都不对输入消息做身份验证就直接反序列化。
- 公开漏洞面（原文 2016 年整理的列表）：ActiveMQ CVE-2015-5254、WebLogic CVE-2016-0638、IBM MessageSight CVE-2016-0375、QPID JMS Client/QPID Client CVE-2016-4974；HornetQ、OpenMQ、WebSphereMQ、RabbitMQ、SwiftMQ、ActiveMQ Artemis、Amazon SQS Java Messaging 等被报告后未分配 CVE/未修复。
- 原文案例（某网络管理软件）：运行在 JBoss 5 + HornetQ 上，需登录（本地或 LDAP 认证），应用大量 MessageListener 使用 ObjectMessage，其中 onMessage 里 `DemandRequest demandRequest = (DemandRequest) demandMessage.getObject();`；用 admin/admin 账号连 HornetQ 投递 gadget ObjectMessage 后，服务器弹出大量 SYSTEM 权限的 calc.exe。

## 触发条件

- 目标应用使用 JMS，且消费端对收到的 ObjectMessage 调用了 getObject()（MessageListener/MDB 中 `(ObjectMessage) message` 后 getObject()）；
- 攻击者能作为生产者连上 Broker 并向该消费端监听的队列/主题投递消息：Broker 允许匿名连接、存在弱口令/默认口令，或通过其他途径获得任意一个可发消息的账号；
- 消费端 classpath（JDK 版本 + 依赖库）存在可用 gadget 链，且未启用 Security Manager / 反序列化类白名单过滤；
- 原文提示成功 exploit 需考虑：JRE 版本、应用使用的库、运行时 classpath、是否开启 Java Security Manager 等。

## 利用步骤

1. 信息收集：识别 JMS Broker 地址与端口（HornetQ/ActiveMQ 常用 5445/61616 等）、目标应用是否依赖 JMS、认证方式（本地/LDAP）；取得可用的生产者凭证（默认/弱口令或已泄露账号）。
2. 找入口：在应用源码/反编译代码中搜 ObjectMessage 的使用，重点看 MessageListener.onMessage 是否 `((ObjectMessage) message).getObject()`（原文在 IDE 里列出大量 MessageListener 实现类逐个查看）；或在管理台/配置中找到消费的队列/主题名。
3. 选 gadget：按目标 classpath 的依赖库选择 POP 链（原文工具内置 BeanShell1、CommonsBeanutils1、CommonsCollections1–5、Groovy1、Hibernate1/2、Jdk7u21、JSON1、ROME、Spring1/2 等）。
4. 投递：用 JMS API 写一小段生产者代码（createObjectMessage → setObject(gadget) → send），或用 JMET 这类自动化工具（指定 Broker 地址、provider 类型、账号口令、目标队列/主题、gadget 与命令）。
5. 观察：消费端反序列化触发，命令在消费端应用服务器上执行（原文案例在 Windows 上弹出一堆 calc.exe，任务管理器显示为 SYSTEM 用户）。

## PoC

投递 ObjectMessage 的核心代码（原文图 13，JMS 通用 API 形式）：

```java
ConnectionFactory factory = new ActiveMQConnectionFactory("tcp://target:61616");
Connection connection = factory.createConnection("user", "pass");
Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
Queue queue = session.createQueue("target");
MessageProducer producer = session.createProducer(queue);
connection.start();
ObjectMessage message = session.createObjectMessage();
message.setObject(PUTYOURGADGETTHERE);
producer.send(message);
connection.close();
```

用 JMET 一键尝试多种 gadget（原文图 20 的命令形式，队列名、地址与端口替换为目标值）：

```bash
java -jar jmet-0.1.0-all.jar -u <user> -pw <pass> -T <目标队列或主题> -I HornetQ -Y calc <target> <port>
```

（`-Y` 为要执行的命令；工具会依次用各内置 gadget 发送 ObjectMessage。）

消费端漏洞代码形态（原文图 19）：

```java
public void onMessage(Message message) {
    ObjectMessage demandMessage = (ObjectMessage) message;
    DemandRequest demandRequest = (DemandRequest) demandMessage.getObject(); // 反序列化触发点
    ...
}
```

## 变体与关联

- 关联：[[web-java-deserialization-activemq-cve-2015-5254-jmet-objectmessage-rce]]（ActiveMQ < 5.13.0 OpenWire ObjectMessage，管理台浏览触发，jmet 投递）、[[web-java-deserialization-activemq-artemis-objectmessage-getobject-cve-2016-4978]]（Artemis < 1.4.0 客户端/broker 的 ObjectMessage.getObject 懒反序列化，源码级）、[[web-java-deserialization-camel-jms-objectmessage-rce]]（Camel JMS 组件自动对 ObjectMessage 调 getObject，CVE-2026-40860）、[[web-dotnet-deser-activemq-nms-objectmessage-body-binaryformatter]]（.NET NMS 客户端消费 ObjectMessage 触发 BinaryFormatter）。
- 变体：消费端也可能是 MDB（消息驱动 Bean）或框架的 JMS 监听容器；Topic 广播可一次命中多个订阅者；除 getObject() 外，任何把 ObjectMessage 交给反序列化/转对象的代码路径都可能触发。
- 边界：Broker 强制认证并按队列隔离生产权限、消费端对 ObjectMessage 启用类白名单/ObjectInputFilter 或改用 TextMessage/JSON 时失效；gadget 依赖目标 classpath。

## 检测与防御

- 检测：JMS 审计日志中出现异常 ObjectMessage 投递（尤其来自非业务账号/非业务主机）；消费端反序列化异常；主机侧 java 进程拉起 calc/cmd/bash 等子进程。
- 防御：Broker 强制认证授权，按队列/主题做生产-消费权限隔离，禁止匿名和默认口令；消费端不要对不可信 ObjectMessage 调 getObject()（改用 TextMessage/BytesMessage + JSON 等安全格式），必须使用时启用 ObjectInputFilter/类白名单并升级到已修复版本；开启 Security Manager 或隔离 JMS 消费进程权限；清理/限制 classpath 上不必要的 gadget 库。
