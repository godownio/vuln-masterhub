# RMI

## 这层是什么

RMI 注册表、DGC、动态类加载与利用。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache JMeter 分布式模式 RMI 反序列化（CVE-2018-1297）：jmeter-server 默认在 1099 创建无认证 RMI Registry 并 rebind RemoteJMeterEngineImpl，ysoserial RMIRegistryExploit 打 1099 执行命令](web-java-rmi-jmeter-distributed-rmi-registry-cve-2018-1297.md) | verified | high | 2026-12-21 |
| [Apache Synapse < 3.0.1（CVE-2017-15708）：启动 JMX 时 JmxAdapter 在 1099 创建无认证 RMI Registry，配合 commons-collections 3.1 gadget 反序列化 RCE](web-java-rmi-apache-synapse-jmx-registry-cve-2017-15708.md) | verified | high | 2026-12-21 |
| [JDK 8u141+ 绕过 RMI Registry checkAccess：自实现 lookup 传入 Remote 对象，把反序列化引到攻击者 JRMPListener](web-java-rmi-registry-lookup-checkaccess-jrmp-bypass.md) | verified | medium | 2026-11-08 |
| [JDK21 JNDI 过滤器绕过：恶意 JRMP listener 返回 ExceptionalReturn 异常对象触发客户端 readObject](web-java-rmi-jrmp-exceptional-return-jndi-jdk21-bypass.md) | verified | high | 2026-11-08 |
| [JEP 290 覆盖盲区：普通导出 RMI 对象的 UnicastServerRef.filter 为 null，方法参数反序列化不受内置过滤器保护](web-java-rmi-jep290-normal-exported-object-arg-unfiltered.md) | verified | high | 2026-11-17 |
| [JEP290 注册中心过滤器绕过（JDK 8u131）：bind 传白名单类 UnicastRef，引注册中心 DGC 回连恶意 JRMPListener](web-java-rmi-jep290-bind-unicastref-dgc-jrmp-listener-bypass.md) | verified | high | 2026-11-18 |
| [JEP290 绕过（JDK 8u231~8u240）：UnicastRemoteObject.readObject 触发 TCPTransport.listen，ssf 的 RMIServerSocketFactory 动态代理回连恶意 JRMPListener](web-java-rmi-jep290-unicastremoteobject-rmiserver-socket-factory-jrmp-bypass.md) | verified | medium | 2026-11-15 |
| [JMX MBean 方法实参反序列化：invoke 的 Object[] 参数先 readObject 再按签名匹配，把 gadget 当 String 实参送入即 RCE（JMXInvokeMBean / beanshooter serial）](web-java-rmi-jmx-mbean-invoke-argument-deserialization.md) | verified | high | 2026-12-13 |
| [resolveClass 类名黑名单封禁 UnicastRef 时用 RemoteObject 子类 Stub 承载 JRMPClient 二次反序列化](web-java-rmi-remoteobject-subclass-unicastref-blacklist-bypass.md) | verified | high | 2026-12-10 |
| [RMI codebase 动态类加载：客户端序列化流携带 java.rmi.server.codebase，服务端 useCodebaseOnly=false 时加载攻击者类并执行静态块](web-java-rmi-codebase-remote-class-loading.md) | verified | medium | 2026-11-12 |
| [RMI DGC 通道反序列化：JDK 8u121 前用 ysoserial JRMPClient 直接向 RMI 端口发 dirty 调用，DGCImpl_Skel readObject 执行 gadget](web-java-rmi-dgc-jrmpclient-direct-readobject-rce.md) | verified | high | 2026-11-15 |
| [RMI Registry 的 bind/rebind 分支直接 readObject：用 ysoserial RMIRegistryExploit 打 1099 拿 RCE](web-java-rmi-registry-bind-rebind-deserialization.md) | draft | medium | 2026-11-08 |
| [RMI 反序列化命令回显：CC 链经 URLClassLoader 加载远程 jar，ErrorBaseExec 抛异常把命令输出随 RMI 异常带回](web-java-rmi-urlclassloader-remote-jar-exception-echo.md) | verified | medium | 2026-11-18 |
| [RMI 固定类型参数的 gadget 投递：javaagent/Javassist/网络代理 hook invokeRemoteMethod 替换实参，保留原 Method Hash 打服务端参数 readObject](web-java-rmi-typed-parameter-gadget-delivery-invoke-hook.md) | verified | medium | 2026-11-15 |
| [RMI 投递 Remote 对象绕过 MarshalOutputStream.replaceObject 替换：反射置 enableReplace=false 让 UnicastRemoteObject/自定义 Remote 类原样进入目标反序列化](web-java-rmi-marshal-enablereplace-disable-remote-object-delivery.md) | verified | high | 2026-11-22 |
| [RMI 注册中心 bind 恶意 Remote 对象：客户端 lookup 反序列化 + 动态代理构造 TemplatesImpl 链 RCE](web-java-rmi-registry-bind-malicious-object-client-lookup-deser-rce.md) | verified | high | 2026-11-15 |
| [RMI 注册表代理 + 方法代理双层 MITM：改写 lookup 返回的远程对象引用指向方法代理，在 JRMP 线上以占位符字节替换注入任意序列化 payload，并把内网绑定地址改写到外部同端口](web-java-rmi-registry-method-proxy-jrmp-placeholder-payload-internal-address.md) | verified | high | 2026-12-20 |
| [RMI 远程方法接收 Object 参数：客户端传入 CommonsCollections payload，服务端反序列化参数时执行命令](web-java-rmi-remote-method-object-param-deserialization.md) | verified | high | 2026-11-12 |
| [ysoserial payload JRMPListener：反序列化目标 reexport 自开 JRMP 端口，再用 JRMPClient 反打触发 DGC 反序列化](web-java-rmi-yso-jrmp-listener-payload-reexport-port.md) | verified | high | 2026-11-11 |
| [未授权 JMX Connector Server + MLet 远程 MBean 加载：createMBean MLet + getMBeansFromURL 拉取攻击者 mlet/JAR 实现 RCE](web-java-rmi-jmx-mlet-remote-mbean-load-rce.md) | verified | high | 2026-11-13 |
| [用 JRMPListener 冒充 1099 注册中心：扫描器一发 bind/list 就被「反向打回」，恶意 JRMP 端返回 gadget 反制](web-java-rmi-jrmp-listener-fake-registry-scanner-counterattack.md) | verified | medium | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
