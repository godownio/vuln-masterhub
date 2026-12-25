# Java 反序列化

## 这层是什么

原生反序列化、gadget 链、触发点、绕过与利用。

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

- [Comparator 链](comparator/README.md) —— 通过 Comparator/compare 触发 toString、hashCode 等方法的 gadget 组合。
- [JDK 原生链](jdk/README.md) —— JDK 内置类形成的反序列化链与触发点。
- [Fastjson](fastjson/README.md) —— Fastjson AutoType、缓存与绕过。
- [Jackson](jackson/README.md) —— Jackson 多态反序列化与 gadget。
- [XStream](xstream/README.md) —— XStream 反序列化与 CVE 利用。
- [Hessian](hessian/README.md) —— Hessian 反序列化与利用链。
- [JNDI 注入](jndi/README.md) —— JNDI/LDAP/RMI 注入与高版本绕过。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AbstractAction.readObject 同名键触发 putValue→firePropertyChange→XString.equals 任意 toString](web-java-deserialization-abstractaction-putvalue-firepropertychange-xstring-tostring.md) | verified | high | 2026-11-07 |
| [ActiveMQ CVE-2015-5254 OpenWire 消息反序列化：向 61616 投递 jmet/ysoserial 构造的 ObjectMessage，管理台浏览队列消息时反序列化触发 RCE（<5.13.0）](web-java-deserialization-activemq-cve-2015-5254-jmet-objectmessage-rce.md) | verified | medium | 2026-12-13 |
| [ActiveMQ CVE-2023-46604 不出网利用：IniEnvironment 加载 Shiro INI 触发 getter/setter 链](web-java-deserialization-activemq-46604-intranet-ini-environment-getter-setter.md) | verified | high | 2026-11-05 |
| [ActiveMQ CVE-2023-46604 经多层代理的 XML 外带 RCE 与反弹 shell](web-java-deserialization-activemq-46604-proxied-xml-rce.md) | verified | high | 2026-11-07 |
| [ActiveMQ OpenWire 反序列化任意 String 构造方法致 RCE（CVE-2023-46604）](web-java-deserialization-activemq-openwire-throwable-constructor-rce.md) | verified | high | 2026-11-05 |
| [Adobe ColdFusion CVE-2023-29300：WDDX StructHandler 任意类 setter 注入，JdbcRowSetImpl 触发 JNDI RCE（未授权 filemanager.cfc）](web-java-deser-coldfusion-cve-2023-29300-wddx-setter-jndi.md) | verified | high | 2026-11-12 |
| [AllEcho 通用回显：从当前线程深度反射（≤50 层）遍历非静态字段定位 Request/Response 并写回命令输出](web-java-deserialization-allecho-depth-reflect-request-response-echo.md) | verified | medium | 2026-11-16 |
| [Allegra renderFieldMatch 反序列化：ExcelFieldMatchBL 读取 listmapping 直接 ObjectInputStream.readObject（CVE-2024-22505）](web-java-deserialization-allegra-renderfieldmatch-listmapping.md) | verified | medium | 2026-11-11 |
| [Apache ActiveMQ Artemis < 1.4.0 ObjectMessage 反序列化（CVE-2016-4978）：有发消息权限的认证用户投递序列化对象，消费端 getObject() 经 ObjectInputStreamWithClassloader 懒反序列化触发 gadget RCE](web-java-deserialization-activemq-artemis-objectmessage-getobject-cve-2016-4978.md) | verified | medium | 2026-12-21 |
| [Apache Camel JMS ObjectMessage 自动反序列化导致 RCE（CVE-2026-40860）](web-java-deserialization-camel-jms-objectmessage-rce.md) | verified | high | 2026-11-05 |
| [Apache Causeway ViewModel Bookmark memento 反序列化 RCE：URL 片段经 GZip+Base64 还原对象（CVE-2025-64408）](web-java-deserialization-causeway-viewmodel-bookmark-memento-rce.md) | verified | high | 2026-11-05 |
| [Apache DolphinScheduler K8s 命名空间 SnakeYAML loadAs 反序列化 RCE（CVE-2023-49109）：伪造 k8s API 绕过 namespace 存在校验](web-java-deserialization-dolphinscheduler-k8s-namespace-snakeyaml-loadas-rce.md) | verified | high | 2026-11-11 |
| [Apache Flex BlazeDS AMF 反序列化：AMF3/AMFx Externalizable 走 RMIRef 接 Java 反序列化，内置 RowSet 规则挡 JdbcRowset，4.7.3+ 白名单默认开启](web-java-deser-blazeds-amf-rmiref-springprop-c3p0-validator.md) | verified | medium | 2026-12-15 |
| [Apache MINA ObjectSerializationCodecFactory 原生反序列化 RCE（CVE-2024-52046）：解码器直接 IoBuffer.getObject 且无类白名单](web-java-deserialization-apache-mina-objectserializationcodec-rce.md) | verified | high | 2026-12-10 |
| [Apache NiFi GetAsanaObject 缓存状态反序列化（CVE-2025-66524）：可写 MapCache 即触发 ObjectInputStream.readObject](web-java-deserialization-nifi-getasanaobject-cache-state-deser.md) | verified | medium | 2026-11-05 |
| [Apache Tapestry 4 sp 服务参数未授权反序列化：DataSqueezer 前缀解码进 SerializableAdaptor.readObject，默认 commons-beanutils 可起链](web-java-deser-tapestry4-sp-service-parameter-readobject.md) | verified | high | 2026-11-15 |
| [Apache Wicket DiskFileItem 反序列化写文件：readObject→getOutputStream→getTempFile 把 cachedContent 写入已知目录的 upload_<UID>_<id>.tmp（文件名不可控）](web-java-deserialization-wicket-diskfileitem-readobject-file-write.md) | verified | medium | 2026-12-10 |
| [Axis server-config.wsdd 隐藏服务反序列化：allowedMethods=* 的 receiveData 直通 readObject](web-java-deserialization-axis-wsdd-hidden-service-readobject.md) | verified | low | 2026-11-06 |
| [BAVE(val=POJONode(SignedObject(业务类))) 绕过 resolveClass 黑名单：把被封禁的自研类偷渡回内层流，触发其 readObject 里的 SSRF 拉文件落盘](web-java-deser-bave-pojonode-signedobject-business-class-readobject-ssrf-filewrite.md) | verified | medium | 2026-11-09 |
| [BeanShell1 反序列化链（CVE-2016-2510）：PriorityQueue 触发动态代理 Comparator，XThis invocationHandler 转发到 Interpreter 的 compare 方法执行命令](web-java-deser-beanshell1-priorityqueue-proxy-xthis-rce.md) | verified | high | 2026-12-14 |
| [C/S 双端反序列化打客户端：服务端响应同样是序列化流，控制服务端后改开恶意服务端返回恶意序列化响应（ysoserial CommonsCollections3 calc.exe）或直连客户端本地接收端口](web-java-deserialization-client-side-response-rogue-server-attack.md) | verified | medium | 2026-12-21 |
| [C3P0 PoolBackedDataSourceBase 反序列化经 ReferenceableUtils 远程加载类](web-java-deser-c3p0-poolbackeddatasourcebase-urlclassloader.md) | verified | high | 2026-11-05 |
| [C3P0 ReferenceSerialized contextName 序列化端注入：Java Agent/Javassist 改写 indirectForm 或字节修补，反序列化经 InitialContext.lookup 触发 JNDI](web-java-deser-c3p0-referenceserialized-contextname-agent-jndi.md) | verified | high | 2026-11-15 |
| [C3P0 反序列化不出网利用：Tomcat BeanFactory 结合 ELProcessor 执行命令](web-java-deser-c3p0-beanfactory-el-no-egress.md) | verified | high | 2026-11-05 |
| [Castor XML 反序列化：原始类型属性先于对象设定导致 JdbcRowset 不可用，SpringBFAdv/C3P0WrapDS 仍可触发；无白名单选项](web-java-deser-castor-xml-unmarshaller-springbfadv-c3p0.md) | verified | medium | 2026-12-15 |
| [CC 3.2.1 黑名单绕过：TransformedList.set + LazyList.get + InvokerTransformer 触发任意方法](web-java-deser-commonscollections-transformedlist-invoker-arbitrary-method.md) | verified | medium | 2026-11-07 |
| [CC 3.2.2 禁用 Transformer 后借 Hutool JSONObject 自动调用 getter 绕过](web-java-deser-commonscollections-322-jsonobject-getter-bypass.md) | verified | medium | 2026-11-05 |
| [CC 黑名单绕过：FactoryTransformer.create→InstantiateFactory 实例化 TrAXFilter 加载 TemplatesImpl](web-java-deser-cc-factorytransformer-instantiatefactory-traxfilter.md) | verified | high | 2026-11-08 |
| [CC1 LazyMap + AnnotationInvocationHandler 动态代理触发链](web-java-deser-commonscollections-cc1-lazymap-proxy.md) | verified | high | 2026-11-05 |
| [CC1 TransformedMap + AnnotationInvocationHandler 反射链执行命令](web-java-deser-commonscollections-cc1-transformedmap.md) | verified | high | 2026-11-05 |
| [CC11（CommonsCollections 3.2.1）LazyMap+TiedMapEntry+InvokerTransformer 驱动 TemplatesImpl 绕过 ChainedTransformer 黑名单](web-java-deserialization-cc11-lazymap-tiedmapentry-templatesimpl-no-chainedtransformer.md) | verified | high | 2026-11-08 |
| [CC3 变体：InvokerTransformer 直调 TemplatesImpl.newTransformer 的 CC1/CC6 触发器与字节码加载条件](web-java-deser-commonscollections-cc3-invokertransformer-newtransformer-variant.md) | verified | high | 2026-11-07 |
| [CC5 BadAttributeValueExpException + TiedMapEntry.toString 触发 LazyMap](web-java-deser-commonscollections-cc5-badattribute-tostring.md) | verified | high | 2026-11-05 |
| [CC5 触发器 + AspectJWeaver sink 组合链：BadAttributeValueExpException→TiedMapEntry.toString→LazyMap→StoreableCachingMap.put 任意文件写](web-java-deser-aspectjweaver-bave-lazymap-storeablecachingmap-file-write.md) | verified | high | 2026-11-15 |
| [CC6 触发 + CC3 TemplatesImpl 攻击的 Commons Collections 组合链](web-java-deser-commonscollections-cc6-cc3-templatesimpl.md) | verified | high | 2026-11-05 |
| [CC6 触发段 + ScriptEngineManager/Nashorn eval 攻击段：反序列化执行 JS 写 JSP WebShell（用友 NC6.5 标准链）](web-java-deser-cc6-scriptenginemanager-nashorn-jsp-dropper.md) | verified | high | 2026-11-16 |
| [CC7 Hashtable reconstitutionPut + AbstractMap.equals 触发 LazyMap](web-java-deser-commonscollections-cc7-hashtable-equals-lazymap.md) | verified | high | 2026-11-05 |
| [CC8 变体：HashSet.hashCode 入口 + InvokerTransformer 构造 URLClassLoader 远程加载类 Z](web-java-deser-cc8-hashset-urlclassloader-remote-class.md) | verified | high | 2026-11-08 |
| [Commons Collections 3.2.1 DefaultedMap 新 Map 链：LazyMap/TransformedMap 链被摘除后以 DefaultedMap.get 接替 CC5 的 BadAttributeValueExpException→TiedMapEntry→ChainedTransformer](web-java-deser-commonscollections-defaultedmap-tiedmapentry-chainedtransformer.md) | verified | high | 2026-12-15 |
| [Commons Collections 3.2.1 Hashtable+FastHashMap.equals+DefaultedMap.get 链：String hashCode 碰撞 + 反射改 key 触发 FactoryTransformer/InstantiateFactory → TrAXFilter → TemplatesImpl](web-java-deser-commonscollections-321-hashtable-fasthashmap-defaultedmap-traxfilter.md) | verified | high | 2026-11-14 |
| [Commons Collections4 Transformer 链内复用同一对象完成两段式反射调用](web-java-deser-cc4-transformer-reuse-object-multicall.md) | verified | high | 2026-11-05 |
| [Commons FileUpload DiskFileItem 反序列化用 \u0000 截断 tempDir 写任意文件：WebLogic T3 投递 FileUpload1 落地 JSP webshell](web-java-deserialization-commons-fileupload-diskfileitem-nullbyte-arbitrary-file-write.md) | verified | high | 2026-11-21 |
| [commons-collections4 复用 CC6 链：LazyMap.lazyMap 静态工厂替代 decorate，HashMap→TiedMapEntry.hashCode→LazyMap.get→InvokerTransformer 执行 Runtime.exec](web-java-deser-commonscollections4-cc6-lazymap-static-factory-runtime-exec.md) | verified | high | 2026-11-14 |
| [CommonsCollections6 经典链：HashMap/HashSet 触发 TiedMapEntry.hashCode→LazyMap.get→InvokerTransformer 执行 Runtime.exec（含假 Transformer/反射改 iTransformers/remove 键的构造时序）](web-java-deser-commonscollections-cc6-hashmap-hashset-invokertransformer.md) | verified | high | 2026-11-07 |
| [Cookie userInfo Java 反序列化 + SpringEcho 无出网回显：CC8/TemplatesImpl 载荷直接命令执行](web-java-deserialization-cookie-userinfo-cc8-springecho.md) | verified | high | 2026-11-07 |
| [CSS 反序列化 + StringValueTransformer + JSONArray：把 transform 桥接成 toString 触发 TemplatesImpl](web-java-deser-stringvaluetransformer-css-jsonarray-templatesimpl.md) | verified | high | 2026-11-05 |
| [CVE-2017-5645：Log4j 2.x TcpSocketServer 的 ObjectInputStreamLogEventBridge 直接反序列化 socket 数据（CC 链 RCE）](web-java-deserialization-log4j2-tcpsocketserver-cve-2017-5645.md) | verified | high | 2026-12-14 |
| [CVE-2019-17571：Log4j 1.2.x SimpleSocketServer 接收 socket 数据直接 ObjectInputStream 反序列化（CC1 RCE）](web-java-deserialization-log4j1-simplesocketserver-cve-2019-17571.md) | verified | high | 2026-11-13 |
| [CVE-2024-32030 Kafka UI JMX RMI 反序列化：Scala SerializedLambda 链设置 enableUnsafeSerialization 绕过 CC 3.2.2](web-java-deser-kafka-ui-jmx-scala1-cc322-property-bypass.md) | verified | high | 2026-11-08 |
| [Datart 资源导入 GZIP 包裹原生反序列化：multipart 上传 .ser.gz 触发 CommonsBeanutils1 命令执行（CVE-2024-12994）](web-java-deserialization-datart-import-resource-gzip-readobject.md) | verified | high | 2026-11-08 |
| [Dubbo 2.7.8 callback 分支绕过 getInvocationWithoutData：请求附件注入 _isCallBackServiceInvoke=true 且 hasMethod=false，logger.warn 拼接 inv.toString() 触发 ToStringBean/JdbcRowSetImpl JNDI 打 Provider](web-java-deser-dubbo-callback-attachment-tostring-provider-rce.md) | verified | high | 2026-11-18 |
| [Dubbo HTTP 协议 HttpInvokerServiceExporter 反序列化（CVE-2019-17564）：Content-Type 为 x-java-serialized-object 的 body 直接 readObject](web-java-deser-dubbo-http-httpinvoker-java-serialized-rce.md) | verified | high | 2026-11-16 |
| [Dubbo readThrowable 隐式 toString（CVE-2023-29234）：伪造 RESPONSE_WITH_EXCEPTION 在客户端/服务端触发 toString gadget](web-java-deser-dubbo-readthrowable-implicit-tostring.md) | verified | medium | 2026-11-12 |
| [Dubbo Redis 协议 RedisProtocol.get 把 Redis key 值当 Java 原生序列化流 readObject：控制 Consumer 引用的内网 Redis 后横向 RCE](web-java-deser-dubbo-redis-protocol-get-readobject-consumer-rce.md) | verified | high | 2026-11-18 |
| [Dubbo 注册中心被控 → Rogue Provider 伪造响应：Consumer 按 serialization id=3 做 Java 原生反序列化 RCE（SSRF/gopher 打未授权 Zookeeper）](web-java-deser-dubbo-registry-hijack-rogue-provider-consumer-rce.md) | verified | medium | 2026-11-17 |
| [Emissary CVE-2021-32634：/WorkSpaceClientEnqueue.action 把 WORK_BUNDLE_OBJ 表单参数直接 ObjectInputStream.readObject](web-java-deser-emissary-cve-2021-32634-workspaceclientenqueue.md) | verified | medium | 2026-11-17 |
| [FineReport channel 反序列化实战：FrChannel 注入内存马与 suo5 内网隧道](web-java-deserialization-finereport-channel-frchannel-memshell-suo5.md) | verified | medium | 2026-11-05 |
| [Flexjson JSONDeserializer 的 class 属性任意类实例化：JSON 指定 WrapperConnectionPoolDataSource 触发 C3P0 userOverrides 二次反序列化（或 JdbcRowSetImpl JNDI）RCE](web-java-deserialization-flexjson-class-property-arbitrary-instantiation-c3p0-rce.md) | verified | medium | 2026-12-14 |
| [GraalVM Espresso Continuation 反序列化：伪造 FrameRecord 栈帧（method/bci/pointers）劫持 resume 执行流实现命令执行](web-java-deserialization-graalvm-espresso-continuation-framerecord-forge-rce.md) | verified | high | 2026-12-11 |
| [gRPC bytes 字段承载 Java 原生序列化：grpcurl 枚举 + ysoserial CC5 RCE](web-java-deserialization-grpc-bytes-field-ysoserial.md) | verified | high | 2026-11-12 |
| [Gson fromJson 任意类实例化：可控类名 + 无参构造器副作用，选 sun.print.PrintServiceLookupProvider 经 execCmd 执行命令](web-java-deser-gson-fromjson-classname-printservicelookup-rce.md) | verified | high | 2026-11-10 |
| [Hibernate getter + ActivatableRef.getRef 触发 JRMP 二次反序列化绕过类名黑名单](web-java-deser-hibernate-activatableref-jrmp-secondary-bypass.md) | verified | medium | 2026-11-06 |
| [Hibernate getter 链直达 TemplatesImpl：HashMap 触发 TypedValue/ComponentType/PojoComponentTuplizer→GetterMethodImpl 反射 getOutputProperties（含 com.fr.third 重打包适配）](web-java-deser-hibernate-componenttype-getter-templatesimpl.md) | verified | high | 2026-11-12 |
| [Hodoku 数独客户端 .hsol 存档导入触发 XMLDecoder 反序列化 RCE（CVE-2024-51363）：zip 内 XML 直接交给 readObject](web-java-deserialization-xmldecoder-hodoku-hsol-puzzle-rce.md) | verified | medium | 2026-11-08 |
| [Hutool JndiDSFactory.getDataSource 任意 getter JNDI sink：跳过构造断言并反射补 dsMap/url 后触发 InitialContext.lookup](web-java-deser-hutool-jndidsfactory-getdatasource-jndi-lookup.md) | verified | high | 2026-12-10 |
| [Hutool PooledDSFactory.getDataSource 当反序列化里的"任意 getter → JDBC 连接" sink：getter 被 Jackson/POJONode 触发即连 H2，init=runscript from 远程 SQL 落地命令执行](web-java-deser-hutool-pooleddsfactory-getdatasource-h2-runscript.md) | verified | high | 2026-11-08 |
| [Hutool XMLDecoder 双重限制绕过：contains("java.") 黑名单改走 javax.naming + JNDI，长度上限用改密 replace 分片拼接](web-java-deserialization-hutool-xmldecoder-java-dot-blacklist-jndi-length-bypass.md) | verified | high | 2026-12-13 |
| [IBM Db2 JCC createLicenseCache 触发本地 jccServerListCache.bin 反序列化](web-java-deserialization-ibm-jcc-serverlistcache-getconnection.md) | verified | high | 2026-11-05 |
| [Ignition JavaSerializationCodec WebSocket 数据通道反序列化 RCE（CVE-2023-39476）：ws-control 注册 incoming 连接后 POST ws-datachannel 触发 readObject](web-java-deser-ignition-javaserializationcodec-ws-datachannel-rce.md) | verified | high | 2026-11-13 |
| [Ignition StoreAndForward XML 导入 Base64 反序列化 RCE（CVE-2023-50220）](web-java-deser-ignition-storeforward-xml-base64-jython-pymethod.md) | verified | high | 2026-11-12 |
| [ImmutableSetMultimap 空 key 检查触发 JSONArray toString：checkEntryNotNull 桥接 DruidXADataSource + HSQL 二次反序列化](web-java-deserialization-immutablesetmultimap-nullkey-checkentrynotnull-tostring.md) | verified | high | 2026-11-05 |
| [ImmutableSetMultimap 经 UsingToStringOrdering 触发 JSONArray getter，再走 DruidXADataSource + HSQL 二次反序列化](web-java-deserialization-immutablesetmultimap-usingtostring-jsonarray-hsql.md) | verified | medium | 2026-11-05 |
| [Jackson POJONode.toString 经 Spring AOP 代理在 JDK17 触发 TemplatesImpl](web-java-deserialization-jackson-pojonode-spring-aop-templatesimpl-jdk17.md) | verified | high | 2026-11-05 |
| [Java 原生序列化流量三特征：明文 sr+类名+空白、Base64 rO0A 开头（hex AC ED 00 05）、Content-Type 如 application/x-serialization](web-java-deserialization-serialized-traffic-identification-signatures.md) | verified | high | 2026-12-21 |
| [Java 反序列化 gadget 链手工挖掘：从 readObject 入口按「同名不同类方法」逐段反查，再按版本修复点换桥接段得到 CC1/CC6/CC3](web-java-deser-gadget-chain-manual-same-method-mining.md) | verified | medium | 2026-11-14 |
| [Java 反序列化 payload 长度压缩：Unsafe 空字段、去调试信息与 Deflate 短链](web-java-deserialization-payload-length-compression.md) | verified | high | 2026-11-05 |
| [Java 反序列化应用 sink 调 Collection.iterator：Proxy + Groovy ConvertedClosure/MethodClosure 适配执行命令](web-java-deser-collection-iterator-proxy-groovy-methodclosure.md) | verified | high | 2026-12-14 |
| [Java 反序列化漏洞盲测：Java 本地 sleep（同步）/ DNS 解析 / serialdos CPU 三类探针 + 按原请求编码（Raw/BASE64/ASCII HEX/GZIP/BASE64 GZIP）封装载荷，仅原流量含序列化对象时注入](web-java-deser-blind-detection-sleep-dns-cpu-probe-encoding.md) | verified | medium | 2026-12-22 |
| [Java 反序列化过滤器 rootChecked 短路：只校验首个白名单类导致 gadget 绕过](web-java-deserialization-filter-rootchecked-first-class-bypass.md) | verified | high | 2026-11-05 |
| [Java 反序列化黑名单绕过：TextAndMnemonicHashMap 触发 POJONode.toString，Jackson 调用 getter 经 url 前缀绕过走 URLClassLoader.addURL 两段加载 RCE](web-java-deserialization-pojo-getter-urlclassloader-uriprefix.md) | verified | medium | 2026-11-08 |
| [Java 反序列化黑盒流量检测与自动注入：仅看 AC ED 00 05 可被连接保持/延迟发送绕开，按 Ljava/...; 类名、sr/xp 与 TC_* 类型码在十六进制流中定位，SerializationDumper 解析结构、SerialBrute 在 pcap 中自动插入 ysoserial 载荷打 RMI/JMX 1099](web-java-deser-blackbox-tc-type-code-serializationdumper-serialbrute-ysoserial-rmi-jmx.md) | verified | high | 2026-12-21 |
| [Java 自定义序列化钩子：ObjectStreamClass 只识别 private 的 readObject/writeObject/readObjectNoData，public 版本不执行](web-java-deser-objectstreamclass-private-readobject-hook.md) | verified | high | 2026-11-09 |
| [JComponent clientProperties ArrayTable 反序列化 equals 触发：动态 Agent 改写 writeObject 消除序列化期提前触发](web-java-deser-jcomponent-clientproperties-arraytable-equals-agent-writeobject.md) | verified | medium | 2026-12-13 |
| [JDBC URL WAF 绕过：利用驱动解码与参数解析差异绕过 autoDeserialize 过滤](web-java-deserialization-jdbc-url-waf-parser-bypass.md) | verified | medium | 2026-11-05 |
| [JDK 21 下用外部 Xalan-J TemplatesImpl 替代被封装的 Sink](web-java-deserialization-external-xalan-templatesimpl-sink.md) | verified | medium | 2026-11-05 |
| [JDK17 原生反序列化：EventListenerList 触发 Spring AOP 链反射调用 TemplatesImpl](web-java-deser-spring-aop-jdk17-templatesimpl-chain.md) | verified | high | 2026-11-05 |
| [JFinal RedisPlugin 缓存反序列化：JdkSerializer.valueFromBytes 把 Redis 中的 value 直接交给 ObjectInputStream.readObject（无过滤），可写 Redis 时向应用 Cache 读取的 key 投毒即可触发（FstSerializer 同样 readObject）](web-java-deser-jfinal-redisplugin-jdkserializer-cache-get-readobject.md) | verified | low | 2026-12-21 |
| [JMS ObjectMessage 反序列化：向 Broker 投递含 gadget 的 ObjectMessage，消费端 MessageListener 调 getObject() 触发 RCE](web-java-deserialization-jms-objectmessage-getobject-message-listener-rce.md) | verified | medium | 2026-12-22 |
| [JRMPClient 反序列化投递：UnicastRef+RemoteObjectInvocationHandler 使目标回连恶意 JRMPListener，再反序列化 Jackson1（JDK 8u191+ codebase 禁用时的替代）](web-java-deser-jrmpclient-unicastref-jackson1.md) | verified | high | 2026-11-10 |
| [json-io 反序列化：Brute-Force-Construction 试构造器 + Two-Stage-Reconstruction，可恢复 TemplatesImpl/DefaultListableBeanFactory 执行字节码（无白名单）](web-java-deser-jsonio-unmarshaller-brute-force-twostage-templatesimpl.md) | verified | medium | 2026-12-15 |
| [jYAML 反序列化：!com.sun.rowset.JdbcRowSetImpl 标签 dataSourceName/autoCommit 触发 JNDI（无 root 检查、无白名单）](web-java-deser-jyaml-jdbcrowset-jndi-tag.md) | verified | medium | 2026-12-15 |
| [Kryo 4.0.1 指定类型 readObject(HashMap.class) 仍经 MapSerializer→readClassAndObject：CommonsBeanutils BeanComparator 触发 JdbcRowSetImpl JNDI（CVE-2024-0252）](web-java-deser-kryo-typed-readobject-hashmap-beancomparator-jndi.md) | verified | medium | 2026-11-12 |
| [Kryo readClassAndObject 反序列化：HashMap.put 触发 hashCode，链到 TemplatesImpl 与 Jackson XString](web-java-deser-kryo-hashmap-hashcode-gadget-chain.md) | verified | high | 2026-11-11 |
| [Kryo 反序列化 UTF-8 Overlong Encoding 混淆：类名/字段/数组/Map 超长编码绕过字节黑名单与 WAF](web-java-deser-kryo-utf8-overlong-encoding-bypass.md) | verified | medium | 2026-11-10 |
| [Kryo 配置反射滥用：JSON 键驱动 setter，关闭 RegistrationRequired 并设 StdInstantiatorStrategy 解锁 gadget](web-java-deser-kryo-setter-reflection-instantiator-registration-bypass.md) | verified | high | 2026-11-11 |
| [mapdb linked record 指针改写：8 字节目录穿越写把反序列化重定向到分段 Payload](web-java-deserialization-mapdb-linked-record-pointer-rewrite-deser-rce.md) | verified | medium | 2026-11-06 |
| [MyFaces client viewState 反序列化：密钥已知时用 EL gadget 链 RCE](web-java-deserialization-myfaces-client-viewstate-el.md) | verified | medium | 2026-11-05 |
| [MySQL Connector/J 8 address 列表 JDBC URL：参数名编码 + # 截断绕过校验，连伪 MySQL 服务端 LOCAL INFILE 读文件](web-java-deser-jdbc-mysql-address-list-encoded-param-fileread.md) | verified | medium | 2026-12-10 |
| [MySQL Connector/J detectCustomCollations 链的利用范围扩展：5.1.19–5.1.48 与 6.x 可达 getObject，5.1.49 修复](web-java-deser-mysql-detectcustomcollations-version-range-extension.md) | verified | high | 2026-11-15 |
| [MySQL JDBC 不出网利用：NamedPipeSocketFactory 读 /proc/self/fd 上传的临时文件触发反序列化](web-java-deserialization-mysql-jdbc-namedpipe-proc-fd-no-egress.md) | verified | high | 2026-11-05 |
| [Nacos 配置中心写入 YAML 触发客户端 SnakeYAML 反序列化：ScriptEngineManager 加载远程 yaml-payload JAR 执行命令](web-java-deser-nacos-config-yaml-snakeyaml-yaml-payload-rce.md) | verified | high | 2026-11-16 |
| [nGrinder /github/validate 未授权 SnakeYAML loadAll 反序列化：!!ScriptEngineManager + URLClassLoader 加载远程 yaml-payload 执行命令](web-java-deser-ngrinder-github-validate-snakeyaml.md) | verified | medium | 2026-11-12 |
| [ObjectInputStream 漏拦 resolveProxyClass：动态代理 + Hutool MapProxy 二次反序列化绕过黑名单](web-java-deser-resolveproxyclass-blacklist-hutool-mapproxy.md) | verified | high | 2026-11-06 |
| [OpenAM jato.clientSession 认证前反序列化：绕过 jato.pageSession 白名单的替代入口（CVE-2026-33439）](web-java-deserialization-openam-jato-clientsession-preauth-rce.md) | verified | medium | 2026-11-05 |
| [OpManager CVE-2023-31099：RegionalListener 白名单反序列化 DataObject，transferDataToNOC 在 notificationType=24 且 userProps 含 regReqID 时触发 getObjectData 二次反序列化 RCE](web-java-deserialization-opmanager-dataobject-regional-listener-getobjectdata-rce.md) | verified | high | 2026-11-12 |
| [Parquet Avro schema 指定 record 类经 SpecificData.newInstance 触发构造器 RCE（1.15.2 仍可绕过）](web-java-deserialization-parquet-avro-record-class-constructor-rce.md) | verified | high | 2026-11-05 |
| [Red5 IO AMF 反序列化：自定义 AMF unmarshaller 仅需默认 public 构造器与 public setter，JdbcRowSetImpl/C3P0WrapDS/SpringPropertyPathFactoryBean 可打（CVE-2017-5878）](web-java-deser-red5-amf-jdbcrowset-c3p0-springprop.md) | verified | medium | 2026-12-15 |
| [ReflectionFactory.newConstructorForSerialization 借父类构造器免构造实例化：为反序列化 gadget 构造无可用构造器的类对象再反射填字段](web-java-deser-reflectionfactory-newconstructorfor-serialization-instantiate.md) | verified | high | 2026-11-17 |
| [Rhino1 反序列化链：BAVE→NativeError.toString→ScriptableObject.getProperty→NativeJavaMethod.call→NativeJavaObject.unwrap→MemberBox.invoke 任意方法](web-java-deser-rhino1-nativeerror-tostring-memberbox-invoke.md) | verified | high | 2026-11-10 |
| [ROME EqualsBean.equals/beanEquals 经 HashSet→AbstractMap.equals 触发 TemplatesImpl 字节码加载](web-java-deser-rome-equalsbean-beanequals-hashset-templatesimpl.md) | verified | high | 2026-11-12 |
| [ROME ToStringBean + BadAttributeValueExpException 反序列化触发 TemplatesImpl 字节码加载](web-java-deser-rome-badattribute-tostringbean-templatesimpl.md) | verified | high | 2026-11-12 |
| [ROME ToStringBean 任意 getter 桥接业务 getConnection：HotSwappableTargetSource+XString 触发后连伪 MySQL 读本地文件（TemplatesImpl 黑名单绕过）](web-java-deser-rome-tostringbean-getconnection-jdbc-attack.md) | verified | high | 2026-11-15 |
| [ROME ToStringBean 反射 JdbcRowSetImpl.getDatabaseMetaData 触发 JNDI 注入（HashMap/ObjectBean 入口）](web-java-deser-rome-objectbean-jdbcrowset-jndi.md) | verified | high | 2026-11-12 |
| [Rome 原生反序列化链：HashMap→EqualsBean.hashCode→ToStringBean.toString 反射 getter→TemplatesImpl.getOutputProperties 加载字节码](web-java-deser-rome-equalsbean-tostringbean-templatesimpl.md) | verified | high | 2026-11-10 |
| [SerializedLambda 构造可序列化匿名类 + 多接口代理方法优先级：Hutool Singleton 到 Spring XML 加载](web-java-deser-serializedlambda-multiinterface-proxy-gadget.md) | verified | high | 2026-11-06 |
| [SerialKiller 白名单只放行 java.lang 与业务包：用业务动态代理触发 DriverManager.getConnection 打 MySQL autoDeserialize](web-java-deser-serialkiller-whitelist-business-proxy-mysql-autodeserialize.md) | verified | high | 2026-11-12 |
| [SerialKiller 类名黑名单下用 CC7 入口 + 单个 InvokerTransformer 调 RMIConnector.connect，借 /stub/ Base64 完成二次反序列化](web-java-deser-serialkiller-blacklist-cc7-invoker-rmiconnector-secondary.md) | verified | medium | 2026-11-08 |
| [SerialKiller 类名黑名单下用 JRMPClient2 直投 UnicastRef 绕过：外层只封 Registry 代理，JRMPListener 二次投递 URLDNS 验证 / CommonsBeanutils1 执行，TemplatesImpl 静态块改 code 前缀自定义 Java 代码外带](web-java-deser-serialkiller-blacklist-jrmpclient2-unicastref-jrmplistener-cb1.md) | verified | medium | 2026-12-15 |
| [shiro-redis RedisCache 缓存反序列化：拿到 Redis 口令后写 shiro:session 缓存投递 CommonsBeanutils1Shiro 载荷 RCE](web-java-deser-shiro-redis-cache-session-deserialization.md) | verified | high | 2026-11-13 |
| [SnakeYAML !<tag:yaml.org,2002:类名> 全写标签绕过 !! 过滤，触发 C3P0 userOverridesAsString 二次反序列化](web-java-deser-snakeyaml-full-tag-c3p0-useroverrides.md) | verified | medium | 2026-11-12 |
| [SnakeYAML %TAG 指令把本地标签 !类名 展开为 tag:yaml.org,2002: 全局标签，绕过 !! 黑名单触发 JdbcRowSetImpl JNDI](web-java-deser-snakeyaml-tag-directive-local-tag-jndi-bypass.md) | verified | high | 2026-12-13 |
| [SnakeYAML loadAs 指定具体类仍可打：Object 字段注入 ScriptEngineManager，不出网时原生流写 jar + file:// URLClassLoader 加载](web-java-deser-snakeyaml-loadas-object-field-no-egress-jar.md) | verified | high | 2026-11-15 |
| [SnakeYAML 默认 Constructor 复用 Fastjson JNDI gadget：!!类 {属性} 触发 setter 的六类 lookup 链清单](web-java-deser-snakeyaml-jndi-setter-gadget-inventory.md) | verified | high | 2026-11-14 |
| [SnakeYAML 默认 Constructor 类探测：URLClassLoader 触发 SPI 请求、URL 作 Map key 触发 hashCode DNS、实例化待测类据报错判存在](web-java-deser-snakeyaml-class-probing-dns-oob.md) | verified | high | 2026-11-14 |
| [SolarWinds SEM BlazeDS AMF 反序列化入口：/messagebroker/streamingamf 未授权 POST 与 services-config 通配白名单绕过](web-java-component-solarwinds-sem-blazeds-amf-deserialization-wildcard-validator.md) | verified | high | 2026-11-11 |
| [Spring AMQP Message.toString() 隐式反序列化（CVE-2017-8045）：Content-Type 为 application/x-java-serialized-object 的消息在转换失败/日志路径触发 SerializationUtils.deserialize](web-java-deser-spring-amqp-message-tostring-deserialization-cve-2017-8045.md) | verified | high | 2026-12-22 |
| [Spring AOP AspectJAroundAdvice + PriorityQueue 代理链：反射调用 JdbcRowSetImpl.getDatabaseMetaData 打 JNDI，Overlong UTF-8 绕过 com.sun 字符串黑名单](web-java-deser-spring-aop-aspectjaroundadvice-priorityqueue-jndi.md) | verified | medium | 2026-11-07 |
| [Spring AOP AspectJMethodBeforeAdvice + ExposeInvocationInterceptor 链：BadAttributeValueExpException 触发任意无参方法调用](web-java-deser-spring-aop-exposeinvocation-arbitrary-noarg-method.md) | verified | high | 2026-12-10 |
| [Spring AOP MethodBeforeAdvice + PriorityQueue 比较器链：绕过危险类黑名单调用任意静态方法写 .so 并 System.load](web-java-deser-spring-aop-methodbeforeadvice-priorityqueue-arbitrary-method.md) | verified | high | 2026-11-06 |
| [Spring AOP 异常消息隐式 toString 新触发：JdkDynamicAopProxy.invokeJoinpointUsingReflection 抛 IllegalArgumentException 后拼接 target，SetFromMap.readObject 的 m.keySet() 强制进入](web-java-deser-spring-aop-exception-message-target-tostring-setfrommap.md) | verified | high | 2026-12-10 |
| [Spring AOP 有参调用 gadget：AspectJAdvice + JdkDynamicAopProxy 经 Hashtable.equals 触发 Map.get](web-java-deserialization-spring-aop-parameterized-advice-gadget.md) | verified | high | 2026-11-05 |
| [Spring Boot SnakeYAML loadAs 黑名单双重 URL 编码绕过：JNDI 出网与 file:// 加载 multipart 临时 XML 无出网利用](web-java-deserialization-snakeyaml-loadas-blacklist-double-encode-file-xml.md) | verified | high | 2026-11-07 |
| [Spring Cloud Data Flow Skipper 上传包内 package.yaml 由非 SafeConstructor 的 SnakeYAML 解析：任意类实例化导致 RCE](web-java-component-scdf-skipper-package-yaml-snakeyaml-deserialization-rce.md) | verified | low | 2026-12-13 |
| [Spring Data Redis 默认 JDK 序列化反序列化 RCE：把 ysoserial 载荷写到应用会读的 Redis key（key 也须按 Java 序列化字符串写入），RedisTemplate 读取时 JdkSerializationRedisSerializer.deserialize 触发 gadget 链](web-java-deser-spring-data-redis-jdkserialization-value-rce.md) | verified | high | 2026-12-21 |
| [Spring MimeType 新反序列化入口类：readObject 调 getParameter → parameters.get 触发 LazyMap#get，接 CC1 链执行命令](web-java-deser-spring-mimetype-readobject-lazymap-cc1.md) | verified | high | 2026-11-10 |
| [Spring+Rome 原生链：HashMap.putVal→HotSwappableTargetSource.equals→XString.equals→ToStringBean.toString→TemplatesImpl 加载字节码](web-java-deser-rome-spring-hotswappable-xstring-tostringbean-templatesimpl.md) | verified | high | 2026-11-10 |
| [Spring-Kafka ErrorHandlingDeserializer 记录头反序列化 RCE（CVE-2023-34040）](web-java-deser-spring-kafka-errorhandlingdeserializer-header-cve-2023-34040.md) | verified | medium | 2026-11-11 |
| [sqlite-jdbc ::resource: 远程 URL 把攻击者文件落地到可预测 /tmp/sqlite-jdbc-tmp-hash.db，再借视图劫持 load_extension 加载该 .so](web-java-deserialization-sqlite-jdbc-resource-url-tmp-file-write.md) | verified | medium | 2026-11-07 |
| [sqlite-jdbc :resource 缓存落地恶意扩展 + 表名 UNION 注入 load_extension：CVE-2023-32697 完整 RCE 链](web-java-deserialization-sqlite-jdbc-resource-landing-union-load-extension-rce.md) | verified | high | 2026-12-13 |
| [sqlite-jdbc getTableContent 拼接 select * from <tableName>：可控表名注入 load_extension/ATTACH 执行任意 SQL 并加载扩展库 RCE](web-java-deserialization-sqlite-jdbc-table-name-select-injection-load-extension-rce.md) | verified | high | 2026-11-07 |
| [TarzanCMS 主题包 theme.yaml 触发 SnakeYAML 1.27 反序列化：ScriptEngineManager→URLClassLoader 远程加载 SPI 执行命令](web-java-deser-tarzancms-snakeyaml-scriptenginemanager-rce.md) | verified | high | 2026-11-05 |
| [TemplatesImpl 反序列化回显：从 Cookie 取命令并同时写响应体与 Set-Cookie，规避代理剥头与错 response](web-java-deserialization-templatesimpl-cookie-command-body-setcookie-echo.md) | verified | medium | 2026-11-16 |
| [TemplatesImpl 非 AbstractTranslet 载荷：构造/静态初始化在 ClassCastException 前执行](web-java-deserialization-templatesimpl-non-abstracttranslet-side-effect.md) | verified | high | 2026-11-06 |
| [TemplatesImpl/ROME 链 payload 瘦身：Javassist 免编译生成 AbstractTranslet 字节码，省 _tfactory、_name 与容器 value 缩到 1 字符，Base64 从 2.8k 压到 1.3k](web-java-deserialization-templatesimpl-rome-javassist-payload-slimming.md) | verified | high | 2026-11-13 |
| [Tomcat Redis Session Manager 会话反序列化：借应用把序列化 payload 写入 Redis 会话值，伪造 JSESSIONID 触发 CC 链 RCE](web-java-deser-tomcat-redis-session-manager-app-poisoning.md) | verified | medium | 2026-12-13 |
| [Vaadin AbstractSelect.getValue → SQLContainer.containsId → TableQuery.containsRowWithKey → J2EEConnectionPool.lookupDataSource 的原生反序列化 JNDI 链（TemplatesImpl 被禁时的替代 sink）](web-java-deser-vaadin-sqlcontainer-tablequery-connectionpool-jndi.md) | verified | medium | 2026-11-09 |
| [Vaadin J2EEConnectionPool 注入 DataSource 对象：reserveConnection 委托 getConnection，用 dbcp SharedPoolDataSource 的 dataSourceName 触发 JNDI/TomcatEL](web-java-deser-vaadin-connectionpool-injected-datasource-getconnection.md) | verified | medium | 2026-12-11 |
| [Vaadin MethodProperty#getValue 任意方法调用 gadget：替代 NestedMethodProperty，7 参构造直接指定 Method 触发 TemplatesImpl](web-java-deser-vaadin-methodproperty-arbitrary-method-invoke.md) | verified | medium | 2026-12-11 |
| [Vaadin NestedMethodProperty 调业务 bean getConnection：反序列化触发可控 JDBC URL，用伪 MySQL 服务端 LOCAL INFILE 读取目标本地文件](web-java-deser-vaadin-nestedmethodproperty-getconnection-fake-mysql-file-read.md) | verified | high | 2026-11-11 |
| [Vaadin PropertysetItem.toString → NestedMethodProperty.getValue 反射 getter 链：nested property 指向 TemplatesImpl.outputProperties 直接触发 translet 加载](web-java-deser-vaadin-propertysetitem-nestedmethodproperty-templatesimpl.md) | verified | high | 2026-11-09 |
| [Vaadin 原生反序列化链 AbstractSelect.getValue → SQLContainer.containsId → TableQuery → SimpleJDBCConnectionPool.createConnection 的可控 JDBC URL 注入变体](web-java-deser-vaadin-sqlcontainer-simplejdbcpool-getconnection-jdbc-url.md) | verified | medium | 2026-12-10 |
| [XMLDecoder 属性 setter 触发 JNDI：void class=com.sun.rowset.JdbcRowSetImpl 设 dataSourceName 与 autoCommit，setAutoCommit→connect()→InitialContext.lookup 触发远程类加载](web-java-deserialization-xmldecoder-jdbcrowset-property-setter-jndi.md) | verified | medium | 2026-12-21 |
| [YamlBeans 反序列化：!com.mchange.v2.c3p0.WrapperConnectionPoolDataSource 的 userOverridesAsString=HexAsciiSerializedMap 二次 Java 反序列化 RCE](web-java-deser-yamlbeans-c3p0-useroverrides-hexascii-serialized.md) | verified | medium | 2026-12-15 |
| [ysoserial AspectJWeaver 链：HashSet→TiedMapEntry→LazyMap→SimpleCache$StoreableCachingMap.put 任意文件写，构造期须反射替换 HashSet 内部 key 避免提前落盘](web-java-deser-aspectjweaver-hashset-lazymap-storeablecachingmap-file-write.md) | verified | high | 2026-11-14 |
| [ysoserial Groovy1 原生反序列化链：AnnotationInvocationHandler.readObject 触发 Map 代理，ConvertedClosure→MethodClosure→String.execute 命令执行](web-java-deser-groovy1-annotationinvocationhandler-convertedclosure-methodclosure.md) | verified | high | 2026-11-12 |
| [ysoserial JSON1 动态代理链：CompositeInvocationHandlerImpl 按声明类分流，AnnotationInvocationHandler 预置 getCompositeType 返回、JdkDynamicAopProxy 反射 TemplatesImpl](web-java-deser-yso-json1-compositeinvocationhandler-jdkdynamicaopproxy.md) | verified | medium | 2026-12-12 |
| [ysoserial Spring1/Spring2：MethodInvokeTypeProvider.readObject 入口经三层动态代理到 TemplatesImpl.newTransformer 的 Spring 反序列化链](web-java-deser-yso-spring1-spring2-methodinvoketypeprovider-templatesimpl.md) | verified | high | 2026-11-08 |
| [ZipEntry 路径穿越覆盖 classpath 类文件 + 原生反序列化：上传恶意 Serializable 类后发送其实例触发 readObject 命令执行](web-java-deser-zipentry-class-overwrite-readobject-rce.md) | verified | medium | 2026-11-10 |
| [「任意 getter → newInstance」新 sink：jOOQ ConvertedVal.getValue 经 Convert.convert 反射调用 ClassPathXmlApplicationContext 单参构造，加载远程 XML；用 EventListenerList→toString→POJONode 把任意 getter 接进反序列化链](web-java-deser-any-getter-jooq-convert-newinstance-spring-xml.md) | verified | medium | 2026-11-08 |
| [不出网 SnakeYAML：任意文件写把恶意类放入 JDK8 jre/classes 引导类路径，自定义 tag 需带属性（MappingNode）才会实例化并调 setter](web-java-deser-snakeyaml-jre-classes-custom-tag-mapping-setter.md) | verified | medium | 2026-12-13 |
| [业务 Map.Entry.hashCode 桥接 aspectjweaver StoreableCachingMap：HashSet 反序列化任意文件写（构造期临时改 hashCode 防提前落盘）](web-java-deser-app-map-entry-hashcode-aspectj-storeablecachingmap-file-write.md) | verified | high | 2026-11-17 |
| [二次 marshalling 触发 getter：已被反序列化的对象再进入序列化时被调用全部 getter，撞 TemplatesImpl.getOutputProperties/JdbcRowSet.getDatabaseMetaData/SignedObject.getObject 等 sink](web-java-deser-marshalling-getter-calls-second-order.md) | verified | medium | 2026-12-15 |
| [仅允许 HashMap 的反序列化接口被业务字段滥用：path 直达 FileInputStream 任意文件读取](web-java-deserialization-hashmap-business-field-local-file-read.md) | verified | high | 2026-11-05 |
| [内网自研 Java 服务 socket 流直接 readObject：ysoserial CC6 生成 .ser 经 nc 管道直发端口 RCE](web-java-deser-socket-objectinputstream-ysoserial-nc.md) | verified | high | 2026-11-13 |
| [冷门 JDBC 驱动自带的“连接即攻击”入口：ModeShape 的 jdbc:jcr:jndi 直接 lookup，Derby 的 startMaster/slaveHost 把复制流当序列化流读取](web-java-deserialization-jdbc-driver-jndi-derby-replication-jcr-modeshape.md) | verified | medium | 2026-11-09 |
| [反序列化 gadget 的 serialVersionUID 与目标依赖不一致：用目标自带的 jar 重编译 ysoserial payload，或从服务端 InvalidClassException 报错回显的服务端 serialVersionUID 反复改 payload 对齐](web-java-deserialization-serialversionuid-mismatch-error-echo-align-gadget.md) | verified | high | 2026-12-20 |
| [反序列化 getter 桥接 JDBC DataSource 自带 getConnection：MysqlDataSource/mchange 与 c3p0 DriverManagerDataSource/PGSimpleDataSource 四类可控 JDBC URL sink](web-java-deser-getter-bridge-jdbc-datasource-getconnection-sink.md) | verified | medium | 2026-12-10 |
| [反序列化 Getter 链触发 H2 JDBC URL INIT 参数命令执行](web-java-deserialization-h2-jdbc-init-create-alias-rce.md) | verified | medium | 2026-11-05 |
| [反序列化 payload 绕过按 gadget 链命名的 IDS 签名：签名匹配 ysoserial Jdk7u21 类序列时，改选目标 classpath 可用的其它链（如 CommonsCollections）](web-java-deserialization-ysoserial-gadget-chain-switch-ids-signature-bypass.md) | verified | high | 2026-12-15 |
| [反序列化 payload 长度受限时用 TemplatesImpl 轻量 stub 经 request 参数 defineClass 二次加载内存马](web-java-deserialization-templatesimpl-stub-param-defineclass-secondload.md) | verified | high | 2026-11-08 |
| [反序列化 TemplatesImpl 静态块经 ApplicationFilterChain.lastServicedRequest 获取 request，注入 Tomcat Filter 内存马（翻转 WRAP_SAME_OBJECT，两步触发）](web-java-deserialization-templatesimpl-lastservicedrequest-filter-memshell.md) | verified | high | 2026-11-13 |
| [反序列化 toString 触发 SCXML 远程加载：SimpleSCXMLInvoker.invoke 把 source 交给 SCXMLReader.read(new URL())，JexlEvaluator 执行 <script> 内任意代码](web-java-deserialization-tostring-scxml-remote-url-jexl-script-rce.md) | verified | medium | 2026-11-09 |
| [反序列化白名单内类的 readObject 解析 XML 触发 XXE：同包名同 serialVersionUID 构造序列化流，netdoc:/// 绕 file 关键字读文件](web-java-deserialization-whitelisted-readobject-xml-xxe-netdoc.md) | verified | high | 2026-12-14 |
| [反序列化黑名单封禁 Map 入口与 commons-collections functors 后：BAVA 入口接 POJONode 包裹 Spring AOP 代理打 TemplatesImpl](web-java-deser-blacklist-map-functors-bava-pojonode-aop.md) | verified | high | 2026-12-13 |
| [只可控 dbname 时的 JDBC URL 参数走私：把 query 串拼进库名覆盖 Properties 里的 allowLoadLocalInfile=false，走恶意 MySQL 服务端 autoDeserialize 反序列化](web-java-deserialization-jdbc-dbname-url-param-smuggling-autodeserialize.md) | verified | high | 2026-11-08 |
| [后台的「数据库连接测试」页面把 URL/用户名/密码全部交给用户填：审计时按 type 分支找到 DriverManager.getConnection 入口，用伪 MySQL 服务端 + yso gadget 命名在用户名里回打反序列化](web-java-deserialization-db-connection-test-page-jdbc-url-controlled.md) | verified | medium | 2026-11-08 |
| [命令字符串被服务端自己拼成 XMLDecoder 的 Bean XML：用户不提供 XML 也能经 ProcessBuilder.start 执行命令，修复只能换解析器（SAX/JAXB）而非加白名单](web-java-deserialization-xmldecoder-server-built-xml-processbuilder.md) | verified | medium | 2026-11-09 |
| [帆软 /remote/design/channel Gzip+SafeInvocationSerializer 反序列化：V10 前台、V11 后台触发](web-java-deserialization-finereport-channel-gzip-safeinvocation.md) | verified | medium | 2026-11-05 |
| [帆软反序列化绕黑名单：Hashtable/TextAndMnemonicHashMap 触发 JSONArray→Druid→HSQL 二次反序列化 RCE](web-java-deserialization-finereport-hashtable-textandmnemonic-jsonarray-druid-hsql.md) | verified | high | 2026-11-07 |
| [序列化端生成 UTF-8 Overlong Encoding：Java Agent + Javassist 重写 ObjectOutputStream$BlockDataOutputStream#writeUTF/writeUTFBody，让类名自动三字节编码绕过字节黑名单](web-java-deser-overlong-utf8-javaagent-writeutf.md) | verified | medium | 2026-11-10 |
| [应用自带 readObject 把字段喂给 HashMap.put：借 aspectjweaver StoreableCachingMap 把可控 put 变成任意路径文件写，落 class 后再反序列化同名校触发类加载执行](web-java-deserialization-app-readobject-controlled-put-aspectj-file-write.md) | verified | medium | 2026-11-07 |
| [恶意 MySQL 服务端在结果列里回吐 SignedObject 嵌套流：驱动侧 readObject 被类黑名单限制时，用 Jackson POJONode getter 触发 SignedObject.getObject 完成二次反序列化](web-java-deserialization-fake-mysql-signedobject-jackson-second-order-bypass.md) | verified | medium | 2026-11-09 |
| [恶意 MySQL 服务端承接自定义序列化 payload：按 user 值选链的 GadgetResolver 遇目标硬编码 user 失效需改识别键，且 payload 文件尾随换行会让 Base64 解码整体错位](web-java-deserialization-fake-mysql-custom-gadget-user-key-newline.md) | verified | high | 2026-11-08 |
| [手写恶意 MySQL 服务端：greeting 固定字节 + 必回 SHOW WARNINGS + BLOB 列，才能让驱动把结果集当对象反序列化](web-java-deserialization-fake-mysql-server-protocol-greeting-warnings-blob.md) | verified | medium | 2026-11-09 |
| [接口动态代理包装 TemplatesImpl 绕过 Jackson/Fastjson 黑名单与 JDK17 模块封装](web-java-deserialization-interface-proxy-templatesimpl-blacklist-bypass.md) | verified | high | 2026-11-05 |
| [接收任意 Serializable 对象且业务类 readObject 直接 Runtime.exec 导致反序列化 RCE](web-java-deserialization-custom-readobject-runtime-exec.md) | verified | high | 2026-11-05 |
| [无出网反序列化组合链：BAVE/TreeMap/BeanComparator 触发 getConnection，PgJDBC loggerFile 写 FreeMarker 模板后 SSTI](web-java-deser-noegress-pgjdbc-loggerfile-freemarker-ssti.md) | verified | high | 2026-11-12 |
| [普元 EOS ControllerServlet 的 _eosFlowDataContext 参数 Base64 原生反序列化](web-java-deser-eos-flowdatacontext-deserialize.md) | verified | high | 2026-11-12 |
| [构造反序列化 payload 时用 Java Agent + Javassist 删除 CertPath.writeReplace：避免序列化被 CertPathRep 替换导致链中断](web-java-deser-certpath-writereplace-agent-strip.md) | verified | medium | 2026-11-10 |
| [某软 BI v5 反序列化绕黑名单：Hashtable/TextAndMnemonic→JSONArray→Jackson getter→OracleCachedRowSet JNDI（LDAP javaSerializedData）](web-java-deserialization-finebi-v5-jsonarray-jackson-oracle-rowset-jndi.md) | verified | high | 2026-11-08 |
| [特殊反序列化组件作 toString 桥的 sink 兼容性：TemplatesImpl 三组件通用、JdbcRowSetImpl 仅 ROME、LdapAttribute 排除 ROME](web-java-deser-special-component-tostring-bridge-sink-compatibility.md) | verified | high | 2026-11-13 |
| [用友 NC 6.5 /ServiceDispatcherServlet 未授权反序列化：NCLocator 经 RmiNCLocator 把 InvocationInfo 序列化给服务端，服务端反序列化后执行可控 JNDI lookup](web-java-deser-yonyou-nc65-servicedispatcher-invocationinfo.md) | verified | medium | 2026-11-21 |
| [用友 NC UserSynchronizationServlet 未认证 readObject 入口：/servlet/~uapim 路由叠加 CC6 链 RCE](web-java-deser-yonyou-nc-usersynchronizationservlet.md) | verified | high | 2026-11-05 |
| [用友 NC6.5 /service/monitorservlet 反序列化：TemplatesImpl 被过滤时用 Rhino DefiningClassLoader 加载回显类](web-java-deser-yonyou-nc-monitorservlet-defineclass-echo.md) | verified | high | 2026-11-20 |
| [用友 ZiOR ActionHandlerServlet 反序列化后反射调度任意方法：ActionExecutor.exec 按类名/方法名/参数直接反射调用](web-java-deserialization-ufida-zior-actionexecutor-reflection.md) | verified | high | 2026-11-09 |
| [直接可控 JDBC URL 加 autoDeserialize：恶意 MySQL 服务端返回序列化对象 RCE](web-java-deserialization-mysql-jdbc-url-autodeserialize-rce.md) | verified | high | 2026-11-05 |
| [自定义 Java 二进制 RPC 的序列化端点探测：Integer 长度前缀协议与 ResponseMessage 异常栈回显](web-java-deser-custom-length-prefix-serialization-endpoint-discovery.md) | verified | high | 2026-11-13 |
| [自定义 readObject 反射调用 + RMIConnector 二次反序列化绕过黑名单](web-java-deser-readobject-reflection-rmiconnector-secondary.md) | verified | medium | 2026-11-05 |
| [自定义多步序列化协议的反序列化利用：pcap 提取十六进制定位 TC_BLOCKDATA 握手与 TC_OBJECT 触发点，Python 复刻握手后把 ysoserial 载荷前 4 字节流头随握手先发、余部在 readObject 处发送](web-java-deser-stateful-protocol-handshake-replay-payload-header-split.md) | verified | medium | 2026-12-21 |
| [通天星 CMSv6 FileUploadAction 任意上传 .jasper + report 的 name 路径遍历 → JRLoader.loadObject 反序列化 RCE（OPTIONS/ttxdownload 绕过参数加密）](web-java-deserialization-cmsv6-fileuploadaction-jasper-pathtraversal-jrloader.md) | verified | high | 2026-12-13 |
| [通天星 CMSV6 StandardLineAction_report 的 name 控制 .jasper 路径：JRLoader.loadObject 反序列化 RCE（读日志取 session + 默认 FTP 上传组合链）](web-java-deserialization-cmsv6-standardline-report-jasper-jrloader.md) | verified | medium | 2026-11-08 |
| [重写 ObjectInputStream.resolveClass：反序列化时把本地临时目录的 class 用 URLClassLoader 载入，触发目标类 readObject 执行命令](web-java-deserialization-resolveclass-local-classloader-readobject-webshell.md) | verified | medium | 2026-12-09 |
| [黑名单同时封禁 BAVE/TemplatesImpl 的 Jackson 组合链：HotSwappableTargetSource+XString 触发 POJONode(SignedObject)，内层裸流反序列化 BAVE(POJONode(AOP TemplatesImpl))](web-java-deser-hsts-xstring-pojonode-signedobject-inner-bave-templatesimpl.md) | verified | medium | 2026-11-12 |
| [黑名单封禁 javax.swing/java.security 后的 JDK17 Spring 链：HotSwappableTargetSource+XString 接 POJONode/TemplatesImpl](web-java-deserialization-blacklist-hotswappable-xstring-pojonode-spring-aop.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
