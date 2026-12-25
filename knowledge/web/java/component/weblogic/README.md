# WebLogic

## 这层是什么

WebLogic 反序列化、T3/IIOP 与历史漏洞。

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
| [CVE-2020-2555 单次反射变体：LimitFilter + ReflectionExtractor("getOutputProperties") 反射调用 TemplatesImpl，直接加载 _bytecodes 执行任意字节码](web-java-component-weblogic-cve-2020-2555-templatesimpl-single-reflection.md) | verified | medium | 2026-12-14 |
| [WebLogic 11g CVE-2020-2551 IIOP 反序列化 RCE：/bea_wls_internal/iiop 端点与 WebLogicTool 回显利用](web-java-component-weblogic-cve-2020-2551-iiop-echo-rce.md) | verified | medium | 2026-11-07 |
| [WebLogic Coherence CVE-2020-14756：ExternalizableHelper 用 loadClass 绕过 JEP290 黑名单，PartialResult.readExternal 经 TreeMap 比较器触发 extract 链 RCE](web-java-component-weblogic-cve-2020-14756-externalizablehelper-partialresult-loadclass.md) | verified | medium | 2026-11-17 |
| [WebLogic Coherence CVE-2020-2555：BadAttributeValueExpException→LimitFilter.toString→ChainedExtractor 反射链经 T3 反序列化执行命令](web-java-component-weblogic-cve-2020-2555-coherence-limitfilter-chainedextractor-t3.md) | verified | high | 2026-11-20 |
| [WebLogic Coherence CVE-2020-2883：LimitFilter 补丁后用 ExtractorComparator.compare 触发 MvelExtractor/ReflectionExtractor，PriorityQueue 反序列化 RCE](web-java-component-weblogic-cve-2020-2883-extractorcomparator-mvel-priorityqueue.md) | verified | medium | 2026-11-17 |
| [WebLogic Coherence 二阶反序列化：PermissionInfo.readExternal 隐式转 DataInput 进入 ExternalizableHelper.readObject，复用 RemoteConstructor 实现 RCE](web-java-component-weblogic-coherence-permissioninfo-readexternal-datainput-remoteconstructor.md) | verified | medium | 2026-11-17 |
| [WebLogic CVE-2016-0638：StreamMessageImpl.readExternal 内层 ObjectInputStream 二次反序列化绕过 resolveClass 黑名单](web-java-component-weblogic-cve-2016-0638-streammessageimpl-blacklist-bypass.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2016-3510：weblogic.corba.utils.MarshalledObject.readResolve 二次反序列化绕过黑名单](web-java-component-weblogic-cve-2016-3510-marshalledobject-readresolve-bypass.md) | verified | medium | 2026-11-20 |
| [WebLogic CVE-2017-10271 XMLDecoder 用 PrintWriter 直写 JSP 小马到 bea_wls_internal 的 war 目录：pwd/cmd 参数持久回显](web-java-component-weblogic-cve-2017-10271-xmldecoder-printwriter-jsp-webshell.md) | verified | medium | 2026-12-16 |
| [WebLogic CVE-2017-10271 注入蚁剑 Filter 内存马：WeblogicExploit-GUI 无文件注入 + AntSword Custom 连接](web-java-component-weblogic-cve-2017-10271-antsword-filter-memshell.md) | verified | medium | 2026-11-14 |
| [WebLogic CVE-2017-3248：T3 投递 RemoteObjectInvocationHandler+UnicastRef 令目标回连 JRMPListener 二次反序列化](web-java-component-weblogic-cve-2017-3248-jrmpclient-deserialization.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2017-3506/10271：wls-wsat WorkContext 头交给 XMLDecoder.readObject，object→void 绕过黑名单 RCE](web-java-component-weblogic-workcontext-xmldecoder-cve-2017-10271.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2018-2628 批量探测：T3 握手 + 手写 T3 请求对象（端口 hex 嵌入）后投递 Activator 代理 JRMPClient 载荷，应答正则 $Proxy[0-9]+ 命中即判存在](web-java-component-weblogic-cve-2018-2628-t3-proxy-signature-batch-probe.md) | verified | medium | 2026-12-21 |
| [WebLogic CVE-2018-2628：绕过 resolveProxyClass 的 Registry 过滤（直投 UnicastRef 或改用 Activator 接口代理）](web-java-component-weblogic-cve-2018-2628-resolveproxyclass-bypass.md) | verified | medium | 2026-11-13 |
| [WebLogic CVE-2018-2893：StreamMessageImpl 包裹 JRMPClient，二次反序列化绕过 UnicastRef 全局黑名单](web-java-component-weblogic-cve-2018-2893-streammessageimpl-jrmpclient.md) | verified | medium | 2026-11-13 |
| [WebLogic CVE-2018-2893：类名黑名单只拉黑 sun.rmi.server.UnicastRef 时，RemoteObjectInvocationHandler 代理载体仍绕过——RemoteObject.writeObject 以 writeUTF("UnicastRef")+writeExternal 内联 ref，resolveClass 只见 handler 描述符](web-java-component-weblogic-unicastref-blacklist-remoteobjectinvocationhandler-writeexternal.md) | verified | medium | 2026-12-21 |
| [WebLogic CVE-2018-2894：后台开启 Web 服务测试页后 ws_utc config.do/begin.do 未授权上传 JSP 到 css 目录 getshell](web-java-component-weblogic-cve-2018-2894-ws-utc-file-upload.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2018-3191：T3 反序列化 JtaTransactionManager 触发 userTransactionName 的 JNDI lookup](web-java-component-weblogic-cve-2018-3191-jtatransactionmanager-jndi.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2018-3245：以 RemoteObject 其他子类（RMIConnectionImpl_Stub）承载 UnicastRef，绕过 RMI 类黑名单](web-java-component-weblogic-cve-2018-3245-remoteobject-subclass-jrmp.md) | verified | medium | 2026-11-13 |
| [WebLogic CVE-2019-2615 FileDistributionServlet：wl_request_type=wl_jsp_refresh_request + adminPath 头直接 FileInputStream 任意文件读取（需认证）](web-java-component-weblogic-cve-2019-2615-filedistributionservlet-wl-jsp-refresh-adminpath-file-read.md) | verified | high | 2026-12-16 |
| [WebLogic CVE-2019-2618 bea_wls_deployment_internal DeploymentService 任意文件上传：app_upload 头 + wls_salt/wls_signature 上传 JSP 取回路径 getshell](web-java-component-weblogic-cve-2019-2618-deployment-service-upload-jsp.md) | verified | medium | 2026-11-20 |
| [WebLogic CVE-2019-2725 只给命令回显时，借已控内网主机反向拉取 JSP 落盘（wget 到 bea_wls_internal 目录）](web-java-component-weblogic-wls-wsat-jsp-upload-indirect-fetch.md) | verified | high | 2026-11-08 |
| [WebLogic CVE-2019-2725：/_async/AsyncResponseService SOAP WorkContext 头经 XMLDecoder 反序列化，void/array 载荷构造 ProcessBuilder 反弹 shell](web-java-component-weblogic-cve-2019-2725-asyncresponse-workcontext-processbuilder.md) | verified | high | 2026-11-17 |
| [WebLogic CVE-2019-2725：用 XMLDecoder 未禁的 <class> 元素取任意类，借 UnitOfWorkChangeSet(byte[]) 构造器二次 ObjectInputStream 反序列化 ysoserial 载荷 RCE](web-java-component-weblogic-cve-2019-2725-xmldecoder-class-element-unitofworkchangeset.md) | verified | high | 2026-12-16 |
| [WebLogic CVE-2019-2729 成因：JDK6 XMLDecoder 的 ObjectHandler 按属性统一 setTarget/setMethodName 且不校验 array 标签的 method 属性，Statement.invokeInternal 在目标 Class 上找不到方法时回退 Class.class → array method="forName" 取任意 Class 绕过 class 黑名单](web-java-component-weblogic-xmldecoder-jdk6-objecthandler-array-method-forname-fallback.md) | verified | medium | 2026-12-15 |
| [WebLogic CVE-2019-2729：XMLDecoder 的 class 元素被禁用后，用 field 静态属性 + property setter/getter 取任意 Class 再 void 实例化](web-java-component-weblogic-cve-2019-2729-xmldecoder-field-property-class-bypass.md) | verified | medium | 2026-12-14 |
| [WebLogic CVE-2019-2729：补丁把 class 元素拉黑后，用 <array method="forName"> 取 Class 再借 UnitOfWorkChangeSet(byte[]) 构造器二次 ObjectInputStream 反序列化 ysoserial 载荷 RCE](web-java-component-weblogic-cve-2019-2729-array-forname-unitofworkchangeset-deserialization.md) | verified | high | 2026-12-15 |
| [WebLogic CVE-2020-14644：T3 反序列化 RemoteConstructor.readResolve 经 RemotableSupport.defineClass 加载自定义 Remotable 类，静态代码块 RCE](web-java-component-weblogic-cve-2020-14644-remoteconstructor-defineclass-rce.md) | verified | high | 2026-11-21 |
| [WebLogic CVE-2020-14645：T3 反序列化 UniversalExtractor 绕过 ReflectionExtractor 黑名单，getDatabaseMetaData 触发 JdbcRowSetImpl JNDI](web-java-component-weblogic-cve-2020-14645-universalextractor-jdbcrowset-jndi.md) | verified | high | 2026-11-17 |
| [WebLogic CVE-2020-14825/14841：LockVersionExtractor 配 MethodAttributeAccessor 任意无参方法调用，绕过 UniversalExtractor 黑名单继续 T3 反序列化 RCE](web-java-component-weblogic-cve-2020-14825-14841-lockversionextractor-methodattributeaccessor.md) | verified | medium | 2026-11-17 |
| [WebLogic CVE-2020-14882：%252E%252E%252F 双编码路径穿越未授权进 console，handle 参数 MVEL ShellSession 或远程 Spring XML 执行命令](web-java-component-weblogic-cve-2020-14882-wls-console-path-traversal-mvel.md) | verified | high | 2026-11-13 |
| [WebLogic CVE-2020-2551 IIOP 遇 NAT/Docker：LocateReply 的 IOR 返回 0.0.0.0，客户端重写 IOPProfile/ConnectionKey 修正 host 打通 JNDI 链](web-java-component-weblogic-cve-2020-2551-iiop-nat-ior-host-bypass.md) | verified | high | 2026-11-15 |
| [WebLogic CVE-2020-2551 免 LDAP 探测：IIOP bind_any 响应 System Exception/User Exception 差异判断反序列化是否执行，配合控制台版本识别与 POC jar 版本族匹配](web-java-component-weblogic-cve-2020-2551-iiop-exception-probe-version-match.md) | verified | high | 2026-12-14 |
| [WebLogic CVE-2020-2551：IIOP 命名服务 bind_any 反序列化链（read_any → ValueHandlerImpl.readValueData → ObjectStreamClass.readObject）与手工 JNDI 远程类加载利用](web-java-component-weblogic-cve-2020-2551-iiop-bind-any-deserialization.md) | verified | medium | 2026-12-13 |
| [Weblogic CVE-2020-2555 免 Java 多版本 POC 生成：按序列化 String 长度前缀替换命令字节，12.2.1.3.0 末尾补 0x70](web-java-component-weblogic-cve-2020-2555-serialized-file-byte-patch-multiversion.md) | verified | medium | 2026-12-14 |
| [WebLogic CVE-2020-2883 第二组 gadget：PriorityQueue+ExtractorComparator 驱动 ChainedExtractor/ReflectionExtractor 与 MultiExtractor 变体](web-java-component-weblogic-cve-2020-2883-reflection-multiextractor-chained-gadgets.md) | verified | high | 2026-11-20 |
| [WebLogic CVE-2021-2109：JndiBindingHandle 绕过 handle 类型校验，JNDIBindingAction 用 context.bindName 触发 JNDI lookup，可串 CVE-2020-14882 未授权 RCE](web-java-component-weblogic-cve-2021-2109-console-jndibindinghandle-jndi.md) | verified | high | 2026-11-18 |
| [WebLogic CVE-2021-2135：14756 补丁只查 ObjectInputStream，改用 BufferInput/fromBinary 经 SimpleBinaryEntry→XString.equals→ConditionalPutAll 绕过并复用 PartialResult 链](web-java-component-weblogic-cve-2021-2135-bufferinput-frombinary-simplebinaryentry-xstring.md) | verified | medium | 2026-11-17 |
| [WebLogic CVE-2021-2394 二次反序列化：AttributeHolder→TopNAggregator$PartialResult→FilterExtractor→MethodAttributeAccessor 反射调 JdbcRowSetImpl.connect 触发 JNDI](web-java-component-weblogic-cve-2021-2394-attributeholder-filterextractor-jndi.md) | verified | high | 2026-11-17 |
| [WebLogic CVE-2022-21350 反序列化 gadget：BadAttributeValueExpException 经 SessionData 调试属性解包触发 HomeHandleImpl JNDI 注入](web-java-component-weblogic-cve-2022-21350-sessiondata-badattributevalue-jndi.md) | verified | medium | 2026-11-16 |
| [WebLogic CVE-2023-21839 后反序列化 JNDI：ForeignOpaqueReference.remoteJNDIName 在 getReferent 分支直接 InitialContext.lookup](web-java-component-weblogic-cve-2023-21839-foreignopaquereference-after-deserialization-jndi.md) | verified | medium | 2026-11-14 |
| [WebLogic CVE-2023-21931 后反序列化 JNDI：T3/IIOP 绑定 LinkRef 后 lookup，WLNamingManager 用 linkAddrType 发起远程 JNDI 加载](web-java-component-weblogic-cve-2023-21931-linkref-after-deserialization-jndi.md) | verified | medium | 2026-11-14 |
| [WebLogic CVE-2024-21006 IIOP JNDI 注入：lookupSharable 续接上下文触发 MessageDestinationObjectFactory 本地工厂二次 lookup](web-java-component-weblogic-cve-2024-21006-iiop-lookupsharable-messagedestination-jndi.md) | verified | high | 2026-11-10 |
| [WebLogic CVE-2024-21181 T3/IIOP 反序列化：伪造 Reference 的 jvmId 触发 PartitionedMbsRefObjFactory.getObjectInstance 无过滤 readObject](web-java-component-weblogic-cve-2024-21181-iiop-partitionedmbsrefobjfactory-deser.md) | verified | high | 2026-11-08 |
| [WebLogic Filter 内存马通用注入：ChangeAwareClassLoader cachedClasses 预置类 + FilterManager.registerFilter，10/12 单包 hex 动态加载蚁剑/冰蝎/reGeorg](web-java-component-weblogic-filter-memshell-universal-cachedclasses-registerfilter.md) | verified | medium | 2026-11-16 |
| [WebLogic IIOP NAT 环境原始 GIOP 三步利用：LocationRequest 取 KeyAddr + ServiceContext 填公网 iiop 地址 + op=_non_existent 开通道后再 bind_any；LDAP URL 用 # 填充定长](web-java-component-weblogic-iiop-nat-raw-giop-key-nonexistent-channel.md) | verified | medium | 2026-12-14 |
| [WebLogic IIOP 反序列化回显变体：FileOutputStream gadget 将 ClusterMasterRemote 实现类写入服务器本地磁盘，URLClassLoader 本地加载并反射调用绑定方法，lookup 后方法返回值带回命令输出](web-java-component-weblogic-iiop-fileoutputstream-local-class-rebind-echo.md) | verified | medium | 2026-12-14 |
| [WebLogic IIOP 序列化利用遇 NAT 端口映射：LocateReply 返回容器内网 IP 时的手写 GIOP、Javassist 改 newSocket、源码改 rebind/locateIORForRequest 三种绕过](web-java-component-weblogic-iiop-nat-giop-javassist-src-bypass.md) | verified | high | 2026-11-20 |
| [WebLogic IIOP 黑名单只匹配本类名：父类被拉黑的 JtaTransactionManager 仍可反序列化并触发 JNDI 注入](web-java-component-weblogic-iiop-blacklist-classname-only-jtatransactionmanager-bypass.md) | verified | medium | 2026-12-14 |
| [WebLogic RCE 后写 JSP WebShell：用 login_WebLogic_branding.png 反查 consoleapp webapp 根目录，落 images 目录被 console 静态服务解析](web-java-component-weblogic-consoleapp-webapp-images-jsp-webshell.md) | verified | high | 2026-11-14 |
| [WebLogic RCE 后定位 Web 绝对路径并落 WebShell：AdminServer/tmp 下 _WL_internal（内置 bea_wls_internal、uddiexplorer、bea_wls9_async_response）与 _WL_user（用户应用）的 war 目录即 Web 根，find -name / for /r / config.xml 反查](web-java-component-weblogic-tmp-wl-internal-wl-user-webroot-drop.md) | verified | medium | 2026-12-22 |
| [WebLogic T3 PersistentContext readSubject 反序列化（CVE-2019-2890）：解密后 readObject 触发 JRMPClient，需域内 SerializedSystemIni 密钥加密载荷](web-java-component-weblogic-cve-2019-2890-persistentcontext-readsubject-jrmp-encrypted.md) | verified | high | 2026-12-14 |
| [WebLogic T3 反序列化基础利用（CVE-2015-4852）：握手后拼接 fe010000+aced0005 序列化流直接投递 ysoserial 链](web-java-component-weblogic-t3-deserialization-cve-2015-4852.md) | verified | high | 2026-11-13 |
| [WebLogic T3/IIOP 反序列化有回显 exp：加载恶意类并 rebind RemoteImpl(ClusterMasterRemote)，lookup 后调 getServerLocation 执行命令回显；T3 受黑名单约束，IIOP(CVE-2020-2551) 无黑名单](web-java-component-weblogic-t3-iiop-rebind-remoteimpl-getserverlocation-echo.md) | verified | medium | 2026-12-14 |
| [WebLogic UDDI Explorer SearchPublicRegistries SSRF 与 CRLF 注入（CVE-2014-4210）](web-java-component-weblogic-uddi-searchpublicregistries-ssrf-crlf.md) | verified | high | 2026-11-18 |
| [WebLogic WLS-WSAT XMLDecoder 非默认 bea_wls_internal 路径探测：ProcessBuilder /bin/bash 执行 find $DOMAIN_HOME 找 bea_wls_internal/*/war 并 echo 路径到各 war/a.txt，再经 /bea_wls_internal/a.txt 读回](web-java-component-weblogic-wls-wsat-processbuilder-find-war-path-a-txt.md) | verified | medium | 2026-12-21 |
| [WebLogic XMLDecoder 反序列化通用命令回显：当前线程 getCurrentWork 分流 10/12 版本取 ServletResponseImpl 写响应](web-java-component-weblogic-xmldecoder-universal-echo-servletresponse.md) | verified | medium | 2026-11-16 |
| [WebLogic XMLDecoder 回显 exp 构造期定位运行期类：不存在的 void method 从 NoSuchMethodException 读出 ExecuteThread，getDate 排除同名类，无 getter 字段只能反射](web-java-component-weblogic-xmldecoder-echo-runtime-class-probing.md) | verified | medium | 2026-12-16 |
| [WebLogic 域内 JDBC 连接密文解密：读 jdbc xml + SerializedSystemIni.dat 还原数据库口令](web-java-component-weblogic-jdbc-cipher-serializedsystemini-decrypt.md) | verified | high | 2026-11-08 |
| [WebLogic 控制台默认弱口令登录 → 部署页安装恶意 WAR → JSP WebShell 获取 root 权限（原文 Docker 环境）](web-java-component-weblogic-console-weak-password-war-deploy-shell.md) | verified | high | 2026-11-13 |
| [WebLogic 管理员口令 {AES} 密文在线解密：上传 JSP 调 SerializedSystemIni.getEncryptionService() + ClearOrEncryptedService.decrypt 还原 boot.properties 明文（离线需 SerializedSystemIni.dat + boot.properties）](web-java-component-weblogic-boot-properties-aes-incontainer-jsp-decrypt.md) | verified | high | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
