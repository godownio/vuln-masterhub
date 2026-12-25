---
id: web-java-rmi-jep290-normal-exported-object-arg-unfiltered
title: JEP 290 覆盖盲区：普通导出 RMI 对象的 UnicastServerRef.filter 为 null，方法参数反序列化不受内置过滤器保护
type: scenario
domain: web
path: web/java/rmi
technique: rmi-jep290-normal-exported-object-filter-null-arg-deser
tags:
- java
- rmi
- jep290
- deserialization
- filter-bypass
- server-side
- gadget
- rce
cve: []
severity: critical
confidence: high
affected_versions: JEP 290 已启用版本：JDK 9+，及回溯的 JDK 8u121/7u131/6u141+（未配置全局 jdk.serialFilter 时）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V886
  verified_at: '2026-11-17T03:17:23+08:00'
  notes: 已对照原文《漫谈 JEP 290》与 61 张本地截图逐张核对：图片 57/59-61 证实普通对象导出 Target.disp 的 UnicastServerRef.filter=null、skel=null，RegistryImpl 导出时传入 RegistryImpl::registryFilter、id=REGISTRY_ID(0)，与卡中原理一致；DGCImpl ID=2 与局部过滤说明与正文一致；PoC（Object 参数方法 + CC gadget 实参）与原文服务端/客户端代码描述一致，未本机复跑。affect_versions（JDK 9+、8u121/7u131/6u141 回溯）与原文明确表述一致，无需修改。限制：content.md 另有 66 处 xzfile.aliyuncs.com 外链图（含反制场景与服务端参数反序列化弹出计算器截图）因 bucket referer 防盗链返回 AccessDenied（img_remote 中 11 个文件均为 407 字节 XML 错误页），不可读，相关结论仅依据正文文字；本地图 57 已足以支撑本卡核心结论。dedup：与既有基础卡 remote-method-object-param-deserialization 判 related（本卡为 JEP 290 已启用环境下的覆盖盲区，dedup_review 理由成立），与 socket-factory JRMP bypass 卡为不同链；dup-scan.json 无涉及本卡 pair。skipped 的 RmiTaste 反制场景确与已 verify 的 jrmp-listener-fake-registry-scanner-counterattack 同场景。无 sources/source_url。
url: /docs/web/java/rmi/web-java-rmi-jep290-normal-exported-object-arg-unfiltered/
draft: false
kb_aliases:
- JEP290 RMI 绕过
- 普通导出对象 filter 为 null
- UnicastServerRef filter null
- RMI 方法参数 JEP290
- JEP290 只保护 RegistryImpl 和 DGCImpl
- 高版本 JDK RMI 参数反序列化
---

## 一句话结论

JEP 290 在 RMI 中只给 RegistryImpl（ObjID 0）和 DGCImpl（ObjID 2）内置了局部反序列化过滤器；业务代码通过 UnicastRemoteObject 导出的普通远程对象，其 Target 中 disp（UnicastServerRef）的 filter 为 null，处理请求时不会给 ConnectionInputStream 设置 serialFilter，因此即使运行在 JDK 9+/8u121+ 这类已带 JEP 290 的版本，只要没有显式配置全局 jdk.serialFilter，攻击者仍可把 gadget 作为方法实参发过去，在服务端参数 readObject 阶段执行命令。

## 原理

- JEP 290 的过滤点在 ObjectInputStream：构造函数把 serialFilter 赋值为 ObjectInputFilter.Config.getSerialFilter()（全局过滤器），readObject 解析类描述时调用 serialFilter.checkInput；serialFilter 为 null 时完全不做检查。
- 全局过滤器来自 JVM 属性 jdk.serialFilter 或 %JAVA_HOME%/conf/security/java.security 中的同名配置，Config 初始化时把它解析成 Global 对象放进静态字段 serialFilter；两处都没配置时全局过滤器就是 null（默认情况）。
- RMI 额外使用局部过滤器：导出对象时 UnicastServerRef 可以携带一个 ObjectInputFilter。RegistryImpl 导出时传入 RegistryImpl::registryFilter，DGCImpl 的 Target.disp 携带 DGCImpl::checkInput；服务端处理请求走 UnicastServerRef.oldDispatch → unmarshalCustomCallData，发现 filter 不为 null 就把它设置到 ConnectionInputStream.serialFilter 上，从而只保护这两个固定 ObjID 的内建入口。
- 普通对象导出路径不同：UnicastRemoteObject 的构造/exportObject 使用不带 filter 的 UnicastServerRef（filter=null，skel=null）。dispatch 时因为 skel 为 null 不会进入 oldDispatch，unmarshalCustomCallData 不会设置 serialFilter；随后 unmarshalValue 对每个实参调用 in.readObject 时，流上的 serialFilter 仍是构造函数从全局 Config 取到的值，默认 null，于是没有任何过滤。
- 本质：JEP 290 的 RMI 内置防护是「按端点预置的局部白名单」，只覆盖注册中心和 DGC 两个系统对象；业务导出对象必须依赖显式配置的全局 jdk.serialFilter（或在业务代码里自行 setObjectInputFilter）才会有防护，否则 JEP 290 对该入口形同虚设。

## 触发条件

- RMI 服务端接口存在参数为 Object 或宽泛可序列化类型的方法。
- 攻击者可达 RMI 监听端口，并能拿到远程对象引用（lookup、枚举工具或已知 Stub）。
- 服务端 classpath 存在可用 gadget（本文环境为 CommonsCollections）。
- JVM 未配置全局 jdk.serialFilter/java.security 过滤器（默认情况），业务代码也没有给该连接流设置局部过滤器。
- 服务端 JDK 即使已启用 JEP 290（8u121+/7u131+/6u141+/9+）也不影响本路径。

## 利用步骤

1. 枚举 RMI 注册中心与高端口，确认可 lookup 的远程对象及方法签名。
2. 寻找参数为 Object/Serializable/集合类型的远程方法。
3. 用 CommonsCollections 等 gadget 生成序列化 payload。
4. 客户端 lookup 得到远程对象并调用该方法，把 gadget 作为实参传入。
5. 服务端 UnicastServerRef 在 unmarshalValue 中 readObject 参数时触发 gadget，命令执行；客户端侧可能收到类型不匹配或调用异常，但命令已执行。

## PoC

服务端（远程接口参数声明为 Object，普通导出对象不带局部过滤器）：

```java
public interface Service extends Remote {
    Object evil(Object obj) throws RemoteException;
}
public class ServiceImpl extends UnicastRemoteObject implements Service {
    public ServiceImpl() throws RemoteException { super(); } // UnicastServerRef.filter == null
    public Object evil(Object obj) throws RemoteException { return obj; }
}
// main 中 LocateRegistry.createRegistry(9999) 后 bind("service", new ServiceImpl())
```

客户端（gadget 作为实参，反序列化发生在业务方法执行之前）：

```java
Service s = (Service) Naming.lookup("rmi://TARGET:9999/service");
s.evil(getPayload());   // getPayload() 返回 CommonsCollections 链对象
```

## 变体与关联

- [[web-java-rmi-remote-method-object-param-deserialization]]：同一个方法参数反序列化 sink 的基础卡；本卡补充的是 JEP 290 已启用（高版本 JDK）时为何仍成立——内置过滤器不覆盖普通导出对象。
- [[web-java-rmi-jep290-unicastremoteobject-rmiserver-socket-factory-jrmp-bypass]]：另一条 JEP 290 绕过思路（在 readObject 中触发 TCPTransport.listen 回连恶意 JRMPListener），与本卡的「参数反序列化无过滤器」互补。
- [[web-java-rmi-registry-bind-rebind-deserialization]]：注册中心 bind/rebind 分支的对应参数反序列化入口，那里由 RegistryImpl 的局部过滤器保护。
- 变体：同一机制适用于任何「自建 UnicastServerRef 未传 filter」的 RMI 组件；给业务对象仿照 RegistryImpl 传入自定义 filter，或统一配置全局白名单，可消除该盲区。

## 检测与防御

- 防御：显式配置全局 jdk.serialFilter 白名单（JVM 属性或 java.security），不要依赖 JEP 290 的 RMI 内建过滤器；对业务远程对象也应使用 ObjectInputFilter 局部过滤；接口避免 Object/宽泛可序列化参数。
- 移除 CommonsCollections 等不必要的 gadget 依赖；RMI 端口不对不可信网络暴露，网络层做 ACL。
- 检测：JRMP 流中出现 gadget 类名（AnnotationInvocationHandler、InvokerTransformer、TemplatesImpl 等）、服务端反序列化异常、计算器/命令进程创建；对已确认启用 JEP 290 的资产仍要监控 RMI 参数流，不能默认其免于反序列化攻击。
