---
id: defense-hardening-jdk-jep290-objectinputfilter-serialization-filter
title: JEP 290 序列化过滤（Java 反序列化加固）：ObjectInputFilter.checkInput 按 serialClass/arrayLength/depth/references/streamBytes 返回 ALLOWED/REJECTED/UNDECIDED，全局 jdk.serialFilter 用 maxdepth/maxrefs/maxbytes/maxarray 与类名通配（! 为拒绝），RMI Registry/DGC 有内置白名单并可用 registryFilter/dgcFilter 扩展
type: scenario
domain: defense
path: defense/hardening
technique: jdk-jep290-objectinputfilter-serialization-filter-config
tags:
- java
- jdk
- jep290
- deserialization
- hardening
- objectinputfilter
- serial-filter
- whitelist
- blacklist
- rmi
- defense
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1400
  verified_at: '2026-12-20T01:15:22+08:00'
  notes: 已对照原文与图1-图3核对：ObjectInputFilter/Status 三态、FilterInfo 五要素、VehicleFilter 示例、setObjectInputFilter 与 JDK 8 1.8.0_144 差异、jdk.serialFilter 上限与通配示例（含原文截断处已注明）、RMI Registry/DGC 内置白名单与 registryFilter/dgcFilter、resolveClass 示例（原文两分支均 throw 的笔误已在卡内标注）、时序图参与者与消息编号均一致；未实测配置。
url: /docs/defense/hardening/defense-hardening-jdk-jep290-objectinputfilter-serialization-filter/
draft: false
kb_aliases:
- JEP 290 序列化过滤
- ObjectInputFilter
- jdk.serialFilter
- serialization filtering JDK
- checkInput FilterInfo
- Status.ALLOWED REJECTED UNDECIDED
- ObjectInputFilter.Config.setObjectInputFilter
- RMI Registry DGC 内置过滤器
- sun.rmi.registry.registryFilter
- sun.rmi.transport.dgcFilter
- LookAheadObjectInputStream
- resolveClass 白名单 黑名单
---

## 一句话结论

Java 原生反序列化的官方缓解是 JEP 290 序列化过滤（JDK 9 集成、后回溯到更老 JDK）：核心是 `ObjectInputFilter` 接口的 `checkInput(FilterInfo)` 回调，按 `serialClass()`、`arrayLength()`、`depth()`、`references()`、`streamBytes()` 判定并返回 `Status.ALLOWED / REJECTED / UNDECIDED`，自定义 filter 可用 JDK 9 新增的 `ObjectInputStream.setObjectInputFilter` 逐流设置（原文称 JDK 8 的 1.8.0_144 似乎只能用 `ObjectInputFilter.Config.setObjectInputFilter`）；也可配全局 `jdk.serialFilter`（系统属性或 `java.security`），用 `maxdepth/maxrefs/maxbytes/maxarray` 上限与类名通配/`!` 拒绝规则实现白/黑名单；JDK 9 还为 RMI Registry 与 DGC 内置了白名单过滤器，可用 `sun.rmi.registry.registryFilter` / `sun.rmi.transport.dgcFilter` 扩展。更早的通用做法是写 ObjectInputStream 子类重写 `resolveClass()` 做类名黑/白名单（原文推荐白名单）。

## 原理

- **反序列化在哪一步决定加载哪个类**：`ObjectInputStream` 把对象流数据初始化为对象，过程中将字节流与 JVM 类路径中可用的类进行匹配。原文时序图（img/02）给出的调用顺序：`:Application` 1 initialize → 2 initialized → 5 inputStream → `:ObjectInputStream.readObject` → 6 readClassDesc、7 classDesc → 3 InputStream、4 stream → `resolveClass` → 8 loadLocalClass（向 `:Serializable Class`）→ 9 classInstance。`readObject()` 在把二进制数据转成对象结构时寻找序列化流中与对象类型相关的魔术字节（enum、array、String 等已定义类型；无法解析则按一般类型 `TC_OBJECT` 等处理），最终流中携带的对象从 JVM 类路径恢复，找不到类就报错。
- **为什么会被利用**：攻击者提供一个字节流，使其被构造成 JVM 类路径中存在的特殊类（gadget），即可形成已知利用链造成远程命令执行（原文以 ysoserial 为生成 payload 的参考，攻击细节不在该文范围；img/03 示意恶意字节经 stream source 进入 JAVA VM 落到 Gadget class）。既然风险来自「流里指定的类被加载并参与 readObject 调用」，缓解的落点就是在**类解析/对象图解析阶段**拒绝不安全的类或流形状。
- **前 JEP 290 的通用做法：LookAheadObjectInputStream（重写 resolveClass）**：写一个 `ObjectInputStream` 的子类，重写 `resolveClass(ObjectStreamClass desc)`，用 `desc.getName()` 验证类能否被加载。两种实现：白名单只让可接受的类被反序列化解析、其余阻止；黑名单收集已知有问题的类并全部阻止。原文认为白名单是更好的缓解（能有效识别安全输入，属于安全实践的一部分），黑名单则容易越列越长且覆盖不全、会被绕过。⚠ 原文代码片段把 `isBlacklisted(name)` 与 `isWhitelisted(name)` 两个分支都写成 throw `SecurityException`，与文字描述的白名单语义不符（疑似译文/原文笔误）；照文字理解应为「命中黑名单，或（白名单模式下）不在白名单」才拒绝。
- **JEP 290 的 ObjectInputFilter 接口**：接口提供在反序列化过程中验证输入数据的能力。`checkInput(FilterInfo filterInfo)` 返回 `ObjectInputFilter.Status`：`ALLOWED`、`REJECTED`、`UNDECIDED`。黑名单模式：遇到特定类返回 `REJECTED`，返回 `UNDECIDED` 即允许继续反序列化；白名单模式：返回 `ALLOWED` 表示匹配到白名单里的类。过滤器还能读取 FilterInfo 的细粒度信息：`arrayLength()`（类数组中数组的长度）、`depth()`（每个内置对象的深度）、`references()`（当前对象的引用数量）、`streamBytes()`（当前二进制流占用的空间大小）、`serialClass()`（正在反序列化的类）。每次匹配都会返回相应状态。
- **自定义 filter（custom filter）**：当应用的反序列化场景与普通场景不同时最合适——实现 `ObjectInputFilter` 接口并重写 `checkInput`。原文示例 `VehicleFilter`：先用 `arrayLength()/references()/depth()/streamBytes()` 与预设值比较，越界即 `REJECTED`；`serialClass() == null` 返回 `UNDECIDED`；`serialClass() == Vehicle.class` 返回 `ALLOWED`，其余任何类 `REJECTED`——即「流形状精确受限 + 只放行白名单类」。JDK 9 还在 `ObjectInputStream` 类中新增 `getObjectInputFilter()` / `setObjectInputFilter(ObjectInputFilter filter)`，用于 set/get 当前流的过滤器；原文另称与 JDK 9 相反，JDK 8 的最新版本（1.8.0_144）似乎只允许用 `ObjectInputFilter.Config.setObjectInputFilter` 来设置过滤器。
- **Process-wide（全局）过滤器**：通过 `jdk.serialFilter` 配置，可作系统属性或安全属性（`$JAVA_HOME/jre/lib/security/java.security`，文中示例路径 `jdk1.8.0_144/jre/lib/security/java.security`）；系统属性若被定义就生效，否则从安全属性读取。`jdk.serialFilter` 的值作为过滤规则，逗号/空格分隔，类名规则匹配 `Class.getName()` 返回的类名与包名，接受 `*`、`**`、`.`、`/` 通配。上限类规则：`maxdepth=value`（对象图最大深度）、`maxrefs=value`（最大内部引用数）、`maxbytes=value`（输入流最大字节数）、`maxarray=value`（允许的最大数组长度）。原文示例：`jdk.serialFilter=org.example.Vehicle;!*`（匹配具体类、其余拒绝）、`org.example.**;!*`（匹配该包及所有子包全部类、其余拒绝）、`org.example.*;!*`（匹配该包全部类、其余拒绝）、`jdk.serialFilter=*;`（前缀通配示例，原文此处被截断）。
- **内置过滤器（JDK 9，RMI / DGC）**：JDK 9 为 RMI 与 Distributed Garbage Collection（DGC）引入内置过滤器，RMI Registry 与 DGC 的内置过滤器是白名单形式，包含服务器能够执行的类。`RMIRegistryImpl` 白名单：`java.lang.Number`、`java.rmi.Remote`、`java.lang.reflect.Proxy`、`sun.rmi.server.UnicastRef`、`sun.rmi.server.RMIClientSocketFactory`、`sun.rmi.server.RMIServerSocketFactory`、`java.rmi.activation.ActivationID`、`java.rmi.server.UID`；`DGCImpl` 白名单：`java.rmi.server.ObjID`、`java.rmi.server.UID`、`java.rmi.dgc.VMID`、`java.rmi.dgc.Lease`。除这些类外，用户可用 `sun.rmi.registry.registryFilter` 与 `sun.rmi.transport.dgcFilter` 追加自己的过滤器（系统和安全属性配置方式同上）。
- **边界与定位**：原文结语强调 Java 反序列化本身不是漏洞，对不信任数据使用序列化框架反序列化才是问题所在（糟糕的程序设计引入）；JEP 290 之前的反序列化框架根本不会验证对象合法性，新过滤机制让开发人员结合应用场景配置过滤器，以缓解不可信输入的反序列化问题。

## 触发条件

- 目标 Java 应用存在对不可信数据的原生 Java 序列化反序列化（`ObjectInputStream.readObject`，以及 RMI/JMX 等使用 Java 序列化的协议与框架），需要用 JDK 自带机制加固；
- 运行环境为已集成 JEP 290 的 JDK（原文：集成在 JDK 9，且该特性已移植到更老的 JDK；原文举例 JDK 8 1.8.0_144 只能用 `ObjectInputFilter.Config.setObjectInputFilter` 设置过滤器）；
- 能在应用代码里为具体流实现并设置自定义 filter，或能配置 JVM 系统属性 / 修改 `java.security` 的 `jdk.serialFilter`（process-wide），或使用 RMI 并依赖/追加内置过滤器；
- 若只能跑在更老、无 JEP 290 的版本，则退回 LookAheadObjectInputStream 重写 `resolveClass` 的白名单方案（或其它第三方过滤器）。

## 利用步骤

（本节为加固配置步骤，按原文的三种配置方式给出。）

1. 选方式：要按数据流精调 → 自定义 filter（实现 `ObjectInputFilter`）；要全 JVM 生效 → 全局 `jdk.serialFilter`；用 RMI → 可直接依赖内置白名单，并按需用 `registryFilter`/`dgcFilter` 追加。
2. 自定义 filter：实现 `checkInput(FilterInfo)`——先对 `arrayLength()/depth()/references()/streamBytes()` 做上限/精确值判断，越界返回 `Status.REJECTED`；`serialClass() == null` 返回 `Status.UNDECIDED`；只对白名单类返回 `Status.ALLOWED`，其余 `Status.REJECTED`。JDK 9 起用 `ObjectInputStream.setObjectInputFilter(filter)` 绑到该流（`getObjectInputFilter()` 可回读）。
3. JDK 8（原文：1.8.0_144）似乎只能用 `ObjectInputFilter.Config.setObjectInputFilter` 设置过滤器。
4. 全局过滤器：设置系统属性 `-Djdk.serialFilter=...`，或在 `$JAVA_HOME/jre/lib/security/java.security` 写 `jdk.serialFilter=...`；用 `maxdepth/maxrefs/maxbytes/maxarray` 限定对象图深度、引用数、字节数与数组长度；用类名/包名通配写白名单并以 `!*` 拒绝其余（如 `org.example.**;!*`）。
5. RMI：依赖 Registry/DGC 内置白名单；需要追加时在系统/安全属性里配 `sun.rmi.registry.registryFilter` 与 `sun.rmi.transport.dgcFilter`。
6. 无 JEP 290 的旧环境：写 `LookAheadObjectInputStream extends ObjectInputStream`，重写 `resolveClass(ObjectStreamClass desc)`，按 `desc.getName()` 做白名单（推荐）或黑名单，不允许的类抛 `SecurityException`。

## PoC

```java
// 自定义 ObjectInputFilter 示例（原文 VehicleFilter）：限流形状 + 只放行 Vehicle 类
static class VehicleFilter implements ObjectInputFilter {
        final Class<?> clazz = Vehicle.class;
        final long arrayLength = -1L;
        final long totalObjectRefs = 1L;
        final long depth = 1l;
        final long streamBytes = 95L;

        public Status checkInput(FilterInfo filterInfo) {
            if (filterInfo.arrayLength() < this.arrayLength || filterInfo.arrayLength() > this.arrayLength
                    || filterInfo.references() < this.totalObjectRefs || filterInfo.references() > this.totalObjectRefs
                    || filterInfo.depth() < this.depth || filterInfo.depth() > this.depth || filterInfo.streamBytes() < this.streamBytes
                    || filterInfo.streamBytes() > this.streamBytes) {
                return Status.REJECTED;
            }

            if (filterInfo.serialClass() == null) {
                return Status.UNDECIDED;
            }

            if (filterInfo.serialClass() != null && filterInfo.serialClass() == this.clazz) {
                return Status.ALLOWED;
            } else {
                return Status.REJECTED;
            }
        }
    }
```

```java
// JDK 9 在 ObjectInputStream 中新增的 set/get 过滤器方法（原文节选）
public class ObjectInputStream
    extends InputStream implements ObjectInput, ObjectStreamConstants {

    private ObjectInputFilter serialFilter;
    ...
    public final ObjectInputFilter getObjectInputFilter() {
        return serialFilter;
    }

    public final void setObjectInputFilter(ObjectInputFilter filter) {
        ...
        this.serialFilter = filter;
    }
    ...
}
```

```text
# 全局过滤器 jdk.serialFilter 的上限语法（原文）
maxdepth=value // the maximum depth of a graph
maxrefs=value  // the maximum number of the internal references
maxbytes=value // the maximum number of bytes in the input stream
maxarray=value // the maximum array size allowed

# 类名/包名通配示例（原文；第三条之后的 "*;..." 示例在原文被截断，补全规则为 `前缀*;...`）
jdk.serialFilter=org.example.Vehicle;!*
jdk.serialFilter=org.example.**;!*
jdk.serialFilter=org.example.*;!*
```

```java
// 旧式 LookAheadObjectInputStream：重写 resolveClass（原文片段两个分支都 throw，
// 疑似笔误；按文字语义应为：命中黑名单、或白名单模式下不在白名单时拒绝）
protected Class<?> resolveClass(ObjectStreamClass desc)
        throws IOException, ClassNotFoundException {
    String name = desc.getName();

    if (isBlacklisted(name)) {
        throw new SecurityException("Deserialization is blocked for security reasons");
    }

    if (isWhitelisted(name)) {
        throw new SecurityException("Deserialization is blocked for security reasons");
    }

    return super.resolveClass(desc);
}
```

```text
# RMI Registry / DGC 内置白名单（JDK 9，原文列出）
RMIRegistryImpl: java.lang.Number, java.rmi.Remote, java.lang.reflect.Proxy,
  sun.rmi.server.UnicastRef, sun.rmi.server.RMIClientSocketFactory,
  sun.rmi.server.RMIServerSocketFactory, java.rmi.activation.ActivationID, java.rmi.server.UID
DGCImpl: java.rmi.server.ObjID, java.rmi.server.UID, java.rmi.dgc.VMID, java.rmi.dgc.Lease
# 追加扩展属性：sun.rmi.registry.registryFilter / sun.rmi.transport.dgcFilter
```

## 变体与关联

- 攻击方视角（过滤器盲区/绕过，均为既有卡）：[[web-java-rmi-jep290-normal-exported-object-arg-unfiltered]]（JEP 290 只给 RegistryImpl 与 DGCImpl 内置过滤器，普通导出 RMI 对象的 UnicastServerRef.filter 为 null，方法参数反序列化不受保护——因此必须配全局 `jdk.serialFilter` 或在业务里自行 `setObjectInputFilter`）；[[web-java-rmi-jep290-bind-unicastref-dgc-jrmp-listener-bypass]]、[[web-java-rmi-jep290-unicastremoteobject-rmiserver-socket-factory-jrmp-bypass]]（JEP 290 Registry/RMI 绕过链）；[[web-java-deserialization-jdk-signedobject-nested-stream-filter-bypass]]（SignedObject 嵌套流绕过过滤器）、[[web-java-deserialization-filter-rootchecked-first-class-bypass]]（rootChecked 短路）、[[web-java-deser-objectinputstream-overlong-utf8-blacklist-bypass]]、[[web-java-deser-resolveproxyclass-blacklist-hutool-mapproxy]]、[[web-java-deser-serialkiller-blacklist-cc7-invoker-rmiconnector-secondary]] 等。
- 同类加固：[[defense-hardening-java-rasp-sink-hookpoints-limits]]（RASP 在 ObjectInputStream.resolveClass 等 sink 做 hook 的应用层代理，是另一条路）；[[defense-hardening-fastjson-autotype-three-layer-jndi-trustcodebase-whitelist]]（fastjson 反序列化白名单加固）。
- 基础机制对照：ObjectInputStream.readObject → readClassDesc → resolveClass → loadLocalClass（img/02 时序图）；`TC_OBJECT` 等流常量；攻击侧常用 ysoserial 生成 payload（原文提及）。
- 对配置者的提醒：黑名单会被绕过（原文认为白名单更好）；RMI 内置白名单只覆盖 Registry/DGC 两处；`max*` 上限主要限流形状/规模，不能替代类白名单。

## 检测与防御

- 落地自查：用测试流确认被拒类在 `checkInput` 处返回 `REJECTED`/抛异常；JDK 9+ 可 `getObjectInputFilter()` 回读当前流过滤器；核对 `jdk.serialFilter` 通配是否精确到类（`!*` 兜底）。
- 配置审计点（可用于资产盘点/合规检查）：JVM 启动参数或 `$JAVA_HOME/jre/lib/security/java.security` 中的 `jdk.serialFilter`、`sun.rmi.registry.registryFilter`、`sun.rmi.transport.dgcFilter`；应用代码中的 `ObjectInputStream.setObjectInputFilter`、`ObjectInputFilter.checkInput` 实现、重写 `resolveClass` 的 LookAheadObjectInputStream。
- 限制：过滤器只管走 ObjectInputStream 的原生 Java 序列化；原文未讨论其他序列化库；过滤器本身若写成黑名单/规则不严仍会被绕过（见上列绕过卡），白名单 + 适当上限是推荐组合；JEP 290 之前的框架不会校验对象合法性。
- 其它：升级 JDK 以获得 JEP 290；对不可信数据尽量改用 JSON 等非原生序列化格式；应用进程最小权限以降低被绕过后的影响。
