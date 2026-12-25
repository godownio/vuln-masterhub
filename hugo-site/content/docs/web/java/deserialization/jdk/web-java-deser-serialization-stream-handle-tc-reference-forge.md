---
id: web-java-deser-serialization-stream-handle-tc-reference-forge
title: Java 序列化流手工构造与 TC_REFERENCE 句柄重定向（以 JRE8u20 链为例）
type: scenario
domain: web
path: web/java/deserialization/jdk
technique: serialization-stream-tc-reference-handle-forge
tags:
- java
- deserialization
- serialization-stream
- tc-reference
- handle
- serializationdumper
- jre8u20
- gadget
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V912
  verified_at: '2026-11-17T16:30:30+08:00'
  notes: 已对照原文与 6 张图核对（SerializationDumper 输出/句柄对照、7u21 与 8u20 关系图、IDEA 调试断点）：TC_* token 结构、baseWireHandle 句柄表、Proxy 伪造 fake 字段夹带 BeanContextSupport、pwntester map 值 TC_REFERENCE 重定向 patch(1→4/0x0a→0x0d/2→9) 均与原文一致；与既有 8u20 卡（web-java-deserialization-jdk-8u20-beancontextsupport-native-chain）为同一链但本卡仅保留字节级流构造/句柄管理技术并已交叉引用，dedup 工具判 new，独立成卡成立。affected_versions「JDK 8u20」为原文对该链的命名/示例环境（原文未给受影响区间，且提及 CVE-2021-2211 基于 JDK8u21），按依赖/环境版本非受影响区间规则已 --clear；未实测复现。dup-scan 无涉及本篇 pair。
url: /docs/web/java/deserialization/jdk/web-java-deser-serialization-stream-handle-tc-reference-forge/
draft: false
kb_aliases:
- 序列化流结构
- TC_REFERENCE 重定向
- baseWireHandle
- SerializationDumper
- 手工构造序列化数据
- pwntester ExploitGenerator
---

## 一句话结论

Java 原生序列化流是由 `TC_*` 标签与句柄表组成的二进制结构，同一对象第二次出现时只写 `TC_REFERENCE(0x71)+4 字节句柄`；掌握该结构即可手工拼出或直接改写字节来构造 gadget 流——以 JRE8u20 链为例，把 map 值先序列化为指向 key 的 `TC_REFERENCE`，再在生成后将该引用的句柄字节重定向到已序列化的 `TemplatesImpl`，并在 `Proxy` 类描述中伪造一个 `BeanContextSupport` 类型字段夹带异常吞咽包裹类，即可在不产生复杂重复引用的前提下完成 RCE 载荷构造。

## 原理

- **流的基本结构**：序列化流以 `STREAM_MAGIC(0xaced)`、`STREAM_VERSION(0x0005)` 开头；对象用 `TC_OBJECT(0x73)`，类描述用 `TC_CLASSDESC(0x72)`，字符串用 `TC_STRING(0x74)`，引用用 `TC_REFERENCE(0x71)`，块数据区用 `TC_BLOCKDATA(0x77)` / `TC_ENDBLOCKDATA(0x78)`，空值用 `TC_NULL(0x70)`，动态代理类描述用 `TC_PROXYCLASSDESC(0x7d)`。
- **句柄表**：反序列化时每个新对象、类描述（`ObjectStreamClass`）、字符串/数组都按出现顺序分配一个句柄，首句柄为 `baseWireHandle=0x7e0000`，之后递增；流中再次引用同一对象不再写完整数据，只写 `TC_REFERENCE` + 该句柄。因此"同一对象写两次"的流里第二次出现只是 4 字节引用。手工构造时必须先按 token 顺序推算每个对象的句柄编号。
- **readFields 可被伪造字段驱动**：`defaultReadObject`/`readFields` 会按类描述中声明的字段逐个从流中取值。`HashSet` 自身没有字段，但给它（或它的成员 Proxy）的类描述里塞一个**实际不存在的字段**（如 `fake`），流读取时依然会去反序列化该字段位置的数据——这是把任意包裹类（如 `BeanContextSupport`）插进流中任意位置、并让它先于目标成员被还原的手段。
- **JRE8u20 链中的两次包裹**：JDK7u21 补丁让 `AnnotationInvocationHandler.readObject` 在 `defaultReadObject()` 之后校验 `type` 必须为注解类型，否则抛 `InvalidObjectException`；但对象此时已被还原并登记句柄。JRE8u20 链用 `BeanContextSupport.readChildren()` 中 `try { ois.readObject(); } catch (IOException/ClassNotFoundException) { continue; }` 吞掉该异常，再把后续 `Proxy.h` 字段写成指向该 `AnnotationInvocationHandler` 的 `TC_REFERENCE`，绕过第二次校验。`BeanContextSupport` 实例的 `serializable` 反射设为 1 才会进入 `readChildren`。
- **pwntester 构造技巧（TC_REFERENCE 重定向）**：若直接把 `memberValues` 写成 `{"f5a5a608": templates}`，`templates` 已在 `HashSet` 中完整序列化过，流中会再产生多处 `TC_REFERENCE`，手工构造时极易错位。作者改为先写 `map.put("f5a5a608", "f5a5a608")`——值被序列化成指向 key 字符串的 `TC_REFERENCE`；生成流后再扫描 `0x71 0x00 0x7e 0x00` 后的句柄字节，按映射表把该引用改成指向先前已序列化的 `templates` 对象（如 1→4、0x0a→0x0d、2→9，取决于目标流布局）。这样只需少量字节修改即可复用已有对象，避免重排整个流。
- **流对齐约束**：手改字节时不能随意插入数据，否则后续所有句柄编号与块长度都会位移；要么从头按规则完整构造（文中给出的 `Object[] ser` token 序列即此思路），要么只做等长替换/删除未被读取的字节。QAX 的 SerialWriter 用面向对象方式生成流，免去手算 reference。
- **最终触发段**：`HashSet.readObject` 在 `put` 时比较键，代理与 `templates` 哈希相同（`"f5a5a608".hashCode()==0`），调用 `proxy.equals(templates)` → `AnnotationInvocationHandler.equalsImpl` 反射调用 `TemplatesImpl.newTransformer()` → `defineClass` 执行恶意字节码。

## 触发条件

- 目标可接受攻击者可控的 Java 原生序列化流（JDK 8u20 前后、`AnnotationInvocationHandler` 存在类型校验但未加 `validateAnnotationMethods` 加固的版本）。
- 攻击方具备序列化流的逐字节构造/修改能力（离线完成，无需目标端配合）。
- 典型需要该技术的场景：WebLogic CVE-2021-2211（基于 JDK 8u21）、OFBiz CVE-2021-30128 等必须改写序列化数据才能构造 PoC 的漏洞。
- 目标 classpath 有内部 Xalan `TemplatesImpl`（JDK 自带）。

## 利用步骤

1. 用 SerializationDumper 解析一个基准对象流，记录每种对象/类描述/字符串的 `newHandle` 与每次 `TC_REFERENCE` 的指向。
2. 构造目标对象图：`LinkedHashSet` 依次放入 `BeanContextSupport`（包裹 `AnnotationInvocationHandler`，`serializable=1`，`children={ih:null}`）、`TemplatesImpl`、`Templates` 动态代理（`h` 指向同一个 `ih`）。
3. 把 `ih.memberValues` 设为 `{"f5a5a608":"f5a5a608"}`，使值在流中只写一个 `TC_REFERENCE`。
4. 序列化得到原始字节；从头按 token 顺序构造流时直接手工写 token 数组，或按 SerializationDumper 输出核对 handle。
5. 字节修补：把 `memberValues` 值处 `TC_REFERENCE` 的句柄指向已序列化的 `TemplatesImpl`；按需把 `AnnotationInvocationHandler` 类描述 flags 补 `SC_WRITE_METHOD(0x01)`、删除未读的 `TC_NULL`，保证 `BeanContextSupport.deserialize` 的 `readInt` 与后续块对齐。
6. 反序列化触发 `equalsImpl → newTransformer()` 执行字节码。

## PoC

引用重定向修补函数（对原始流做等长改字节）：

```java
public static byte[] patch(byte[] bytes) {
    for (int i = 0; i < bytes.length; i++) {
        if (bytes[i] == 0x71 && bytes[i + 1] == 0x00
                && bytes[i + 2] == 0x7e && bytes[i + 3] == 0x00) {
            i += 4; // 跳过 TC_REFERENCE + handle 前缀
            if (bytes[i] == 1) bytes[i] = 4;      // 指向 templates
            if (bytes[i] == 0x0a) bytes[i] = 0x0d; // templates
            if (bytes[i] == 2) bytes[i] = 9;
        }
    }
    return bytes;
}
```

```text
# 流骨架（token 级，句柄按出现顺序分配）：
# STREAM_MAGIC/VERSION
# TC_OBJECT TC_CLASSDESC java.util.LinkedHashSet
#   TC_CLASSDESC java.util.HashSet (SC_SERIALIZABLE|SC_WRITE_METHOD, fieldCount=0)
#   TC_NULL (无父类)
#   TC_BLOCKDATA ... capacity/size/fillRatio
#   元素1: TemplatesImpl 完整对象
#   元素2: TC_OBJECT TC_PROXYCLASSDESC(Templates 接口) Proxy
#     Proxy 类描述: 伪造字段 fake(Ljava/beans/beancontext/BeanContextSupport;)
#                   + 真实字段 h(Ljava/lang/reflect/InvocationHandler;)
#     字段值 fake: TC_OBJECT BeanContextSupport（serializable=1, readChildren 内读入 ih 并吞异常）
#     字段值 h:    TC_REFERENCE -> 已还原的 AnnotationInvocationHandler
#   ... 最终 HashSet.put 触发 proxy.equals(templates)
```

说明：句中句柄编号依赖具体 JDK 与前置 token 数量，`patch()` 中的映射（1→4 等）是原文针对其自造流的取值，实际使用需先用 SerializationDumper/zkar 打印句柄对照表再计算；文章同时给出了从零构造的完整 token 数组与基于 SerialWriter 的面向对象生成方案。

## 变体与关联

- 与 [[web-java-deserialization-jdk-8u20-beancontextsupport-native-chain]] 是同一 JRE8u20 利用链：该卡给出基于 ysoserial 辅助类（Gadgets/Reflections/Serializer）的构建方式与两处必要修补（补 `SC_WRITE_METHOD`、删未读 `TC_NULL`）；本卡给出 pwntester 版手工流构造 + `TC_REFERENCE` 重定向 + Proxy 伪造字段夹带包裹类的变体，重点在序列化流字节层构造与句柄管理。
- 与 [[web-java-deser-jdk7u21-linkedhashset-annotationinvocationhandler-templatesimpl]]：JRE8u20 链正是对 JDK7u21 补丁的绕过。
- 序列化流改写技术同样用于 WebLogic CVE-2021-2211、OFBiz CVE-2021-30128 等"必须先改序列化字节才能利用"的漏洞 PoC 构造。
- 同一对象复用（TC_REFERENCE）也是 SignedObject 嵌套流、二次反序列化等绕过滤器技巧的底层基础。

## 检测与防御

- 反序列化入口启用 JEP 290 `ObjectInputFilter` 与类白名单，拒绝 `BeanContextSupport`、`AnnotationInvocationHandler`、`TemplatesImpl`、动态代理等组合；纯白名单策略优于类黑名单。
- 监控序列化流异常字节特征：类描述中出现未声明的伪造字段、`TC_REFERENCE` 指向与声明类型不符的对象、`SC_WRITE_METHOD` 标志与类实现不符、`BeanContextSupport.serializable>0`。
- 升级 JDK 至加入 `validateAnnotationMethods` 的版本，使 `Templates` 接口方法无法通过校验；JDK 17+ 模块封装进一步阻断内部 Xalan。
- 禁止对外接口直接接收原生 Java 序列化数据，改用 JSON 等受限格式；RASP 对 `defineClass`/`newTransformer` 调用告警。
