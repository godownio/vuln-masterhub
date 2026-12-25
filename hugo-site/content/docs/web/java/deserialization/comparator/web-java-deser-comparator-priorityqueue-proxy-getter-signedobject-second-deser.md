---
id: web-java-deser-comparator-priorityqueue-proxy-getter-signedobject-second-deser
title: 包白名单反序列化绕过：任意 getter 动态代理作 PriorityQueue 比较器，compare 触发 SignedObject.getObject 二次反序列化
type: scenario
domain: web
path: web/java/deserialization/comparator
technique: priorityqueue-proxy-arbitrary-getter-signedobject-second-deser
tags:
- java
- deserialization
- signedobject
- nested-deserialization
- whitelist-bypass
- priorityqueue
- comparator
- dynamic-proxy
- invocationhandler
- templatesimpl
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1020
  verified_at: '2026-12-10T02:52:38+08:00'
  notes: 复核修正通过：原理/内层链/触发条件三处已与原文一致——外层SafeObjectInputStream白名单只作用于外层resolveClass，SignedObject.getObject()内新建普通ObjectInputStream，内层payload不受白名单限制，可用Jackson(com.fasterxml.*)/TemplatesImpl(com.sun.*)/Spring(org.springframework.*)等白名单外gadget（前提classpath有依赖）；外层PriorityQueue+FieldGetterHandler触发链、DSA密钥构造SignedObject、fieldName=Object等与原文PoC一致；无sources/URL；未实测PoC
url: /docs/web/java/deserialization/comparator/web-java-deser-comparator-priorityqueue-proxy-getter-signedobject-second-deser/
draft: false
kb_aliases:
- FieldGetterHandler 利用
- SignedObject 二次反序列化
- PriorityQueue comparator 触发 getter
- Java 包白名单绕过
- resolveClass 白名单绕过
- 动态代理任意 getter
---

## 一句话结论

当目标用自定义 `ObjectInputStream.resolveClass()` 只放行业务包与 `java.*` 类时，可反序列化 JDK 自带的 `java.security.SignedObject`，其 `getObject()` 内部会无过滤器地二次反序列化 `content` 字节；若应用 classpath 上存在“对第一个参数调用任意 getter”的 `InvocationHandler`，把其动态代理设为 `PriorityQueue` 的 `comparator`、队列元素放 `[SignedObject, 任意对象]`，`readObject` 时的 `compare(x, e)` 就会调用代理，代理再对 `SignedObject` 调用 `getObject()`，从而绕过包白名单执行内层 gadget（TemplatesImpl/Jackson 链）RCE。

## 原理

- **外层限制**：应用重写 `SafeObjectInputStream.resolveClass()`：类名必须以 `com.ctf.` 或 `java.` 开头（或为 `[B`）才放行，否则抛 `InvalidClassException`。常规 CommonsCollections 等 gadget 类都被拦截。
- **白名单内的嵌套反序列化载体**：`java.security.SignedObject` 属于 `java.` 包，被放行；其构造器把任意 `Serializable` 对象序列化进 `content` 字段，`getObject()` 内部执行 `new ObjectInputStream(new ByteArrayInputStream(content)).readObject()`，没有设置任何过滤器（JEP 290 过滤器不传播到嵌套流）。外层白名单只作用于外层流的 `resolveClass`；`getObject()` 内部新建的是普通 `ObjectInputStream`，内层类名不再经过该白名单，因此可直接使用白名单外的常规 gadget（如 Jackson 的 `com.fasterxml.*`、TemplatesImpl 的 `com.sun.*`、Spring 的 `org.springframework.*`）完成二次反序列化。
- **触发 getter 的问题**：`SignedObject.readObject()` 不会自动调用 `getObject()`，需要外部触发一次“无参 getter”。本题业务类 `FieldGetterHandler implements InvocationHandler, Serializable` 的 `invoke()` 取 `args[0]` 作为主体，按 `fieldName` 反射调用其 `getXxx()`（`getterMethod.invoke(myObject)`）——等于一个任意 getter 调用器。
- **触发链**：`PriorityQueue.readObject()` 恢复元素后调用 `siftUpUsingComparator()`，内部执行 `comparator.compare(x, (E) e)`。把 `comparator` 设为 `FieldGetterHandler` 的动态代理、`x` 设为 `SignedObject`、`e` 设为任意对象，则代理 `invoke` 的第一个参数就是 `SignedObject`，`fieldName=Object` 时调用 `SignedObject.getObject()`，内层恶意字节被反序列化。
- **为什么不用 HashMap**：`HashMap.readObject` 的 `putVal(hash(key), ...)` 会先对 key 调用 `hashCode()`；代理收到 `hashCode()` 时没有参数，`args[0]` 为空指针异常，流程中断。`PriorityQueue.compare` 天然带两个参数，第一个正好作为 getter 主体，是更稳定的触发点。
- **内层链**：内层 payload 由 `getObject()` 内的普通 `ObjectInputStream` 反序列化，不受外层白名单限制，可用 Jackson `ArrayNode`+`BadAttributeValueExpException`+`TemplatesImpl`（`com.fasterxml.*`/`com.sun.*`），或 Spring `AdvisedSupport`/`JdkDynamicAopProxy`（`org.springframework.*`）代理 `Templates` 触发 `newTransformer()`，最终加载恶意字节码（`AbstractTranslet` 子类，静态/构造代码块 `Runtime.exec`）执行命令。

## 触发条件

- 应用对不可信输入调用 `ObjectInputStream.readObject()`，且用 `resolveClass()`/类似机制实施“包名前缀”白名单（只放行业务包与 `java.` 等）。
- classpath 中存在可序列化、且能对第一个参数调用任意 getter 的 `InvocationHandler`（本题为 `FieldGetterHandler`），或其它能触发 `SignedObject.getObject()` 的 Comparator/BeanComparator/POJONode 等 gadget。
- 内层 payload 由普通 `ObjectInputStream` 读取，可用白名单外的常规 gadget（Jackson/TemplatesImpl/Spring 等），前提是 classpath 存在对应依赖。
- 外层数据还需能通过应用前置校验（本题还有 AES 加密，见关联卡）。

## 利用步骤

1. 构造内层恶意对象：`TemplatesImpl` 设置 `_bytecodes` 为恶意 translet 字节码、`_tfactory` 为 `TransformerFactoryImpl`；再用 Jackson `ArrayNode.addPOJO` + `BadAttributeValueExpException`（反射设置 `val`）包装（或按业务包中 Spring 代理方式构造）。
2. 用攻击者控制的 DSA 密钥对构造 `SignedObject(inner, privateKey, Signature.getInstance("DSA"))`，内层对象被序列化进 `content`。
3. 对 `FieldGetterHandler` 反射设置 `fieldName="Object"`，生成 `Comparator` 动态代理。
4. 反射构造 `PriorityQueue`：`queue=[signedObject, 123]`、`comparator=proxy`、`size=2`。
5. 序列化该 `PriorityQueue`（若目标是 JEP 290 过滤器则只需 SignedObject 在外层即可；本题为包白名单，`java.util.PriorityQueue` 与 `java.security.SignedObject` 均放行），按应用前置协议（如 AES 加密）发送到反序列化入口。
6. 触发后 `compare → 代理 invoke → SignedObject.getObject() → 内层 TemplatesImpl(newTransformer) → 命令执行`。

## PoC

```java
// 关键触发结构（省略反射 setValue 与恶意字节码生成）
SignedObject signedObject = new SignedObject(innerGadget, kp.getPrivate(), Signature.getInstance("DSA"));

FieldGetterHandler handler = new FieldGetterHandler();
setValue(handler, "fieldName", "Object"); // 代理将调用 signedObject.getObject()

Comparator proxy = (Comparator) Proxy.newProxyInstance(
        Comparator.class.getClassLoader(), new Class[]{Comparator.class}, handler);

PriorityQueue<Object> pq = new PriorityQueue<>(1);
setValue(pq, "queue", new Object[]{signedObject, 123});
setValue(pq, "comparator", proxy);
setValue(pq, "size", 2);

// 序列化 pq 并发送到 import 入口，readObject 时 compare(signedObject, 123)
// -> proxy.invoke -> signedObject.getObject() -> 内层反序列化
```

```java
// 内层 TemplatesImpl 字节码（javassist）
CtClass cc = cp.makeClass("evil");
cc.makeClassInitializer().insertBefore("Runtime.getRuntime().exec(\"calc\");");
cc.setSuperclass(cp.get(AbstractTranslet.class.getName()));
```

## 变体与关联

- 变体：触发代理的方法不限于 `Comparator.compare`；任何会以“主体+参数”调用可序列化 `InvocationHandler` 的路径（如可构造 `equals` 且不会先调用 `hashCode` 的容器）都可替代。
- 变体：若 classpath 存在可用的 `BeanComparator`/Jackson `POJONode`/`InvokerTransformer`，可直接调用 `getObject()`，无需业务代理类；本题因包白名单只放行业务包与 `java.`，才需要利用业务自带的 getter 代理。
- 关联：[[web-java-deserialization-jdk-signedobject-nested-stream-filter-bypass]]（同为 SignedObject 嵌套反序列化绕过，但外层是 JEP 290 过滤器、触发用 BeanComparator/POJONode）；comparator 目录下 CC2/BeanComparator 等 PriorityQueue 触发卡（触发点相同、payload 不同）。
- 关联：本题完整链还依赖 AES-CTR 密文伪造先绕过加密网关（见 crypto/aes 下的 CTR keystream 伪造场景卡）。

## 检测与防御

- 检测：反序列化流量中出现 `java.security.SignedObject`、`java.util.PriorityQueue`、动态代理类（`$Proxy`）与 `comparator` 字段组合；业务日志出现 `resolveClass` 拒绝记录但随后成功 readObject。
- 检测：关注 `SignedObject` 出现在外部请求序列化数据中、`PriorityQueue` 的 `comparator` 为非 JDK 类型。
- 修复：不要只按包名前缀做白名单；使用 JEP 290 `ObjectInputFilter` 并在 `SerialFilterFactory` 中合并全局过滤器，禁止 `SignedObject`、动态代理、`PriorityQueue` 等危险类；避免业务中存在“任意 getter 调用”式 InvocationHandler。
- 加固：升级 JDK 并开启 `jdk.serialFilter` 全局白名单；对反序列化入口做签名/完整性校验；最小化 classpath 上的 gadget 依赖。
