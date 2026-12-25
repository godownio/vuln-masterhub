---
id: web-java-deser-reflectionfactory-newconstructorfor-serialization-instantiate
title: ReflectionFactory.newConstructorForSerialization 借父类构造器免构造实例化：为反序列化 gadget 构造无可用构造器的类对象再反射填字段
type: scenario
domain: web
path: web/java/deserialization
technique: reflectionfactory-newconstructorfor-serialization-instantiation
tags:
- java
- deserialization
- gadget
- reflection
- reflectionfactory
- constructor-bypass
- payload-construction
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V889
  verified_at: '2026-11-17T04:58:59+08:00'
  notes: 已对照原文与全部20张图片核对：Reflections.createWithConstructor 中 getDeclaredConstructor→setAccessible→ReflectionFactory.newConstructorForSerialization→newInstance 流程与图05-08/10/13一致；Person/User demo 与原文一致；JRMPListener 中该技巧构造 ActivationGroupImpl 并反射设 UnicastRemoteObject.port 与图03-04/11/12一致。直接反射构造会被校验拦截、Unsafe 放弃父类构造器初始化，阐述准确。原文未给受影响版本，未设 affected_versions。同文 JRMPListener 链经复核确与既有卡 web-java-rmi-yso-jrmp-listener-payload-reexport-port 重复（该卡更完整含RCE），同意跳过
url: /docs/web/java/deserialization/web-java-deser-reflectionfactory-newconstructorfor-serialization-instantiate/
draft: false
kb_aliases:
- newConstructorForSerialization
- ReflectionFactory 绕过构造器
- 借父类构造器实例化
- Reflections.createWithConstructor
- 无参构造绕过
- 序列化专用构造器
---

## 一句话结论

`ReflectionFactory.getReflectionFactory().newConstructorForSerialization(Class<T> cls, Constructor<?> ctor)` 可以造出“序列化专用构造器”：`newInstance(args)` 时执行的是 `cls` 父类（或 Object）的构造器 `ctor`，但产出的对象类型是 `cls`，`cls` 自身的构造器完全不执行。生成反序列化 payload 时，遇到构造器带校验、依赖外部状态或没有可用无参构造的 gadget 类，用它在“半初始化”状态下造出对象，再反射写入私有字段补齐前置条件，比直接反射 `newInstance` 适用性更高。

## 原理

- `newConstructorForSerialization` 的两个参数：第一个是要创建对象的类（如 `User.class`），第二个是其父类的构造器（如 `Person.class.getDeclaredConstructor(String.class)`）。返回的 `Constructor` 被调用时，会在新对象（实际类型为第一个参数指定的类）上执行父类构造器逻辑，父类字段按该构造器初始化；子类自己的构造器不参与。
- 为什么反序列化场景需要它：Java 原生反序列化绕过构造器，但攻击者在“构造 payload”阶段需要先在本地生成对象图。很多 gadget 类：
  - 没有无参构造器；
  - 构造器里有参数校验/副作用（如 `LdapAttribute` 拒绝非法 RDN）；
  - 构造器依赖运行时上下文。
  直接用 `Class.getDeclaredConstructor(...).newInstance(...)` 会被校验拦下或无法构造；`Unsafe.allocateInstance` 虽能跳过一切构造器，但也放弃了父类构造器的初始化逻辑，且并非所有环境都易获取 `Unsafe`。`newConstructorForSerialization` 介于两者之间：不跑子类构造器，但可以借一个可用的父类构造器完成字段初始化。
- 典型封装 `Reflections.createWithConstructor(classToInstantiate, constructorClass, consArgTypes, consArgs)`：
  ```java
  Constructor<? super T> objCons = constructorClass.getDeclaredConstructor(consArgTypes);
  setAccessible(objCons);
  Constructor<?> sc = ReflectionFactory.getReflectionFactory()
          .newConstructorForSerialization(classToInstantiate, objCons);
  setAccessible(sc);
  return (T) sc.newInstance(consArgs);
  ```
- 该技巧在 ysoserial 的 `JRMPListener` payload 中用于构造 `sun.rmi.server.ActivationGroupImpl`：借 `RemoteObject(RemoteRef)` 构造器把 `new UnicastServerRef(port)` 赋给 `ref` 字段，再反射设置 `UnicastRemoteObject.port`，对象即可在目标反序列化时完成 reexport。
- 同一技巧在 gadget 改造中反复出现：`LdapAttribute` 借 `BasicAttribute(String)` 构造器免校验实例化后反射填 `baseCtxURL`/`rdn`；Vaadin `TableQuery` 借 `Object()` 构造器实例化后反射填 `primaryKeyColumns`、`connectionPool` 等字段。核心不变：先免校验拿到对象，再靠 `Field.set` 补状态。

## 触发条件

- 攻击者能在本地运行 Java 代码生成序列化 payload（payload 构造阶段技术，对目标无额外网络/权限前提）。
- 目标反序列化路径可达且 classpath 中存在该 gadget 类；目标未启用类白名单过滤器。
- 目标类需有可用的父类构造器（通常 `Object()` 即可满足；实例字段随后反射填充）。

## 利用步骤

1. 确定 gadget 类及其必需的字段状态（构造器校验字段、可达 sink 的字段）。
2. 选取其父类（或 `Object`）的任意可访问构造器，作为 `newConstructorForSerialization` 的第二个参数。
3. 调 `ReflectionFactory.getReflectionFactory().newConstructorForSerialization(cls, superCtor)`，对返回构造器 `setAccessible(true)` 后 `newInstance(...)` 得到 `cls` 实例（子类构造器未执行）。
4. 用反射（`Field.setAccessible` + `Field.set`）写入 gadget 所需全部私有字段。
5. 将对象嵌入完整 gadget 链并序列化，投递到目标反序列化入口。
6. 对比 `Unsafe.allocateInstance`：若要保留父类构造器初始化副作用（如 `RemoteObject` 的 `ref` 赋值），优先本方法；若父类构造器也不可用，则退回 `Unsafe`。

## PoC

```java
public class Person {
    private String name;
    public Person() { System.out.println("Person no-arg"); }
    public Person(String name) { this.name = name; System.out.println("call Person(String) " + name); }
}
public class User extends Person {
    public void eat() { System.out.println("eat..."); }
}
// 无参/有参构造器都不是 User 自己的，但依然能构造出 User
Constructor<Person> personConst = Person.class.getDeclaredConstructor(String.class);
Constructor c = ReflectionFactory.getReflectionFactory()
        .newConstructorForSerialization(User.class, personConst);
User user = (User) c.newInstance("xxx");
user.eat();
// 输出：call Person(String) xxx
//       eat...
```

gadget 构造形态（节选）：

```java
Object wrapper = ReflectionFactory.getReflectionFactory()
        .newConstructorForSerialization(TargetClass.class,
                SuperClass.class.getDeclaredConstructor(Object.class));
// 反射补齐字段后序列化
```

## 变体与关联

- 变体：`Unsafe.allocateInstance`——完全不执行任何构造器，适合父类构造器也不可用时；区别是本方法可借用父类构造器的初始化逻辑。
- 变体：`ObjectStreamClass.newInstance`——仅在反序列化路径内部使用，攻击者侧构造 payload 一般不经过。
- 关联：[[web-java-deser-jndi-ldapattribute-getattributedefinition-sink]]——`LdapAttribute` 用本方法借 `BasicAttribute(String)` 构造器免校验实例化。
- 关联：[[web-java-deser-vaadin-sqlcontainer-tablequery-connectionpool-jndi]]——`TableQuery` 用本方法借 `Object()` 构造器实例化后反射填字段。
- 关联：[[web-java-deser-xstring-pojonode-ldapattribute-javaserializeddata]]——同一 `LdapAttribute` 构造方式的另一触发链。

## 检测与防御

- 本技巧本身运行在攻击者本地，目标侧无法“检测调用”；防御落在反序列化入口：启用 `ObjectInputFilter`/JEP290 类白名单，拒绝 `sun.rmi.**`、`javax.naming.**`、`com.sun.rowset.**` 等危险类及项目 classpath 中不必要的 gadget 类。
- 服务端避免对不可信输入做原生反序列化；依赖库收敛（移除不用的 CommonsCollections、Spring 旧版等）。
- 检测：反序列化流量中出现异常类组合与字段值（如 `LdapAttribute.baseCtxURL` 指向外部地址、`UnicastRemoteObject.port` 非常规端口）；进程出现的异常监听端口/外连。
