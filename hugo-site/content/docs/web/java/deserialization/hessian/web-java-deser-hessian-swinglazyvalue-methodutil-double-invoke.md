---
id: web-java-deser-hessian-swinglazyvalue-methodutil-double-invoke
title: SwingLazyValue 调实例方法：Class.getMethod 按运行期类精确匹配，须用 (Method,Object,Object[]) 双重 MethodUtil.invoke 构造
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: hessian-swinglazyvalue-methodutil-double-invoke
tags:
- java
- hessian
- deserialization
- gadget
- swinglazyvalue
- methodutil
- uidefaults
- reflection
- rce
cve:
- CVE-2024-22399
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1106
  verified_at: '2026-12-13T02:34:38+08:00'
  notes: 已对照原文20图核对：双invoke构造、arrayContentsEq引用相等、MethodUtil桥均一致；未本机复跑PoC
url: /docs/web/java/deserialization/hessian/web-java-deser-hessian-swinglazyvalue-methodutil-double-invoke/
draft: false
kb_aliases:
- SwingLazyValue 双重 invoke
- MethodUtil.invoke 参数类型不匹配
- Class.getMethod 精确类型匹配
- arrayContentsEq 类相等
- SwingLazyValue 调 Runtime.exec 失败
- UIDefaults LazyValue 执行实例方法
---

## 一句话结论

`SwingLazyValue.createValue()` 用 `Class.getMethod(methodName, 实参运行期类...)` 解析方法，而 JDK 的 `Class.searchMethods/arrayContentsEq` 对参数类型做**引用相等**比较（`!=`），不做 `isAssignableFrom`；因此 `SwingLazyValue("sun.reflect.misc.MethodUtil","invoke",{exec, Runtime.getRuntime(), cmd})` 这类直觉 payload 会因 `Runtime.class != Object.class` 抛 `NoSuchMethodException` 并被 catch 成静默返回 null，正确做法是外层用一组合法 `(Method, Object, Object[])` 实参调用 `MethodUtil.invoke`，由它再按值把 `exec` 反射执行到 `Runtime` 实例上——即"双重 invoke"。

## 原理

- 链的载体：`UIDefaults`（继承 `Hashtable`）的 `get(key)` 走到 `getFromHashtable`，当值 `instanceof LazyValue` 时调用 `createValue(this)`；`sun.swing.SwingLazyValue` 实现该接口，字段即 `className`/`methodName`/`args`，可被反序列化赋值。
- `SwingLazyValue.createValue(UIDefaults)` 的逻辑：`Class.forName(className, true, null)`（Bootstrap 加载，仅 JDK 核心类）→ `getClassArray(args)` 取每个实参的**运行期类**作为 `parameterTypes` → `var2.getMethod(methodName, parameterTypes)` → `var6.invoke(var2, args)`。注意 receiver 固定是 `var2`，即类对象本身。
- 所以 `className` 只能是静态方法所在的类：想调 `Runtime.exec`（实例方法），直接写 `methodName="exec"` 不行，因为 `invoke(receiver=Class, args)` 的 receiver 不是 `Runtime` 实例；需要一个**静态方法**做桥。
- `sun.reflect.misc.MethodUtil.invoke(Method, Object, Object[])` 正是这样的静态桥：它内部对传入的 `Method` 以传入的 target 和 args 执行反射调用，可把 `Runtime.getRuntime()` 这个实例当作 target。
- 陷阱在于 `Class.getMethod` 的解析：`getMethod0 → privateGetMethodRecursive → searchMethods`，其中用 `arrayContentsEq(parameterTypes, m.getParameterTypes())` 过滤候选，而 `arrayContentsEq` 对每个元素做 `a1[i] != a2[i]` 比较——`Class` 对象只能**同一个引用**才算匹配，`Runtime.class` 与 `Object.class` 不相等，也不会做父类/接口兼容判断。
- 因此把 `(exec, Runtime.getRuntime(), new Object[]{"calc"})` 直接作为 `MethodUtil.invoke` 的实参传进 `SwingLazyValue` 时，`getClassArray` 得到 `[Method.class, Runtime.class, Object[].class]`，与 `invoke` 声明的 `(Method, Object, Object[])` 在第 2 位不匹配，`getMethod` 抛 `NoSuchMethodException`；`createValue` 的 catch 块把它吞掉并 `return null`，表现为"payload 不报错但什么都没发生"。
- 修正方式是让外层实参的运行期类恰好等于 `(Method.class, Object.class, Object[].class)`：第 1 个传 `MethodUtil.invoke` 自己的 `Method` 对象（运行期类为 `Method`），第 2 个传 `new Object()` 占位（运行期类恰为 `Object`，`Method.invoke` 内层会忽略它，因为目标方法是静态），第 3 个传 `Object[]{exec, Runtime.getRuntime(), cmd}`。即：
  - 外层：`SwingLazyValue("sun.reflect.misc.MethodUtil","invoke", {invokeMethod, new Object(), {exec, runtime, cmd}})` 解析并调用 `MethodUtil.invoke`；
  - 内层：`MethodUtil.invoke(invokeMethod, new Object(), {exec, runtime, cmd})` 实为对 `invokeMethod` 的反射调用，等价于 `MethodUtil.invoke(exec, runtime, {"calc"})`；
  - 内层再反射 `exec` 到 `runtime` 上，执行 `Runtime.exec("calc")`。
- 关键区别：`Class.getMethod` 的精确匹配是**查找阶段**的限制，只作用于 `SwingLazyValue` 自己解析方法的那一次；`Method.invoke`/`MethodUtil.invoke` 真正执行时的参数检查是标准反射的兼容性检查（允许子类实例填入父类形参），所以第二层能把 `Runtime` 实例传给 `Object` 形参。
- 同一约束解释了一个常见现象：`Class.getMethod` 的名字匹配还使用 interned 字符串的 `==`（`m.getName() == internedName`），方法名必须是源码字面量级别的 intern 串——本场景中正常字符串均满足，但说明该查找路径是"严格身份匹配"而非"语义匹配"。

## 触发条件

- 目标可反序列化出 `javax.swing.UIDefaults` + `sun.swing.SwingLazyValue`（JDK 8；JDK 11+ 该类已移除，可换 `UIDefaults.ProxyLazyValue`，其 createValue 逻辑相同但 `Class.forName` 可用应用类加载器），且存在能把 `UIDefaults.get` 带进调用栈的触发点（如 `MimeTypeParameterList.toString` 或 Hessian2 前置 `C` 的 expect 错误拼接，见关联卡）。
- 目标 JDK 中存在 `sun.reflect.misc.MethodUtil.invoke(Method, Object, Object[])`（JDK 8 自带），且未启用 SecurityManager 拦截 `ReflectUtil.checkPackageAccess`。
- 攻击者能完整控制 `SwingLazyValue` 的 `args` 字段（反序列化赋值或反射构造）。
- 目标未对 `sun.swing.SwingLazyValue`/`UIDefaults`/`MethodUtil` 做类白名单拦截。

## 利用步骤

1. 取 `MethodUtil.invoke` 的 `Method` 对象和 `Runtime.exec(String)` 的 `Method` 对象。
2. 构造外层 `SwingLazyValue`，className=`sun.reflect.misc.MethodUtil`，methodName=`invoke`，args=`{invokeMethod, new Object(), Object[]{exec, Runtime.getRuntime(), Object[]{"calc"}}}`，确保三者运行期类为 `Method`/`Object`/`Object[]`。
3. 把该 `SwingLazyValue` 放进 `UIDefaults` 的某个键值；再把它作为载体类（如 `MimeTypeParameterList` 的 `parameters` 字段，反序列化用 `Hashtable`/`Map` 字段可被 Hessian 还原）的一部分。
4. 用能触发 `toString → UIDefaults.get` 的方式送入（Hessian2 前置 `C` 字节走 expect 错误拼接；或任何入口类对 `UIDefaults` 做 `get`）。
5. 观察命令执行；若只改了 expect 触发但 sink 未响，优先核对 `getClassArray` 后的参数类型是否与目标方法声明**逐个引用相等**（`Runtime.class != Object.class` 是典型失败点）。

## PoC

最小构造与直触发（不依赖 Hessian 入口）：

```java
Method invokeMethod = Class.forName("sun.reflect.misc.MethodUtil")
        .getDeclaredMethod("invoke", Method.class, Object.class, Object[].class);
Method exec = Class.forName("java.lang.Runtime")
        .getDeclaredMethod("exec", String.class);

SwingLazyValue slz = new SwingLazyValue(
        "sun.reflect.misc.MethodUtil", "invoke",
        new Object[]{invokeMethod, new Object(),
                     new Object[]{exec, Runtime.getRuntime(), new Object[]{"calc"}}});

UIDefaults ui = new UIDefaults();
ui.put("k", slz);
ui.get("k"); // createValue -> 双重 invoke -> Runtime.exec("calc")
```

对照失败 payload（静默无效果）：

```java
// 实参运行期类 = [Method, Runtime, Object[]]，第 2 位 Runtime.class != Object.class
// searchMethods 的 arrayContentsEq 用 != 比较，getMethod 抛 NoSuchMethodException
// createValue 内部 catch 后 return null，不抛异常、不执行
new SwingLazyValue("sun.reflect.misc.MethodUtil", "invoke",
        new Object[]{exec, Runtime.getRuntime(), new Object[]{"calc"}});
```

Hessian 侧送入方式（序列化端开 `allowNonSerializable`，流首手动写 `C`，反序列化时 `MimeTypeParameterList.toString` 拼接错误信息触发 `UIDefaults.get`）沿用既有触发卡，本卡不重复展开。

## 变体与关联

- JDK 11+：`SwingLazyValue` 移除后换 `javax.swing.UIDefaults$ProxyLazyValue`，createValue 的 `getMethod` 同样走 `Class.getMethod` 精确匹配，本卡的"实参运行期类必须与签名逐项相同"结论不变。
- sink 变体：内层 `exec` 的 `Method` 可换成任意 public 实例方法的 `Method`（如 JNDI 相关 getter、`getDatabaseMetaData` 等），`MethodUtil.invoke` 桥的意义即把"仅静态"扩展为"任意 public 方法"；对静态 sink（`System.load`）则无需双重 invoke，直接放进 `SwingLazyValue` 即可。
- 同类精确匹配坑：`ProxyLazyValue.createValue` 的 `getConstructor` 分支亦用同一套 `getClassArray` + `Class.getConstructor`，构造函数参数类型同样要求引用相等，构造重载类的 payload 时需按声明类型传占位对象。
- 关联：[[web-java-deser-hessian-jdk-only-proxylazyvalue-chain]]（UIDefaults/LazyValue 全链与 sink 清单）、[[web-java-deser-hessian2-protocol-error-tostring-trigger]]（前置 `C` 字节 expect 触发 toString）、[[web-java-deser-hessian-seata-8091-rpc-codec22]]（同一 CVE 的 Hessian 入口）。

## 检测与防御

- 检测：反序列化流量中出现 `sun.swing.SwingLazyValue`、`sun.reflect.misc.MethodUtil`、`javax.swing.UIDefaults` 等类名；`MethodUtil.invoke` 相关反射调用后紧跟 `Runtime.exec`/`ProcessBuilder`；JVM 侧监控 `Class.getMethod` 大量失败（NoSuchMethodException 被吞）。
- 防御：Hessian/Java 反序列化入口做类允许列表，拒绝 `UIDefaults`、`SwingLazyValue`、`ProxyLazyValue`、`MethodUtil`；关闭 `setAllowNonSerializable(true)`；升级 JDK（11+ 移除 `SwingLazyValue`）只抬高门槛，不能替代白名单。
- 防御：以低权限运行并限制进程创建；对反射调用 `Runtime.exec` 做运行时告警（如 JFR/字节码审计）。
