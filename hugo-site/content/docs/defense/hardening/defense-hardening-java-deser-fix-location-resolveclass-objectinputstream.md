---
id: defense-hardening-java-deser-fix-location-resolveclass-objectinputstream
title: Java 反序列化修复落点：resolveClass look-ahead 过滤必须加在真正 readObject 的 ObjectInputStream 上，放在 Action 层 getRequestData()/instanceof 之后再过滤无效
type: scenario
domain: defense
path: defense/hardening
technique: java-deser-fix-location-resolveclass-lookahead
tags:
- java
- deserialization
- hardening
- resolveclass
- objectinputstream
- serialkiller
- struts2
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:49:25+08:00'
  notes: 已对照原文全文与关键图（09 getRequestData 与 instanceof 之后过滤、10 DataInterceptor/JavaSerializer 调用逻辑）核对：DataInterceptor 在 Action 之前 Toolkit.getSerializer().deserialize(request.getInputStream())、JavaSerializer 用 new ObjectInputStream(new BufferedInputStream(in)).readObject()、开发将过滤放在 getRequestData()/instanceof HashMap 之后导致无效、继承 ObjectInputStream 重写 resolveClass look-ahead 过滤并以 SerialKiller 替换后修复成功、look-ahead 机制与 InvalidClassException 示例均与原文一致；无作者/机构/厂商名。dedup 候选（resolveClass 绕过卡、JEP290 ObjectInputFilter 卡）非同链，保留。未本地复跑。
url: /docs/defense/hardening/defense-hardening-java-deser-fix-location-resolveclass-objectinputstream/
draft: false
kb_aliases:
- 反序列化过滤 修复位置
- resolveClass look-ahead 校验
- getRequestData 之后过滤无效
- DataInterceptor 预反序列化
- SerialKiller 替换 ObjectInputStream
- 修复无效 instanceof HashMap
---

## 一句话结论

给自研反序列化框架做修复时，把“过滤方法”塞在业务层（例如 Action 的 `getRequestData()` 里，或用 `instanceof HashMap` 判断完对象类型之后再过滤）是无效的——那一刻 `readObject()` 早已在底层完成（原文：Struts2 拦截器 `DataInterceptor` 在 Action 之前就 `Toolkit.getSerializer().deserialize(request.getInputStream())` → `JavaSerializer.deserialize` 里 `new ObjectInputStream(new BufferedInputStream(in)).readObject()`），gadget 已触发。正确做法是继承 `ObjectInputStream` 重写 `resolveClass(ObjectStreamClass desc)` 做 look-ahead 类名过滤（类描述符先于对象实例出现，可在类加载阶段抛 `InvalidClassException` 阻断），并把它用在真正创建 ObjectInputStream 的 `JavaSerializer.deserialize` 处（如 SerialKiller）。

## 原理

- **look-ahead class validation 的机制**：序列化流中类的描述（ObjectStreamClass）先于对象实例出现，`ObjectInputStream.resolveClass()` 是类加载的钩子；重写它即可在反序列化早期按 `desc.getName()` 决定继续还是拒绝（原文引用的示例：`LookAheadObjectInputStream extends ObjectInputStream`，`@Override protected Class<?> resolveClass(ObjectStreamClass desc)` 里判断 `desc.getName().equals(Bicycle.class.getName())`，不符就 `throw new InvalidClassException("Unauthorized deserialization attempt", desc.getName())`，通过才 `super.resolveClass(desc)`）。
- **修复无效案例**：开发按建议加了过滤，但验证漏洞依旧。追到代码发现：过滤方法被用在了 `getRequestData()` 之后，并且是在 `instanceof HashMap` 判断获取到的对象类型之后——“在判断对象类型，岂不是说明已经反序列化完成了？”对象能拿来判断类型，说明 `readObject` 已执行完，过滤为时已晚。
- **根因在框架底层**：`getRequestData()` 属于 Action 层。真正反序列化发生在自研 Jar 的 `DataInterceptor`（Struts2 拦截器）：`struts-plugin.xml` 配置 → `DataInterceptor extends BaseInterceptor extends com.opensymphony.xwork2.interceptor.AbstractInterceptor`；`intercept()` 中对 `IDataAction`/`IDataBundleAction` 执行 `Toolkit.getSerializer().deserialize(request.getInputStream())`，把结果 `setRequestData(model)` 给 Action，之后 `getRequestData()` 才取到对象（截图里 `getRequestData()` 只是 `super.getRequestData()` 后做 DES 解密）。
- **真正有漏洞的代码**：`JavaSerializer.deserialize` 用 `new ObjectInputStream(new BufferedInputStream(in))` 直接 `readObject()`——在请求进到任何 Action 业务代码之前，整个流已被反序列化。
- **成功修复**：把 `JavaSerializer.deserialize` 里的 `ObjectInputStream` 换成重写了 `resolveClass` 的子类（原文即 SerialKiller）：`ObjectInputStream ois = new SerialKiller(new BufferedInputStream(in));`。修复后验证通过。
- **修复落点原则**：过滤必须位于“真正执行 readObject 的那个 ObjectInputStream”上；同一类框架往往有多个反序列化入口（请求体、响应包、本地端口、XMLDecoder 等），每个 sink 都要覆盖。

## 触发条件

- 目标应用使用 Java 原生反序列化（`ObjectInputStream.readObject`）处理不可信数据，且需要加过滤修复。
- 修复/审计时要确认“过滤点是否在 readObject 之前生效”。
- 框架/拦截器可能在业务 Action 之前统一反序列化（如 Struts2 拦截器）。

## 利用步骤

> 以下为审计/修复方步骤（原文“修复失败 → 成功修复”路径）。

1. 对修复后的版本复测原有 payload——若仍可利用，检查过滤代码位置。
2. 全局搜索 `new ObjectInputStream`、`readObject(`、`XMLDecoder` 等 sink；注意框架拦截器（如 Struts2 的 `DataInterceptor`）在 Action 之前执行。
3. 看过滤逻辑是否发生在 `readObject()` 之后（例如拿到对象后再 `instanceof` 判断、在 `getRequestData()` 等业务方法里过滤）——若是，判定修复无效。
4. 在真正的 `ObjectInputStream` 创建处替换为子类：重写 `resolveClass`，按白名单（或黑名单）检查 `desc.getName()`，不符抛 `InvalidClassException`；参考 SerialKiller。
5. 复测：原 payload 应被拒绝/抛异常；再排查同类 sink（响应包、本地端口、XMLDecoder 等）是否同样加固。

## PoC

```java
// ① 真正执行反序列化的底层代码（修复前）
public class JavaSerializer extends AbstractSerializer {
  public Serializable deserialize(InputStream in) throws IOException {
    ObjectInputStream oo = new ObjectInputStream(new BufferedInputStream(in));
    try {
      return (Serializable) oo.readObject();   // ← 请求到达 Action 之前已 readObject
    } catch (ClassNotFoundException e) {
      throw new IOException("序列化类文件找不到：" + e.getMessage());
    } finally { oo.close(); }
  }
}
```

```java
// ② 成功修复：换成重写 resolveClass 的子类（SerialKiller）
ObjectInputStream ois = new SerialKiller(new BufferedInputStream(in));
return (Serializable) ois.readObject();
```

```java
// ③ look-ahead 过滤原理（resolveClass 在类加载阶段检查类名）
public class LookAheadObjectInputStream extends ObjectInputStream {
  public LookAheadObjectInputStream(InputStream inputStream) throws IOException {
    super(inputStream);
  }
  @Override
  protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
    if (!desc.getName().equals(Bicycle.class.getName())) {   // 换成自己的白名单
      throw new InvalidClassException("Unauthorized deserialization attempt", desc.getName());
    }
    return super.resolveClass(desc);
  }
}
```

```java
// ④ 框架提前反序列化的调用点（Struts2 拦截器，修复无效的原因）
public String intercept(ActionInvocation invocation) throws Exception {
  HttpServletRequest request = (HttpServletRequest) invocation.getInvocationContext()
      .get("com.opensymphony.xwork2.dispatcher.HttpServletRequest");
  Object action = invocation.getAction();
  if ((action instanceof IDataAction)) {
    IDataAction richAction = (IDataAction) action;
    Serializable model = Toolkit.getSerializer().deserialize(request.getInputStream()); // 反序列化发生在这里
    richAction.setRequestData(model);   // Action 的 getRequestData() 拿到的是已反序列化的对象
  }
  return invocation.invoke();
}
```

## 变体与关联

- **关联**：JEP 290 的 `ObjectInputFilter` 是现代等价物，见 [[defense-hardening-jdk-jep290-objectinputfilter-serialization-filter]]（同样推荐在 `ObjectInputStream` 层面过滤）。resolveClass 黑名单/白名单并不是银弹——可被二次反序列化绕过，见 [[web-java-deser-serialkiller-blacklist-cc7-invoker-rmiconnector-secondary]]、[[web-java-deser-serialkiller-blacklist-jrmpclient2-unicastref-jrmplistener-cb1]]、[[web-java-deser-resolveproxyclass-blacklist-hutool-mapproxy]]。
- **变体**：过滤实现可以是白名单（只放行业务类，如原文 IBM 示例）或黑名单（SerialKiller）；黑名单要覆盖所有可二次反序列化的入口（如 RMIConnector）。
- **同类 sink**：XMLDecoder (`new XMLDecoder(in).readObject()`) 不能用 resolveClass，需在解码前做 XML 元素校验（见 Weblogic 相关修复，如 [[web-java-component-weblogic-workcontext-xmldecoder-cve-2017-10271]]）。
- **边界**：若无法替换所有 ObjectInputStream（第三方库内部创建），用全局 `jdk.serialFilter`/JEP 290 或 `setObjectInputFilter` 兜底。

## 检测与防御

- **修复验收**：修复后必须用原 payload 回归验证；确认过滤在 readObject 之前（resolveClass 抛异常应出现在任何 readObject 完成之前）。
- **审计要点**：搜索所有 `new ObjectInputStream`/`readObject`/`XMLDecoder`；识别框架（Struts2 拦截器、Spring HttpInvoker 等）在业务代码前统一反序列化的位置。
- **防御**：优先改造 sink 本身而非业务层；白名单优于黑名单；开启 JEP 290 全局过滤作兜底；对 `resolveClass` 过滤被绕过保持警惕。
