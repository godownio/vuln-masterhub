---
id: web-java-deser-fastjson-1284-jsonobject-resolveclass-supportautotype-cache-write
title: Fastjson 1.2.84 原生反序列化入口预热 autoType 缓存：JSONObject.readObject→SecureObjectInputStream.resolveClass 硬编码 SupportAutoType mask，把目标类 addMapping 进 TypeUtils.mappings 后 @type 直接命中缓存
type: scenario
domain: web
path: web/java/deserialization/fastjson
technique: fastjson-jsonobject-resolveclass-supportautotype-cache-write
tags:
- java
- fastjson
- deserialization
- native-deserialization
- autotype
- cache-poisoning
- resolveclass
- secureobjectinputstream
- jep290
- jdk8
- groovy
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:56:09+08:00'
  notes: 已对照原文与源码/调试截图（checkAutoType 1332-1602、1597 行 addMapping、/deserialize 与 /json 请求截图及本地 http.server HEAD /META-INF/services/... 404 日志）核对：SecureObjectInputStream.resolveClass 硬编码 Feature.SupportAutoType.mask(1048576) → autoTypeSupport=true → loadClass(...,false) → addMapping 写 TypeUtils.mappings；JDK 8 反射 ObjectInputStream 私有字段成功才走该分支（JDK 21 默认 null，--add-opens 后成功）；JEP 290 filterCheck 在 resolveClass 之后；均与原文一致。已将 PoC「原文未展开」修正为「原文正文未展开、/json 截图可见字段」并补截图 payload 结构。1.2.84 仅为分析/实测对象版本，未填 affected_versions 正确。dedup_review 与 1249 卡对比：同 sink（readObject→resolveClass→checkAutoType）但机制（硬编码 mask 写缓存 vs TC_REFERENCE 跳过 resolveClass）与最终链路（原生→@type 两段 vs 原生 toString 桥）不同，边界成立。未在本机复跑。
url: /docs/web/java/deserialization/fastjson/web-java-deser-fastjson-1284-jsonobject-resolveclass-supportautotype-cache-write/
draft: false
kb_aliases:
- Fastjson 1.2.84 autoType 缓存写入
- JSONObject.resolveClass SupportAutoType mask
- SecureObjectInputStream 缓存写入
- TypeUtils.addMapping 缓存写入
- 原生反序列化写 fastjson 缓存
- fastjson 二次入口利用
- JEP 290 拦不住缓存写入
- JSONObject.readObject 写 mappings
---

## 一句话结论

Fastjson 1.2.84 的 `JSONObject.readObject()` 会通过内部类 `SecureObjectInputStream.resolveClass()` 对流里出现的类名执行 `ParserConfig.global.checkAutoType(name, null, Feature.SupportAutoType.mask)`——硬编码传 `Feature.SupportAutoType.mask`，使 `checkAutoType` 内部 `autoTypeSupport` 恒为 true，进而在通过黑名单检查后执行 `TypeUtils.addMapping(typeName, clazz)`，把该类写入全局静态缓存 `TypeUtils.mappings`。全过程只需同 JVM 内有一个内容可控的 Java 原生反序列化入口（`ObjectInputStream.readObject()` 反序列化一个 `map` 里放了目标类对象的 `JSONObject`）：触发一次后，目标类即被写进缓存；此后同一 JVM 上任何 fastjson JSON 解析接口（`JSON.parse`/`JSON.parseObject`）收到 `@type` 为该类的 JSON 时，`checkAutoType` 第一行 `TypeUtils.getClassFromMapping(typeName)` 直接命中缓存放行，不再看 autoType 是否开启——相当于用原生反序列化入口"预热"了一条绕过 autoType 限制的 `@type` 路。默认依赖 JDK 8（`SecureObjectInputStream.ensureFields()` 需反射 `java.io.ObjectInputStream` 私有字段；JDK 16+ 需 `--add-opens java.base/java.io=ALL-UNNAMED` 才走得到该分支）；JEP 290 的 `filterCheck` 排在 `resolveClass` 之后，即使过滤器随后拒绝该流，`addMapping` 也已经执行完。

## 原理

- **调用顺序（JDK 8 原生反序列化读到类描述符时）**：

```text
ObjectInputStream.readObject()
 └─ readObject0() ─ readOrdinaryObject() ─ readClassDesc() ─ readNonProxyDesc()
     ├─ readClassDescriptor()
     ├─ resolveClass(readDesc)      ← SecureObjectInputStream 重写了它
     ├─ filterCheck(cl, -1)         ← JEP 290 在这里（在 resolveClass 之后）
     └─ initNonProxy(...)
 → desc.newInstance()/cons.newInstance() → readSerialData(...) → invokeReadObject → JSONObject.readObject
```

- **`JSONObject.readObject` 的分支**：先 `SecureObjectInputStream.ensureFields()`；若反射拿到 `ObjectInputStream` 的私有字段 `bin`、`passHandle`、`handles`、`curContext`（`fields != null && !fields_error`），则 `new SecureObjectInputStream(in)` 并 `secIn.defaultReadObject()` 读 `JSONObject` 的字段（`map`）。这个构造器 `super(in)` 后重写 `readStreamHeader()` 为空（不消费流头），再用反射把 `in` 的私有字段原样拷到 `secIn`，使两者共用底层读取状态；读字段时遇到的类描述符走的就是 `secIn.resolveClass`。若反射失败，则走 `in.defaultReadObject()`（普通 `ObjectInputStream.resolveClass`，不碰 fastjson 的 `checkAutoType`），随后 fallback 循环里的 `ParserConfig.global.checkAutoType(key.getClass())`/`checkAutoType(value.getClass())` 不带 `SupportAutoType`，不会写缓存。
- **`SecureObjectInputStream.resolveClass` 的副作用**（不改变返回值，仍返回 `super.resolveClass(desc)`）：

```java
if (TypeUtils.getClassFromMapping(name) == null) {
    ParserConfig.global.checkAutoType(name, null, Feature.SupportAutoType.mask);
}
```

  调用前会把数组名 `[` 前缀和 `L...;` 包裹剥掉；`resolveProxyClass`（JSONObject.java 603–612 行）也调 `checkAutoType(interfacename, null)`，但**没有**带 `SupportAutoType` mask。
- **为什么因此写入缓存**：`checkAutoType` 里 `boolean autoTypeSupport = this.autoTypeSupport || (features & mask) != 0 || (JSON.DEFAULT_PARSER_FEATURE & mask) != 0;`——传入硬编码 `Feature.SupportAutoType.mask`（1048576）后 `autoTypeSupport=true`（与调用方有没有开 autoType 无关）。随后 `clazz = TypeUtils.loadClass(typeName, defaultClassLoader, false)`（`cache=false`，此时还没进缓存）；通过检查后到达 `if (clazz != null) { if (autoTypeSupport) { TypeUtils.addMapping(typeName, clazz); } }`，`TypeUtils.addMapping` 把 `typeName -> clazz` 写进全局静态 `ConcurrentMap<String, Class<?>> TypeUtils.mappings`。
- **预热后的效果**：fastjson 的 JSON 解析接口对 `{"@type":"<该类>", ...}` 调 `checkAutoType` 时，第一句 `clazz = TypeUtils.getClassFromMapping(typeName)` 命中缓存直接返回类，不再执行 autoType 的白名单/黑名单限制；后续按该类的反序列化器/字段继续实例化（文中用 groovy `org.codehaus.groovy.control.CompilationUnit` 验证：打 `/json` 后攻击者 HTTP 服务收到 `HEAD /META-INF/services/org.codehaus.groovy.transform.ASTTransformation HTTP/1.1` 请求，证明该类确实被 fastjson 入口实例化并走到 groovy 库的 gadget 逻辑）。
- **JDK 封装决定走哪个分支**：`ensureFields` 用 `ObjectInputStream.class.getDeclaredFields()` + `field.setAccessible(true)`，异常被 `catch (Throwable)` 吞掉并置 `fields_error = true`（静默失败，反序列化本身照常成功）。JDK 8 尚无模块封装，反射成功 → 走 `secIn.defaultReadObject()` → `resolveClass` → `checkAutoType(SupportAutoType.mask)` → `addMapping`；JDK 9+ 模块系统 / JDK 16+ 默认强封装则抛 `InaccessibleObjectException` → 走 fallback，不写缓存。原文实测 1.2.84 后 `TypeUtils.getClassFromMapping("TargetBean")`：JDK 8（1.8.0_382）为 `class TargetBean`；JDK 21.0.7 为 `null`；JDK 21.0.7 + `--add-opens java.base/java.io=ALL-UNNAMED` 为 `class TargetBean`。
- **与 JEP 290 的次序**：`filterCheck` 在 `resolveClass` 之后执行。即便 JEP 290 过滤器随后把目标类拒绝并抛 `InvalidClassException`、整条原生流中断，`addMapping` 已经执行完并写入全局缓存——这正是"原生反序列化入口被严格过滤，仍能预热 fastjson 入口"的原因。
- **边界**：这是二次入口利用手段而非独立漏洞：写入只在当前 JVM 进程内有效（`TypeUtils.mappings` 是静态变量），且目标类必须是 `autoTypeSupport=true` 时能通过黑名单/白名单检查的类（fastjson 内置 deny 列表中的类会被拦截；文中示例 groovy `CompilationUnit` 属于可通过检查的第三方类）。

## 触发条件

- JDK 8（默认）；JDK 16+ 需服务开启 `--add-opens java.base/java.io=ALL-UNNAMED` 等方法打开 `java.io` 封装（否则静默走 fallback、不写缓存）。
- 存在 Java 原生反序列化入口且内容可控（`ObjectInputStream(bytes).readObject()`），classpath 中有 fastjson 1.2.84。
- 同一 JVM 进程还有 fastjson 的 JSON 解析接口（`JSON.parse` / `JSON.parseObject`）可被调用，且反序列化目标类时允许 `@type`。
- 目标类能通过 `autoTypeSupport=true` 时的 fastjson 黑/白名单检查（不在 deny 列表），并能在 classpath 中加载（如 groovy 库）。
- 原生入口侧即使有 JEP 290 等过滤器也成立（过滤器在 `resolveClass` 之后、不影响缓存写入）；若过滤器把入口类 `com.alibaba.fastjson.JSONObject` 本身拒掉、使流根本走不到 `JSONObject.readObject`，则写入不发生。

## 利用步骤

1. 确认三要素：可控 Java 原生反序列化入口（`ObjectInputStream.readObject()`）、classpath 有 fastjson 1.2.84、同 JVM 有 fastjson JSON 解析接口（如 `JSON.parseObject(json)`）。
2. 构造原生序列化流：新建 `JSONObject`，在 `map` 里放目标类对象，例如 `json.put("x", org.codehaus.groovy.control.CompilationUnit.class)`；用 `ObjectOutputStream` 序列化并 Base64。
3. 把流送入原生反序列化入口。`JSONObject.readObject` → `SecureObjectInputStream.resolveClass` 对类描述符名（`org.codehaus.groovy.control.CompilationUnit`）执行 `checkAutoType(name, null, Feature.SupportAutoType.mask)` → `autoTypeSupport=true` → `TypeUtils.addMapping(typeName, clazz)` 写入全局缓存。
4. 用 `TypeUtils.getClassFromMapping("<目标类>")` 验证：JDK 8 下返回 `class ...`（已写入），JDK 21 默认返回 `null`。
5. 向 fastjson JSON 解析接口发送 `@type` 为该类的 JSON（字段按所用 gadget 链构造，如 groovy 链），`checkAutoType` 首行命中缓存放行并实例化；文中观测到目标发起对攻击者 HTTP 服务的 `HEAD /META-INF/services/org.codehaus.groovy.transform.ASTTransformation` 请求。
6. 若需绕过 JEP 290 过滤器拒绝目标类的限制：照常发送第 2–3 步的流，过滤器抛 `InvalidClassException` 不影响第 5 步的利用。

## PoC

```java
// 生成原生序列化流（攻击者构造，等价于 /payload 接口做的事）
JSONObject json = new JSONObject();
json.put("x", org.codehaus.groovy.control.CompilationUnit.class);   // map 里放目标类
ByteArrayOutputStream b = new ByteArrayOutputStream();
new ObjectOutputStream(b).writeObject(json);
String payload = Base64.getEncoder().encodeToString(b.toByteArray());
// Base64 前缀：rO0ABXNyAB9jb20uYWxpYmFiYS5mYXN0anNvbi5KU09OT2JqZWN0...（AC ED 00 05 73 72 00 1F + "com.alibaba.fastjson.JSONObject"）

// 服务端两个入口（复核用）
//   /deserialize : new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(data))).readObject()
//   /json        : JSON.parse(body)
```

实测记录（1.2.84）：向 `/deserialize` 提交上述 payload 后，`TypeUtils.getClassFromMapping("org.codehaus.groovy.control.CompilationUnit")` 非空；随后向 `/json` 发送 `{"@type":"org.codehaus.groovy.control.CompilationUnit", ...}`（字段按 groovy 链构造，原文正文未展开；原文 `/json` 请求截图中可见外层 `@type` 为 `CompilationUnit`、内层 `@type` 为 `org.codehaus.groovy.tools.javac.JavaStubCompilationUnit`，并带 `config.@type=org.codehaus.groovy.control.CompilerConfiguration` 且 `classpathList` 指向攻击者 HTTP 服务）后，攻击者 `python -m http.server` 侧收到 `HEAD /META-INF/services/org.codehaus.groovy.transform.ASTTransformation HTTP/1.1`（响应 404），证明该类被 fastjson 入口反序列化并触发 groovy 链的请求行为。

## 变体与关联

- [[web-java-deser-fastjson-1249-jsonobject-readobject-checkautotype-reference-bypass]]：同一 sink（`JSONObject.readObject`→`SecureObjectInputStream.resolveClass`→`checkAutoType`）但主题不同——该卡聚焦 1.2.49+ 该处 `checkAutoType` 拦截黑名单/无默认构造类，并用 `TC_REFERENCE` 引用复用跳过 `resolveClass`、以及 `loadClass(..., cache=true)` 的缓存预热；本卡不用引用包裹，而是利用此处硬编码传入 `Feature.SupportAutoType.mask` 让 `checkAutoType` 强制 `autoTypeSupport=true`，经 1597 行 `TypeUtils.addMapping` 把目标类写进 `TypeUtils.mappings`（1.2.84 实测），作为"原生反序列化入口 → 后续 `@type`"的两段式利用。
- [[web-java-deser-fastjson-1247-class-cache-bypass]]：同样写 `TypeUtils.mappings`，但 1.2.47 是经 JSON `java.lang.Class` 的 `MiscCodec` → `TypeUtils.loadClass`（`cache=true`）写入；本卡是原生反序列化 + `SecureObjectInputStream.resolveClass` → `checkAutoType(SupportAutoType.mask)` → `addMapping`，在 1.2.84 上成立。
- [[web-java-deser-fastjson-1280-exception-deserializer-cache-bypass]]：同为两段式缓存投毒，但写的是 `deserializers` 缓存（`java.lang.Exception` 期望类 + `ThrowableDeserializer` 的 `TypeUtils.cast`），针对 1.2.80；本卡写 `mappings` 且入口是原生反序列化。
- [[web-java-deser-fastjson-ssrf-response-groovy-two-stage-cache]]：两段式 groovy 缓存投毒 + 远程 jar 加载，两段入口都是 fastjson JSON（SSRF 响应体）；本卡第一段入口是 Java 原生反序列化。
- [[defense-hardening-fastjson-autotype-three-layer-jndi-trustcodebase-whitelist]]：fastjson 侧加固（白名单/trustCodebase 等）。
- 变体：JDK 16+ 若服务加了 `--add-opens java.base/java.io=ALL-UNNAMED`，反射分支可走通，手法复现；仅升 JDK 17 默认强封装而不开 `--add-opens` 则静默失效。写入的类须在 `autoTypeSupport=true` 下也通过 fastjson 黑/白名单检查（deny 列表里的类仍被拒）。

## 检测与防御

- **入口侧**：禁止不可信输入进入 Java 原生反序列化；JEP 290 白名单只是补充（本项目证明过滤器拒绝流后缓存写入仍发生），需同时限制能出现在原生流中的 fastjson `JSONObject`。
- **fastjson 侧**：升级 fastjson 到不受影响的版本或开启 safeMode/固定白名单；避免同 JVM 同时暴露"原生反序列化入口 + 可打 `@type` 的 JSON 解析接口"；对 `TypeUtils.mappings` 相关行为（`checkAutoType` 日志中 `SupportAutoType.mask`）监控。
- **JDK 侧**：保持 JDK 16+ 默认强封装，不要为业务随手加 `--add-opens java.base/java.io=ALL-UNNAMED`（这是本手法在 JDK 16+ 上复活的关键开关）。
- **检测**：原生反序列化流量出现 `AC ED 00 05` 后随 `com.alibaba.fastjson.JSONObject`（Base64 前缀 `rO0ABXNyAB9jb20uYWxpYmFiYS5mYXN0anNvbi5KU09OT2JqZWN0`）；原生流里出现非业务类描述符、随后同 JVM 的 fastjson 接口立即收到 `@type` 为该类的 JSON（尤其伴随 `InvalidClassException`/JEP 290 拒绝日志后又出现同名的 `@type` 请求，提示缓存已被预热）；服务对外发起异常 HTTP 请求（如 groovy 链的 `META-INF/services/org.codehaus.groovy.transform.ASTTransformation`）。
