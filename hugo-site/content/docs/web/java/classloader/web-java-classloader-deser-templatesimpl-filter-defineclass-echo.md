---
id: web-java-classloader-deser-templatesimpl-filter-defineclass-echo
title: 反序列化回显遇到 TemplatesImpl 被 JDK security 过滤：借 Rhino DefiningClassLoader#defineClass 加载回显字节码
type: scenario
domain: web
path: web/java/classloader
technique: deserialization-defineclass-loader-echo-bypass
tags:
- java
- deserialization
- classloader
- defineclass
- rhino
- templatesimpl
- filter-bypass
- echo
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V978
  verified_at: '2026-11-20T22:08:31+08:00'
  notes: 已对照原文及截图核对：TemplatesImpl被JDK security过滤改用org.mozilla.javascript.DefiningClassLoader#defineClass的链路与transformer数组一致；回显截图cmd头whoami返回osword06d2\osword属实；原文仅给片段与gist未复现完整payload，卡内已注明；通用手法卡不设版本
url: /docs/web/java/classloader/web-java-classloader-deser-templatesimpl-filter-defineclass-echo/
draft: false
kb_aliases:
- DefiningClassLoader 反序列化回显
- TemplatesImpl 被过滤后的回显
- ClassLoader defineClass 回显
- Rhino DefiningClassLoader
- 反序列化回显绕过 JDK security
---

## 一句话结论

反序列化回显依赖 `TemplatesImpl` 加载回显类时，若目标默认启用 JDK security/类过滤拦截 `TemplatesImpl`，可在 CC 链的 `InvokerTransformer` 中改用 classpath 上任意带公开 `defineClass(String, byte[])` 的 `ClassLoader` 子类（原文为 Rhino `org.mozilla.javascript.DefiningClassLoader`）：反射 `newInstance` 后 `defineClass` 攻击者字节码、再 `getMethod("main").invoke(null)`，即可在不出现 `TemplatesImpl` 的情况下执行回显类并取得命令输出。

## 原理

- **回显的本质是加载攻击者字节码**：CC 回显把回显类字节码交给某个能执行 `defineClass` 的入口，让 JVM 定义并运行它。`TemplatesImpl` 只是最常用的一个封装（`getOutputProperties`→`newTransformer`→`defineTransletClasses`→`TransletClassLoader.defineClass`）。
- **过滤只拦已知类名**：JDK security/对象过滤器按序列化流中的类名与对象类型做拦截，`TemplatesImpl` 被列入黑名单后，主流回显 payload 在 `resolveClass`/过滤阶段即失败。
- **替代入口为何成立**：`ClassLoader.defineClass(String, byte[])` 本身是受保护方法，但很多第三方 `ClassLoader` 子类提供公开的 `defineClass` 包装（Rhino 的 `org.mozilla.javascript.DefiningClassLoader` 即为其中之一，常随业务依赖进入 classpath）。它不在过滤名单内，属于“正常类”，因此可以在反序列化链中正常反序列化/引用。
- **任意方法调用链的作用**：CC6 的 `InvokerTransformer` 允许按方法名与参数类型反射调用任意公开方法。把 transformer 序列改为 `DefiningClassLoader.class` → `getDeclaredConstructor().newInstance()` → `defineClass(name, bytes)` → `getMethod("main", String[].class)` → `invoke(null, ...)`，链在反序列化时即完成“定义类 + 执行”。
- **为何类名过滤看不到回显类**：回显类不是序列化流中的对象，而是作为 `defineClass` 的 `byte[]` 参数传输；过滤器检查的是反序列化类描述符（`DefiningClassLoader`、`InvokerTransformer` 等），不会解析参数字节里的类名，因此回显类不会触发黑名单。
- **执行时机**：`defineClass` 只完成定义（不初始化、不实例化），随后的 `invoke` 直接调用 `main` 静态方法，等价于显式初始化并执行代码；回显类在 `main` 中读取当前请求（如 `cmd` 头）并写回当前响应。

## 触发条件

- 存在可触发的 Java 原生反序列化 sink，且目标 classpath 有 `commons-collections`（提供 `InvokerTransformer` 任意方法调用）；
- 目标的类过滤/JDK security 拦截了 `TemplatesImpl`（否则优先用常规 `TemplatesImpl` 回显）；
- classpath 中存在带公开 `defineClass(String, byte[])` 的 `ClassLoader` 子类，如 Rhino `org.mozilla.javascript.DefiningClassLoader`；
- 反序列化发生在 HTTP 请求线程内，回显类才能取到请求/响应对象。

## 利用步骤

1. 枚举依赖，确认 `TemplatesImpl` 是否被过滤、classpath 是否有 Rhino（`org.mozilla.javascript.DefiningClassLoader`）或其他可用加载器。
2. 编写回显类：`main` 中取当前 HTTP 请求的命令参数/请求头并执行，将输出写入当前响应；编译后用字节码读取工具导出 `byte[]`。
3. 构造 CC6 链，将 `ChainedTransformer` 的 transformer 数组替换为“实例化 DefiningClassLoader → defineClass → getMethod("main") → invoke”。
4. 序列化后作为原始请求体发送到 sink；回显类执行并在响应体返回命令结果。
5. 验证加载器可用性：也可先用 `Runtime.exec`/DNSLog 的无回显 tail 确认链通，再换回显类。

## PoC

原文 CC6 transformer 数组（`DefiningClassLoader` 即 `org.mozilla.javascript.DefiningClassLoader`，`bs` 为回显类字节码）：

```java
final Transformer[] transformers = new Transformer[] {
    new ConstantTransformer(DefiningClassLoader.class),
    new InvokerTransformer("getDeclaredConstructor", new Class[]{Class[].class}, new Object[]{new Class[0]}),
    new InvokerTransformer("newInstance", new Class[]{Object[].class}, new Object[]{new Object[0]}),
    new InvokerTransformer("defineClass",
        new Class[]{String.class, byte[].class}, new Object[]{"com.osword.defineclass.dfs", bs}),
    new InvokerTransformer("getMethod", new Class[]{String.class, Class[].class}, new Object[]{"main", new Class[]{String[].class}}),
    new InvokerTransformer("invoke", new Class[]{Object.class, Object[].class}, new Object[]{null, new Object[]{null}}),
    new ConstantTransformer(new HashSet())
};
```

字节码导出片段（原文）：

```java
byte[] bs = getBytesByFile("/path/to/dfs.class"); // FileInputStream 读入 ByteArrayOutputStream
for (int i = 0; i < bs.length; i++) { System.out.print(bs[i] + ","); }
```

在原文用友 NC6.5 `/service/monitorservlet` 环境中，携带 `cmd: whoami` 头 POST 该 payload，响应体返回 `osword06d2\osword`，证明回显类被 `DefiningClassLoader` 加载执行。

## 变体与关联

- **加载器变体**：`org.mozilla.classfile.DefiningClassLoader`（WebLogic 中常见，见 [[web-java-component-weblogic-xmldecoder-universal-echo-servletresponse]]）、Groovy `GroovyClassLoader`、BCEL `ClassLoader`、自定义 `URLClassLoader` 等，只要 `defineClass` 公开可达都可承担同一角色；无公开 `defineClass` 时需额外反射 `setAccessible` 或换用其他 loader。
- **链变体**：CC1/CC3/CC5/CC7、CommonsBeanutils 等提供任意方法调用的链均可替换 CC6 承载该 tail。
- **关联**：[[web-java-classloader-deserialization-memshell-loader-selection]] 讨论的是内存马驻留时的加载器选型（TemplatesImpl/BCEL/Groovy 的触发阶段差异），本卡关注的是 `TemplatesImpl` 被过滤后如何恢复“加载字节码执行”这一步；[[web-java-deser-yonyou-nc-monitorservlet-defineclass-echo]] 是本手法在真实产品入口上的完整案例。
- **边界**：原文只提供 transformer 片段与运行截图，完整 payload 生成代码在外部 gist，未随文贴出；回显类源码未展示，回显实现按截图（`cmd` 头 + 响应体输出）描述。

## 检测与防御

- **输入检测**：序列化流中出现 `org.mozilla.javascript.DefiningClassLoader`、`defineClass`、`InvokerTransformer`、`ChainedTransformer`、`TemplatesImpl` 等组合；`defineClass` 的参数字节以 `CAFEBABE` 开头且体积异常。
- **类加载监控**：RASP/Agent 监控 `ClassLoader.defineClass` 及公开包装方法的调用栈，重点关注来自 `readObject`/`InvokerTransformer` 的 defineClass；把 `DefiningClassLoader`、`GroovyClassLoader`、BCEL ClassLoader 等一并纳入黑名单/告警，而不是只拦 `TemplatesImpl`。
- **防御**：反序列化入口使用 `ObjectInputFilter` 严格白名单，禁止不可信数据 `readObject`；升级/移除非必要 Rhino、commons-collections 依赖；限制应用出网并监控异常子进程。
