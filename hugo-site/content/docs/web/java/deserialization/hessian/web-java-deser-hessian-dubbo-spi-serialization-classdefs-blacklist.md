---
id: web-java-deser-hessian-dubbo-spi-serialization-classdefs-blacklist
title: Dubbo Hessian2 反序列化加固：Dubbo SPI 替换 Serialization，子类 Hessian2Input 在 readObject 前检查 _classDefs 黑名单
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: dubbo-hessian2-spi-classdefs-blacklist
tags:
- java
- dubbo
- hessian2
- deserialization
- defense
- blacklist
- spi
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1216
  verified_at: '2026-12-14T05:15:49+08:00'
  notes: 已对照原文核对（本文无图片）；Dubbo SPI 注册自定义 Serialization、Hessian2Input 子类 _classDefs 黑名单与原文一致；防御卡，黑名单局限已在卡内注明
url: /docs/web/java/deserialization/hessian/web-java-deser-hessian-dubbo-spi-serialization-classdefs-blacklist/
draft: false
kb_aliases:
- Dubbo Hessian2 加固
- MyHessian2Serialization
- _classDefs 黑名单
- Dubbo SPI 序列化扩展
- Hessian2Input 子类黑名单
---

# 一句话结论

Dubbo 协议默认使用 Hessian2 反序列化且没有类白/黑名单保护，可用 Dubbo SPI 注册自定义 `Serialization` 替换默认实现：子类化 `Hessian2Input` 并重写各 `readObject`，在真正反序列化前检查流中已解析的 `_classDefs` 类名，命中黑名单（如 `ContextUtil.ReadOnlyBinding`、`DefaultBeanFactoryPointcutAdvisor`、`EqualsBean`、`com.caucho.naming.QName`）即清空类定义，从而在服务端/消费端两侧拦截已知 gadget 链。

# 原理

- **风险面**：Dubbo 的 dubbo 协议默认使用 Hessian2 序列化，`Hessian2Input.readObject()` 会按流中的类名反射实例化对象；在无保护时，攻击者能把 Hessian 反序列化 gadget（Remo/Spring 等链）直接打到 provider，形成 RCE。
- **可扩展点**：Dubbo 未用 Java 原生 SPI，而是自己的 `ExtensionLoader`，从 `META-INF/dubbo/`、`META-INF/dubbo/internal/`、`META-INF/services/` 加载扩展。`org.apache.dubbo.common.serialize.Serialization` 是序列化扩展接口，注册自定义实现后可用 `dubbo.provider.serialization=MyHessian2` 启用。
- **拦截位置**：`Hessian2Input` 解析对象时会先把类定义存入 `_classDefs`；在子类中重写 `readObject(Class)`、`readObject(Class, Class...)`、`readObject()`、`readObject(List<Class>)`，每次调用父类实现前先遍历 `_classDefs` 取类名比对黑名单，命中则把 `_classDefs` 置空，父类后续找不到类定义，恶意对象无法实例化。
- **为什么必须两端部署**：自定义 `Serialization` 只替换本端的序列化/反序列化实现，provider 与 consumer 都要放入同样的类和 SPI 配置文件，否则序列化 id/行为不一致会导致通讯失败。
- **局限**：黑名单只能防已知类名，挡不住黑名单外新链；按字段反射取 `_classDefs` 中的 type 依赖 Hessian 内部结构，升级 hessian-lite 后需回归；更稳的通用 hook 点是 `SerializerFactory.getDeserializer(String)`（见关联卡）。

# 触发条件

- 防御方视角：使用 Dubbo（dubbo 协议默认 Hessian2）且暂时无法更换序列化方式/改造成 HTTP，需要在不大改业务的前提下加反序列化黑名单。
- 能控制 provider 与 consumer 的依赖与配置（双方都要引入自定义序列化类与 SPI 文件）。
- 黑名单覆盖目标环境中实际存在的 gadget 节点类。

# 利用步骤

1. 新建 `MyHessian2Serialization implements Serialization`：`getContentTypeId()` 返回自定义 id（示例 22），`getContentType()` 返回 `x-application/hessian2`，`deserialize()` 返回自定义 `MyHessian2ObjectInput`，`serialize()` 仍用原生 `Hessian2ObjectOutput`。
2. 新建 `MyHessian2ObjectInput implements ObjectInput`：内部持有 `MyHessian2Input`，构造时 `setSerializerFactory(Hessian2SerializerFactory.SERIALIZER_FACTORY)`，各 read 方法委托给 Hessian2Input。
3. 新建 `MyHessian2Input extends Hessian2Input`，维护 `blackList` 集合；重写全部 `readObject` 重载，先 `checkClassDef()` 再调 `super`。
4. `checkClassDef()`：遍历 `_classDefs`，反射取每个类定义对象中的类型字符串（示例按 `fields.length == 2` 取第一个字段），命中黑名单则 `_classDefs = new ArrayList()`。
5. 在 `resources/META-INF/dubbo/` 下创建 `org.apache.dubbo.common.serialize.Serialization`，内容 `MyHessian2=com.example.MyHessian2Serialization`；provider 与 consumer 两端都放。
6. 配置 `dubbo.provider.serialization=MyHessian2`（消费端对应 `dubbo.consumer.serialization`），重启验证正常调用；再向黑名单补充 gadget 类。

# PoC

```java
public class MyHessian2Input extends Hessian2Input {
    private static final Set<String> blackList = new HashSet<>();
    static {
        blackList.add("org.apache.xbean.naming.context.ContextUtil$ReadOnlyBinding");
        blackList.add("org.springframework.aop.support.DefaultBeanFactoryPointcutAdvisor");
        blackList.add("com.rometools.rome.feed.impl.EqualsBean");
        blackList.add("com.caucho.naming.QName");
    }
    public MyHessian2Input(InputStream is) { super(is); }

    @Override public Object readObject() throws IOException { checkClassDef(); return super.readObject(); }
    @Override public Object readObject(Class cl) throws IOException { checkClassDef(); return super.readObject(cl); }

    void checkClassDef() {
        if (_classDefs == null || _classDefs.isEmpty()) return;
        for (Object c : _classDefs) {
            Field[] fields = c.getClass().getDeclaredFields();
            if (fields.length == 2) {
                fields[0].setAccessible(true);
                try {
                    String type = (String) fields[0].get(c);
                    if (blackList.contains(type)) _classDefs = new ArrayList();
                } catch (IllegalAccessException ignored) { }
            }
        }
    }
}
```

```properties
# resources/META-INF/dubbo/org.apache.dubbo.common.serialize.Serialization
MyHessian2=com.example.MyHessian2Serialization
# application.properties
dubbo.provider.serialization=MyHessian2
```

# 变体与关联

- 更通用的 Hessian 黑名单 hook（`SerializerFactory.getDeserializer(String)`，不受类名编码混淆影响）：[[hessian-deserialization-serializerfactory-getdeserializer-hook-blacklist]]。
- Dubbo Hessian2 攻击面与 gadget 链：[[web-java-deser-hessian-dubbo-provider-argument-deserialization-rce]]、[[web-java-deser-hessian-dubbo-generic-filter-realize-deserialization]]、[[web-java-deser-hessian-deserialization-entry-map-put]]。
- Hessian 类名编码混淆（UTF-8 Overlong）可绕过基于字符串匹配的检测，黑名单 hook 需在类名解析层而非 WAF 层实现。
- 变体：改用类白名单（只允许业务 DTO）比黑名单更稳，但需要完整梳理接口参数类型；升级 Dubbo/hessian-lite 后需回归 `_classDefs` 反射逻辑。

# 检测与防御

- 本卡即防御部署；额外加固：优先升级 Dubbo/hessian-lite 并开启官方序列化白名单/检查机制；禁止 provider 端口暴露到不可信网络；对 `META-INF/dubbo` 扩展文件做完整性校验，防止攻击者替换序列化实现。
- 检测：监控 Dubbo 端口上 Hessian2 流中的异常类名（`ContextUtil$ReadOnlyBinding`、`EqualsBean`、`QName`、`DefaultBeanFactoryPointcutAdvisor` 等）；provider 进程出现反序列化 gadget 类加载/反射实例化；序列化配置被非预期修改。
- 运营：黑名单随 java-chains 等 gadget 库更新；对自定义 `_classDefs` 检查做单元测试，覆盖 hessian-lite 升级后的内部字段变化。
