---
id: web-java-deser-yamlbeans-c3p0-useroverrides-hexascii-serialized
title: YamlBeans 反序列化：!com.mchange.v2.c3p0.WrapperConnectionPoolDataSource 的 userOverridesAsString=HexAsciiSerializedMap 二次 Java 反序列化 RCE
type: scenario
domain: web
path: web/java/deserialization
technique: yamlbeans-c3p0-useroverrides-second-deser
tags:
- java
- deserialization
- yaml
- yamlbeans
- c3p0
- second-order
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T21:17:47+08:00'
  notes: '已对照原文 3.1.3 YamlBeans 节与 4.9 核对：!类名 语法、仅允许配置/注释过的构造函数、需默认构造函数（不必 public）与 getter、按字段枚举属性致 JdbcRowset 不匹配而 C3P0WrapDS 可用、允许指定 root 类型但不检查、可用 payload 仅 C3P0WrapDS(4.9)、配置参数（禁 non-public 构造/直接字段）与无白名单机制，均与原文一致；PoC 的 userOverridesAsString: HexAsciiSerializedMap 形式与原文字段一致，二次反序列化链（PropertyChangeEvent listener→parseUserOverridesAsString→hex 解码→Java 反序列化，剔除前 22 字符与末字符）与 4.9 一致；已把原文未支持的 SpringPropFac 断言改为仅列原文声明；原文未给命令执行输出；无版本声明；无未验证点'
url: /docs/web/java/deserialization/web-java-deser-yamlbeans-c3p0-useroverrides-hexascii-serialized/
draft: false
kb_aliases:
- YamlBeans 反序列化
- YamlBeans C3P0
- YamlBeans C3P0WrapDS
- HexAsciiSerializedMap YAML
- YamlBeans 字段匹配 setter
---

## 一句话结论

YamlBeans 解析自定义类型标签 `!类名` 时只调用“配置/注释过的构造函数”并按字段枚举属性（只有 setter 与字段名匹配才可用），因此 JdbcRowSetImpl 打不了；但它仍可实例化 `!com.mchange.v2.c3p0.WrapperConnectionPoolDataSource` 并设置 `userOverridesAsString: HexAsciiSerializedMap:<十六进制 Java 序列化数据>`，setter 触发 C3P0 `parseUserOverridesAsString()` 对值做 hex 解码后二次 Java 反序列化，进而走 ysoserial gadget RCE，且 YamlBeans 没有白名单机制。

## 原理

- **YamlBeans 的类型/属性规则**：YamlBeans 用另一种自定义类型语法（`!类名`）；仅允许被配置/注释过的构造函数被调用，需要默认构造函数（不必 public）及 getter；它通过字段枚举一个类型的所有属性，意味着只有那些 setter 与字段名相关的才可用。YamlBeans 允许指定 root 类型但事实上不做检查（原文：并不做检查）。
- **为何 JdbcRowset 不适用而 C3P0WrapDS 适用**：JdbcRowSetImpl 需要的属性没有与字段名相匹配的 setter/字段（被 YamlBeans 的字段枚举过滤掉），所以 JdbcRowset 无法触发；而 C3P0 的 `WrapperConnectionPoolDataSource` 的 `userOverridesAsString` 属性有同名字段，可以被设置并触发。
- **C3P0 userOverridesAsString 二次反序列化链**：设置 `userOverridesAsString` 属性会触发构造函数上注册的 `PropertyChangeEvent` listener，listener 用属性值调用 `C3P0ImplUtils.parseUserOverridesAsString()`：值的一部分会被做十六进制解码（剔除前 22 个字符和最后一个字符，即 `HexAsciiSerializedMap:` 前缀与结尾分隔符），得到一段序列化后的字节流并做 **Java 反序列化**，从而可用任意 Java 反序列化 gadget（如 CommonsCollections/TemplatesImpl 等）执行代码。
- **修复/缓解**：原文称 YamlBeans 似乎没有提供白名单机制；可配置的参数包括禁止 non-public 构造函数或直接字段可用等，但不能作为类型白名单。

## 触发条件

- 应用使用 YamlBeans（`com.esotericsoftware.yamlbeans`）对不可信 YAML 做 unmarshal。
- 输入可用 YamlBeans 自定义类型标签，且 classpath 中存在 c3p0（`com.mchange.v2.c3p0.WrapperConnectionPoolDataSource`）。
- classpath 还存在可完成二次 Java 反序列化的 gadget 库（或其它 C3P0 链需要的类）。

## 利用步骤

1. 确认 YamlBeans 解析进入自定义类型构造路径（根类型指定与否不影响，未检查）。
2. 生成 Java 序列化 gadget 字节流，hex 编码后写成 `HexAsciiSerializedMap:<hex>`（按 C3P0 格式要求前后字符）。
3. YAML 的根对象设为 `!com.mchange.v2.c3p0.WrapperConnectionPoolDataSource`，属性 `userOverridesAsString` 设为上述值。
4. unmarshal 时 setter/PropertyChangeEvent 触发 `parseUserOverridesAsString()` → hex 解码 → Java 反序列化 → gadget 执行命令。

## PoC

```yaml
!com.mchange.v2.c3p0.WrapperConnectionPoolDataSource
    userOverridesAsString: HexAsciiSerializedMap:<hex(Java 序列化 gadget 流)>
```

（格式取自 marshalsec 4.9 的 C3P0WrapDS payload；原文未给完整命令执行输出。）

## 变体与关联

- 同一 `userOverridesAsString` payload 亦可用于 SnakeYAML（`!!com.mchange...`）、jYAML、Jackson、BlazeDS、Red5、Castor 等可设置该属性的 marshaller（marshalsec 4.9 适用列表）。
- 原文对 YamlBeans 仅列出 C3P0WrapDS 可用（因其字段型属性可设置）；未列出其它 payload 的原因原文未说明。
- 相关机制：C3P0 ReferenceIndirector 的 `ReferenceSerialized.getObject()` JNDI 远程 ObjectFactory。

## 检测与防御

- 不要把 YamlBeans/其它 YAML 库用于不可信数据；禁用自定义类型（只解析纯数据）或升级到有类型白名单的解析器。
- 禁止处理含 `!com.mchange`、`HexAsciiSerializedMap` 字样的输入；classpath 移除 c3p0（如不需要）；JVM 加反序列化类型过滤（Java 8u121+ 过滤机制配置）。
- 检测：请求体出现 `HexAsciiSerializedMap:`、base64/hex 大块数据 + 反序列化类名；出网审计。

