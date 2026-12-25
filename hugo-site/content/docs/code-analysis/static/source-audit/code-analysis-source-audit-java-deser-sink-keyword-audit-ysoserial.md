---
id: code-analysis-source-audit-java-deser-sink-keyword-audit-ysoserial
title: Java 反序列化白盒审计：按 7 类解析 sink 关键词（ObjectInputStream.readObject/readUnshared、XMLDecoder.readObject、Yaml.load、XStream.fromXML、ObjectMapper.readValue、JSON.parseObject）定位输入点 → 查 classpath 危险库 → 有则 ysoserial 选链复现
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: java-deser-sink-keyword-source-audit
tags:
- java
- deserialization
- source-audit
- whitebox
- sink
- ysoserial
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1477
  verified_at: '2026-12-21T16:01:11+08:00'
  notes: 已对照原文正文核对（原文图片未抓取到，卡内未依赖图片细节）：7 类 sink 函数清单、业务场景、危险库版本清单、黑名单类、白盒四步流程与原文一致；PoC 中 grep/ysoserial 命令为等价示例并已标注；路径 code-analysis/static/source-audit 合法；无 CVE、原文无版本信息未设 affected_versions；查重候选均为其他白盒/SAST 卡，非同链。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-java-deser-sink-keyword-audit-ysoserial/
draft: false
kb_aliases:
- Java 反序列化白盒检测
- 反序列化入口审计
- readObject 搜索
- XMLDecoder.readObject
- Yaml.load
- XStream.fromXML
- ObjectMapper.readValue
- JSON.parseObject
- 危险库判定 ysoserial
---

## 一句话结论

拿到 Java 源码做反序列化审计时，先按反序列化解析函数清单全局检索输入点——`ObjectInputStream.readObject` / `ObjectInputStream.readUnshared`、`XMLDecoder.readObject`、`Yaml.load`、`XStream.fromXML`、`ObjectMapper.readValue`、`JSON.parseObject`——并重点覆盖「导入模板文件、网络通信、数据传输、日志格式化存储、对象落盘或 DB 存储」等业务板块；定位入口后再看应用 classpath 是否带 commons-collections 等危险库：有就用 ysoserial 选链复现，没有就回到命令/代码执行区域查程序员自己的 readObject 等缺陷。

## 原理

- **为什么搜这些方法**：它们都是「把不可信字节/文本还原成对象并可能触发回调」的入口——原生反序列化（`ObjectInputStream.readObject`/`readUnshared`，`readUnshared` 还额外禁止后续引用同一对象）、XML 转对象（`XMLDecoder.readObject` 解析 XML 并调用 setter）、YAML（`Yaml.load`）、XStream（`fromXML`）、Jackson（`ObjectMapper.readValue`，开默认类型时危险）、fastjson（`JSON.parseObject`，开 autotype 时危险）。审计时先找到「解析发生在哪」，再谈 gadget。
- **为什么盯这些业务场景**：原文指出反序列化操作一般出现在导入模板文件、网络通信、数据传输、日志格式化存储、对象数据落磁盘或 DB 存储等业务；这些位置接收方往往把外部输入直接 `readObject`/解析。
- **危险库判定（原文清单示例）**：commons-fileupload 1.3.1、commons-io 2.4、commons-collections 3.1、commons-logging 1.2、commons-beanutils 1.9.2、slf4j-api 1.7.21、mchange-commons-java 0.2.11、commons-collections 4.0、c3p0 0.9.5.2、bsh 2.0b5、groovy 2.3.9、spring-aop 4.1.4.RELEASE——classpath 中出现这些（ysoserial 支持的库）才谈得上客户端 gadget 链。
- **为什么还要看「命令/代码执行区」**：没有危险库时，漏洞只能来自开发者自己写的 `readObject`/`readResolve` 等逻辑（例如重写 `readObject` 里直接 `Runtime.exec`，或 `resolveClass` 黑名单被绕过）；黑名单类控制本身也常被绕过（原文举出反序列化防护软件禁用的 `InvokerTransformer`、`InstantiateTransformer`、`ConvertedClosure`、`MethodClosure`、`ObjectFactory`、`TemplatesImpl` 等黑名单类），审计遇到黑名单过滤代码多半能找漏网之鱼。
- **POP Gadgets**：gadget 链是「从现有运行环境中找一串对象调用关系，接上用户可控的序列化数据即触发执行」的利用链（Property-Oriented Programming），思路对照 ysoserial 源码逐链跟进。

## 触发条件

- 持有目标 Java 源码/字节码，可全局检索并看依赖（pom/gradle/lib 目录）。
- 存在可达的反序列化入口（上列方法之一且数据来自外部）。
- classpath 有危险库，或自研反序列化逻辑有缺陷。

## 利用步骤

1. **静态找输入点**：在源码里全局搜下列函数（`类名.方法名`）：
   ```text
   ObjectInputStream.readObject
   ObjectInputStream.readUnshared
   XMLDecoder.readObject
   Yaml.load
   XStream.fromXML
   ObjectMapper.readValue
   JSON.parseObject
   ```
   并重点看导入模板文件、网络通信、数据传输、日志格式化存储、对象落盘/DB 存储等业务模块。
2. **判定危险库**：看 classpath / 依赖清单是否含 commons-collections、commons-beanutils、groovy、c3p0、bsh、spring-aop 等 ysoserial 可用的库（原文给出上列版本清单作示例）。
3. **无危险库**：审查命令/代码执行区与自研的 `readObject`/`readResolve`/`readExternal`（如 readObject 里直接执行命令、`resolveClass` 校验可被绕过），以及黑名单类控制的漏网之鱼。
4. **有危险库**：按库选 ysoserial 链（如 CommonsCollections 系列、Groovy1 等），构造 payload 复现；按链在 ysoserial 源码里逐段跟到 `Runtime.exec` 等最终 sink。

## PoC

```text
# 1) 全局搜 sink 关键词（IDE Regex / grep）
grep -rnE "ObjectInputStream\.(readObject|readUnshared)|XMLDecoder\.readObject|Yaml\.load|XStream\.fromXML|ObjectMapper\.readValue|JSON\.parseObject" src/

# 2) 看依赖里是否含危险库
grep -riE "commons-collections|commons-beanutils|c3p0|groovy|bsh|spring-aop|c3p0" pom.xml build.gradle

# 3) 有危险库 → ysoserial 生成 payload 复现（示例）
java -jar ysoserial.jar CommonsCollections1 "calc.exe" > payload.bin
```

原文漏洞 demo 的最小形态（自研 readObject 触发）：

```java
class UnsafeClass implements Serializable {
    public String name;
    private void readObject(java.io.ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        Runtime.getRuntime().exec("calc.exe");
    }
}
```

## 变体与关联

- 关联 [[web-java-deserialization-serialized-traffic-identification-signatures]]：黑盒侧（无源码）用 `sr`+类名 / `rO0A` / `AC ED 00 05` / Content-Type 识别序列化流量；本卡是白盒侧（有源码）的入口定位。
- 关联 [[code-analysis-vuln-discovery-java-deser-three-source-points]]：gadget 挖掘的 source 点（readObject/readResolve/readExternal）；本卡是审计时找「解析入口」。
- 关联 [[code-analysis-source-audit-java-rmi-jrmp-deserialization-sink-map]]：RMI/JRMP 场景的 sink 定位图。
- 关联 [[code-analysis-sast-codeql-deserialization-named-method-sink]]：CodeQL 自动化定位反序列化 sink。
- 变体：sink 列表可扩展到 `Hessian`、`Kryo`、`Fastjson autoType` 等入口；危险库判定可结合 `mvn dependency:tree` / ysoserial 支持列表；黑名单绕过见各 gadget 卡。

## 检测与防御

- 防御：对不可信输入避免直接 `ObjectInputStream.readObject`；必须用时上白名单（重写 `resolveClass`、SerialKiller、`ValidatingObjectInputStream`、JDK9+ `ObjectInputFilter`），黑名单只适合第三方公共库这类无法预知调用方的场景（且需随新 payload 更新）。
- 检测/审计：CI 中按上列 sink 关键词与危险库依赖做静态规则；关注 `readObject` 仅做黑名单/仅禁少数类的写法（易绕过）。
