---
id: web-java-expression-spel-serializationutils-deserialize-length-limit-memshell
title: SpEL 表达式长度受限：SerializationUtils.deserialize 短表达式入口 + request 体 XMLDecoder 二次加载内存马
type: scenario
domain: web
path: web/java/expression/spel
technique: spel-serializationutils-short-deserialize-second-stage-memshell
tags:
- java
- spel
- spring
- serializationutils
- deserialization
- jackson
- xmldecoder
- memshell
- length-limit
- request-body
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1116
  verified_at: '2026-12-13T04:26:46+08:00'
  notes: 已对照原文27张PPT图核对：15号图expression too long；18号图SerializationUtils.deserialize加DatatypeConverter.parseBase64Binary短表达式；19号图Spring内置Jackson；22号图RequestContextHolder取request加XMLDecoder读request体；23号图GET查询参数验证与20号图POST表单验证均响应500；24号图说明表达式调反序列化经Jackson链加载类再由XMLDecoder二次加载内存马。Jackson gadget具体构造原文未公开故confidence medium合理。未执行PoC
url: /docs/web/java/expression/spel/web-java-expression-spel-serializationutils-deserialize-length-limit-memshell/
draft: false
kb_aliases:
- SpEL 短表达式反序列化
- SerializationUtils.deserialize SpEL
- 表达式长度限制内存马
- Jackson 链加载内存马
- XMLDecoder 二次加载
- SpEL payload 缩短
---

## 一句话结论

当 SpEL 注入点限制表达式长度、直接用内存马生成器（如 jmg）产出的长 payload 会报 "expression too long" 时，可把表达式压成 `T(org.springframework.util.SerializationUtils).deserialize(T(java.xml.bind.DatatypeConverter).parseBase64Binary('<base64>'))`：用 Spring 自带的 `SerializationUtils` 在一条短表达式里触发原生反序列化，再由 Spring 内置 Jackson 等依赖构造的链加载一个"加载器"类，该类经 `RequestContextHolder` 取当前请求、用 `XMLDecoder` 解析 request 体里的 XML 触发第二阶段实例化，真正的内存马字节码全部走 request 体，不占表达式长度。

## 原理

- **SpEL 的 T() 能直达反序列化**：`T()` 可调用静态方法；`org.springframework.util.SerializationUtils.deserialize(byte[])` 内部就是对 `ObjectInputStream.readObject` 的封装。于是一段几十字符的 SpEL 表达式就能把任意原生序列化数据送进 `readObject`，不需要在表达式里展开完整利用链。
- **长度受限下的两段式结构**：表达式长度有上限时，大字节码、TemplatesImpl 结构、混淆过的内存马 payload 都塞不进去。改为：第一段（表达式）只放"反序列化入口 + base64 序列化数据"；第二段（request 体）放内存马字节码或 XML。序列化数据里的"加载器"类不携带大字节码，它在被反序列化/实例化时取当前 HTTP 请求，把 request 体交给 `java.beans.XMLDecoder.readObject()`，由 XML 描述反射创建对象、调用方法，完成第二阶段加载。
- **为什么用 Jackson**：Spring/Spring Boot 默认集成 Jackson，反序列化对象图可利用 Jackson 相关类构造加载链（该分享称"Jackson 链子加载一个类"；具体 gadget 构造未公开）。这一环也可替换为 classpath 上其它可用的原生反序列化 gadget + 二次加载类。
- **获取 request 的最短写法**：`((ServletRequestAttributes) RequestContextHolder.getRequestAttributes()).getRequest()`，一行即可，且适用于 Spring MVC 请求线程，显著缩短加载器类字节码。
- **继续缩短的手段**：去掉内存马生成器注入器的加密/混淆层；用 ASM 做字节码层优化；用 Javassist 删除/重写无用方法；表达式可放 GET 参数（URL 编码）或 POST 表单，避开部分内容型 WAF。
- **边界**：`SerializationUtils.deserialize` 只是入口，最终危害取决于 target classpath 上的 gadget 与二次加载方式；分享未给出 Jackson gadget 的具体构造，本卡记录的是"短表达式反序列化入口 + request 体二次加载"这一手法框架。

## 触发条件

- 存在 SpEL 注入点（用户输入进入 `SpelExpressionParser`/模板求值），且 `T()` 未被禁用；被禁用时需结合反射构造变体。
- 表达式长度存在上限（WAF/业务校验），常规内存马 payload 超长（回显 expression too long）。
- 目标为 Spring 环境：`spring-core` 的 `SerializationUtils`、`RequestContextHolder` 可用，且 classpath 有 Jackson（Spring Boot 默认）或其它可用反序列化 gadget。
- 反序列化发生在 HTTP 请求线程内（`RequestContextHolder` 可取到 request），request 体可控且允许较大体积。
- 攻击者能构造"加载器"类与二次载荷（内存马类/XML）。

## 利用步骤

1. 确认 SpEL 注入点与长度上限；验证 `T()` 可用、`SerializationUtils` 在 classpath（spring-core 自带）。
2. 准备第二段载荷：加载器类核心为取 request + `XMLDecoder` 解析 request 体；XML/内存马字节码走 body 通道。
3. 构造第一段：把能触发加载器类的原生序列化对象图（分享用 Jackson 相关链，可用其它 gadget 替代）序列化后 base64，拼成 `T(SerializationUtils).deserialize(T(DatatypeConverter).parseBase64Binary('...'))`。
4. 提交表达式：GET 查询参数（URL 编码）或 POST 表单均可；分享两种方式都验证过请求格式（服务端返回 JSON 错误页说明求值路径已到达）。
5. 触发后访问内存马路由或执行命令；若失败逐步缩短字节码（去混淆、ASM/Javassist、删除方法）。

## PoC

```text
POST /spel
expression=T(org.springframework.util.SerializationUtils).deserialize(T(java.xml.bind.DatatypeConverter).parseBase64Binary('<序列化数据base64>'))
```

加载器类核心（缩短写法）：

```java
javax.servlet.http.HttpServletRequest r =
  ((org.springframework.web.context.request.ServletRequestAttributes)
   org.springframework.web.context.request.RequestContextHolder.getRequestAttributes()).getRequest();
new java.beans.XMLDecoder(r.getInputStream()).readObject();
```

变体：表达式走 GET `?id=<urlencode(expression)>`；`T()` 被禁时改用反射链构造 `SerializationUtils` 调用。

## 变体与关联

- **变体（入口替代）**：若 `SerializationUtils` 被过滤，classpath 上其它反序列化封装（如 Hessian、JDK 原生 readObject 的静态封装）可替换入口，思路相同：短表达式只负责触发。
- **变体（二次加载替代）**：第二阶段可用 `ClassLoader.defineClass` 反射、`XMLDecoder`、或直接由首个 gadget 实例化内存马类；request 体也可换成请求参数/请求头传递。
- **关联**：[[web-java-deserialization-templatesimpl-stub-param-defineclass-secondload]]（反序列化 payload 长度受限时 TemplatesImpl stub + request 参数二次 defineClass，同一"两段式绕过长度限制"思想）；[[web-java-expression-spel-restricted-reflection-memshell]]（SpEL 禁用 T()/new 时的反射变体）；[[web-java-expression-spel-waf-bypass-scriptengine-reflection]]（SpEL 过滤绕过）；[[web-java-classloader-deser-jmg-abstracttranslet-behinder-memshell]]（jmg 内存马生成与 TemplatesImpl 落地）；[[web-java-expression-spel-tokenizer-control-char-javalang-short-name-waf-bypass]]（短类名/控制字符缩短表达式）。
- **边界**：目标非 Spring（无 SerializationUtils/RequestContextHolder）不成立；无可用反序列化 gadget 或二次加载手段时只有入口原语、无最终危害。

## 检测与防御

- **输入侧**：禁止用户输入进入表达式解析；过滤 `T(`、`SerializationUtils`、`parseBase64Binary`、`XMLDecoder`、`RequestContextHolder` 等关键字组合；表达式长度上限只能作为辅助，不能当安全边界。
- **反序列化侧**：类白名单/对象输入过滤（Spring 反序列化防护、Jackson 白名单/polymorphic typing 限制）；移除不必要 gadget 依赖。
- **运行侧**：RASP 监控 `XMLDecoder.readObject`、`ObjectInputStream.readObject`、`defineClass` 的调用栈；告警反序列化栈中的类加载与 XMLDecoder 调用。
- **响应**：确认后排查内存马注册点（Controller/Filter/Listener）、轮换凭据，重启并审计对应 SpEL 入口。
