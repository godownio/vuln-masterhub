---
id: code-analysis-sast-ql-contenttypehandler-toobject-flowsource-unsafe-deserialization
title: LGTM/QL 自定义 FlowSource 检测框架封装的反序列化：以 ContentTypeHandler.toObject 首参作污点源 flowsTo UnsafeDeserializationSink（检出 Struts CVE-2017-9805）
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: ql-contenttypehandler-toobject-flowsource-unsafe-deserialization
tags:
- codeql
- ql
- lgtm
- sast
- java
- deserialization
- taint-tracking
- source-definition
- struts2
- false-negative
cve:
- CVE-2017-9805
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T06:41:16+08:00'
  notes: 已对照原文核对：标准不安全反序列化查询盲区说明、ContentTypeHandler/ToObjectDeserializer/ContentTypeHandlerInput 三个 QL 类与主查询、flowsTo 用法及原文第 64 行 UnsafeDeserializationSink 说明均逐字一致；原文因漏洞严重未披露 exp，本卡为检测建模卡；未运行 QL
url: /docs/code-analysis/static/sast/code-analysis-sast-ql-contenttypehandler-toobject-flowsource-unsafe-deserialization/
draft: false
kb_aliases:
- LGTM QL 自定义查询
- ContentTypeHandler.toObject 污点源
- FlowSource 自定义数据源
- UnsafeDeserializationSink
- QL 检测 Struts 反序列化
- CVE-2017-9805 静态检测
---

## 一句话结论

当 Java 框架（如 Apache Struts 的 REST 插件）把用户输入的反序列化藏在自定义接口方法里时，标准的「不安全反序列化」QL 查询因为 source 覆盖不到而漏报；在 LGTM（QL）中自定义一个 `FlowSource`——用 `hasQualifiedName("org.apache.struts2.rest.handler","ContentTypeHandler")` 定位接口、用 `getSignature = "toObject(java.io.Reader,java.lang.Object)"` 定位实现方法、把该方法第一个参数的访问（`des.getParameter(0).getAnAccess() = this`）声明为污点源——再以 `source.flowsTo(UnsafeDeserializationSink)` 查询，即可定位流到不安全反序列化 sink 的路径（文章用此查询在 Struts 上得到精确结果并报告，即 CVE-2017-9805）。

## 原理

- **背景**：LGTM 用专门设计的查询语言 QL 识别代码风险；其 Java「不安全反序列化」标准查询把来自 http 请求或 socket 的未净化数据作为 source，经 DataFlow 库（污点追踪）跟踪到反序列化方法 sink。`IOUtils.copy(remoteUserInput, output)` 之类单纯复制数据的调用会保留污点。
- **盲区**：Apache Struts 用 `ContentTypeHandler` 接口处理请求体，接口定义为 `void toObject(Reader in, Object target)`；该接口的每个实现类都会把收到的数据反序列化为 Java 对象。标准查询不把 `toObject` 的入参识别为远程 source，因此这类路径不在结果中。
- **自定义 source 三步（原文 QL）**：
  1. 接口：`class ContentTypeHandler extends Interface { ContentTypeHandler() { this.hasQualifiedName("org.apache.struts2.rest.handler", "ContentTypeHandler") } }`；
  2. 方法：`class ToObjectDeserializer extends Method { ToObjectDeserializer() { this.getDeclaringType().getASupertype*() instanceof ContentTypeHandler and this.getSignature = "toObject(java.io.Reader,java.lang.Object)" } }`——`getASupertype*()` 匹配所有以 `ContentTypeHandler` 为直接/间接超类的实现类；
  3. 流源：`class ContentTypeHandlerInput extends FlowSource { ContentTypeHandlerInput() { exists(ToObjectDeserializer des | des.getParameter(0).getAnAccess() = this) } }`——把 `toObject` 第 0 个参数对应的表达式（`Reader in`）标为污点源；QL 规定 FlowSource 必须是表达式，所以取参数的 access 而不是参数本身。
- **查询组合**：sink 直接复用标准查询里的 `UnsafeDeserializationSink` 定义（原文称在标准查询第 64 行，复制到查询控制台即可）；主查询为 `from ContentTypeHandlerInput source, UnsafeDeserializationSink sink where source.flowsTo(sink) select source, sink`，`flowsTo` 即 QL DataFlow 的污点流向判断。
- **为什么有效/何时失效**：source 定义在框架接口实现的入口参数上，DataFlow 会继续追踪该参数在实现方法内的传递，直到流入 `readObject`/XStream 等反序列化 sink 形成路径；文章在 Struts 项目上跑出精确结果并证明是可远程触发的 RCE，修复后对原项目再跑不再有结果。该查询只匹配 `toObject(Reader,Object)` 这一签名，接口/签名变化需同步调整；`FlowSource`/`flowsTo` 属 LGTM 旧版 QL API，新版 CodeQL 需改写为 `DataFlow::Source`/污点追踪配置的等价写法。

## 触发条件

- 目标 Java 项目用 Struts（或类似框架）把请求体反序列化封装在框架接口实现（如 `ContentTypeHandler.toObject(Reader,Object)`）中，标准「不安全反序列化」查询的远程 source 覆盖不到。
- 能为目标代码建 LGTM/QL 数据库（lgtm.com 项目或本地 CodeQL 数据库）并在查询控制台编辑自定义 QL。
- 能引用标准查询里的 `UnsafeDeserializationSink`（或自行定义等价的 sink 谓词）。
- 漏洞未被修复（原文说明修复后该查询在原项目不再产生结果）。

## 利用步骤

1. 打开标准「不安全反序列化」Java QL 查询，确认其 source 只覆盖常规远程输入，无法识别 `ContentTypeHandler.toObject` 的入参。
2. 按原文在查询中写入接口类 `ContentTypeHandler`、方法类 `ToObjectDeserializer`（`getASupertype*() instanceof ContentTypeHandler` + `getSignature = "toObject(java.io.Reader,java.lang.Object)"`）、流源类 `ContentTypeHandlerInput extends FlowSource`（`des.getParameter(0).getAnAccess() = this`）。
3. 复制标准查询的 `UnsafeDeserializationSink` 定义，写主查询：

```ql
from ContentTypeHandlerInput source, UnsafeDeserializationSink sink
where source.flowsTo(sink)
select source, sink
```

4. 在目标项目上运行（原文运行后得到一个精确结果，证明是真正的远程代码执行漏洞，随后报告给 Struts 安全团队；作者表示因漏洞严重删除了细节/exp，几周后补充）。
5. 对结果做人工确认：核对 source 到 sink 的路径确实对应可被请求触发的反序列化处理，再评估危害。

## PoC

```ql
/** The ContentTypeHandler Java class in Struts **/
class ContentTypeHandler extends Interface {
  ContentTypeHandler() {
    this.hasQualifiedName("org.apache.struts2.rest.handler", "ContentTypeHandler")
  }
}

/** The method `toObject` */
class ToObjectDeserializer extends Method {
  ToObjectDeserializer() {
    this.getDeclaringType().getASupertype*() instanceof ContentTypeHandler and
    this.getSignature = "toObject(java.io.Reader,java.lang.Object)"
  }
}

/** Mark the first argument of `toObject` as a dataflow source **/
class ContentTypeHandlerInput extends FlowSource {
  ContentTypeHandlerInput() {
    exists(ToObjectDeserializer des |
      des.getParameter(0).getAnAccess() = this
    )
  }
}

from ContentTypeHandlerInput source, UnsafeDeserializationSink sink
where source.flowsTo(sink)
select source, sink
```

## 变体与关联

- 新版 CodeQL 对照：[[code-analysis-sast-codeql-deserialization-named-method-sink]]（用 Serializable 入口 + 方法名匹配 sink + `RemoteFlowSource` 的 TaintTracking 配置）、[[code-analysis-sast-codeql-struts-ognl-taint-modeling]]（Struts OGNL 的 source/sink 与字段跨函数污点桥接）；本卡是“用 FlowSource 把框架接口方法参数声明为源”的 QL 思路。
- 通用化：把任意框架入口接口方法的首个 `Reader`/`InputStream`/`String` 参数（或基类、注解）定义为 FlowSource，再 `flowsTo` 既有的反序列化/命令执行/SQL 等 sink；同一结构也可反查 sink 定义。
- 漏洞本体（Struts S2-052 REST XML/XStream 反序列化 RCE，CVE-2017-9805）的利用链见 [[web-java-framework-struts2-s2-052-rest-xstream-xml-rce]]，本卡只讲静态检测建模，不含 exp。
- 边界：仅匹配 `toObject(java.io.Reader,java.lang.Object)` 签名；`FlowSource`/`flowsTo` 为 LGTM 旧 API；若标准 sink 定义版本不同需同步。

## 检测与防御

- 防守方/审计方：为内部框架维护“接口入口参数 → 污点源”的 QL/CodeQL 模型，纳入 CI 扫描；把 `ContentTypeHandler` 这类封装反序列化的接口实现加入 sink 审计清单，与 `ObjectInputStream.readObject` 等原生 sink 一同关注。
- 开发方：不要将不可信请求体交给默认反序列化的 `ContentTypeHandler` 实现；升级到修复版本（原文提到受影响的 Apache Struts 2.5.13 的修复公告），并对 XStream 等反序列化组件启用类白名单。
- 说明：查询 0 结果可能只是 source 模型未覆盖（如本卡之前的标准查询），并非不存在漏洞；需要用已知漏洞样本回归查询质量。
