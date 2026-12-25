---
id: code-analysis-sast-codeql-fastjson-unsafe-use-sca-triage
title: CodeQL 判定 fastjson 不安全使用 + SCA 三条件定级：版本、外部输入 sink 与 gadget 链
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-fastjson-unsafe-use-sca-three-condition-triage
tags:
- codeql
- sast
- java
- fastjson
- deserialization
- sca
- taint-tracking
- triage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:44:06+08:00'
  notes: 已对照原文与图 11 核对：FastJsonParseMethod=JSON.parse/parseObject、UnSafeFastJsonSink 取第 0 参数、RemoteFlowSource 污点配置、setSafeMode 视为安全用法、三条件（不安全版本/外部输入进入不安全 API/classpath gadget 链）与 SCA 分工均与原文一致；查询结果 Fastjson.java:23 命中与图 11 相符。卡片补充的 fastjson2/运行时配置误报局限属合理说明。图 01 全黑、12 为公众号二维码，无影响。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-fastjson-unsafe-use-sca-triage/
draft: false
kb_aliases:
- fastjson 不安全使用检测
- CodeQL fastjson parseObject
- setSafeMode 安全判定
- 反序列化三条件
- SCA 结合 SAST
---

## 一句话结论

项目里出现 `JSON.parse/parseObject` 不等于可利用：先用 CodeQL 污点查询找出“外部输入进入 fastjson 反序列化且未启用 safeMode”的调用点，再用 SCA 判断 fastjson 版本是否不安全、classpath 是否存在利用链，三个条件同时满足才升级为可利用风险，避免把安全用法和内部数据误报成漏洞。

## 原理

- fastjson 反序列化风险成立需要三个条件：①依赖版本存在 autoType/黑名单绕过等不安全行为；②业务用不安全 API 反序列化外部可控数据；③运行 classpath 中存在可用的 gadget 链。单独任何一条都不足以证明可利用。
- 条件①③属于依赖与运行时信息，交给 SCA/依赖清单与 gadget 扫描；条件②属于代码语义问题，交给 CodeQL。
- CodeQL 模型：把 `com.alibaba.fastjson.JSON` 的 `parse`/`parseObject` 定义为危险方法（FastJsonParseMethod）；把调用了 `ParserConfig.setSafeMode` 的上下文视为安全用法（fastJsonLooksSafe）；`UnSafeFastJsonSink` 取危险方法调用的第 0 个参数（被反序列化的字符串/字节）。
- 污点查询写法：`TaintTracking::Configuration` 的 `isSource` 用 `RemoteFlowSource`（框架请求参数、Servlet API 等远程输入），`isSink` 用 `UnSafeFastJsonSink`，`hasFlowPath` 命中即“外部输入流向不安全 fastjson 解析”。
- 结果 triage：逐个查看命中方法的来源（@RequestBody、Request 参数、上传文件内容等）、是否在调用前设置了 safeMode/autoType 白名单、以及该接口是否真实对外；再结合 SCA 的版本结论与 classpath gadget 结果定级。
- 局限：查询只覆盖 `com.alibaba.fastjson.JSON` 的 parse/parseObject，fastjson2、`JSONObject.parse`、第三方封装、Jackson/Gson 等需要单独建模；safeMode 的判定是语法级，运行时通过配置类/环境变量开启的情况会误报。

## 触发条件

- 目标为 Java 项目，依赖 fastjson（1.x 或 2.x），能构建 CodeQL 数据库并运行 SCA。
- 有远程输入入口（Controller/Filter/Listener）与可审计的反序列化调用。
- 能获取完整依赖清单与 classpath（用于 gadget 链排查）。

## 利用步骤

1. 建 CodeQL Java 数据库，导入官方 Java 安全库与 fastjson 模型。
2. 自定义 `FastJsonParseMethod`、`FastJsonSetSafeMode`、`UnSafeFastJsonSink` 与污点配置（见 PoC）。
3. 运行查询，得到“source→sink”的 path-problem 结果，记录调用点、来源类型与代码位置。
4. 对每个命中点人工确认：来源是否外部可控、是否在解析前启用 safeMode/autoType 白名单、返回值是否被使用。
5. 用 SCA/`mvn dependency:tree` 确认 fastjson 版本是否落在不安全区间；用 gadget 扫描（ysoserial 链检测、依赖分析）确认 classpath 是否有可用链。
6. 三条件同时满足的接口作为高风险项，构造真实请求验证（授权范围内）；任一条件不满足则降级为“编码规范问题”。

## PoC

```ql
class UnsafeFastJsonSinkConfig extends TaintTracking::Configuration {
  UnsafeFastJsonSinkConfig() { this = "UnsafeFastJsonConfig" }
  override predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }
  override predicate isSink(DataFlow::Node sink) { sink instanceof UnSafeFastJsonSink }
}

class UnSafeFastJsonSink extends DataFlow::ExprNode {
  UnSafeFastJsonSink() { unsafeFastjson(_, this.getExpr()) }
  MethodAccess getMethodAccess() { unsafeFastjson(result, this.getExpr()) }
}

predicate unsafeFastjson(MethodAccess ma, Expr sink) {
  exists(Method m | m = ma.getMethod() |
    m instanceof FastJsonParseMethod and
    not fastJsonLooksSafe() and
    sink = ma.getArgument(0)
  )
}

from DataFlow::PathNode source, DataFlow::PathNode sink, UnsafeFastJsonSinkConfig conf
where conf.hasFlowPath(source, sink)
select sink.getNode().(UnSafeFastJsonSink).getMethodAccess(), source, sink,
  "Unsafe fastjson deserialization of $@.", source.getNode(), "user input"
```

```text
# SCA 侧补充（示例，按实际依赖管理工具）
mvn dependency:tree | grep -i fastjson   # 确认版本
# 再核对该版本是否受 autoType 相关 CVE 影响，并确认 classpath 是否含可用 gadget
```

## 变体与关联

- fastjson2 的 API 与 safeMode 行为不同，需要另外定义 `com.alibaba.fastjson2.JSON` 的方法模型。
- 若项目全局调用 `ParserConfig.getGlobalInstance().setSafeMode(true)`，需将其识别为 sanitizer，否则整片误报。
- 与 [[code-analysis-sast-codeql-custom-taint-steps]] 组合：第三方封装导致断链时补充 taint step。
- 与 [[code-analysis-sast-codeql-active-threat-model-source-coverage]] 组合：用 ActiveThreatModelSource 扩大 source 覆盖，避免只识别注解参数。
- 与 [[code-analysis-vuln-discovery-javalang-ast-fastjson-jndi-gadget-scanner]] 互补：后者扫 gadget 链，本卡做“业务是否不安全使用”的入口判定。

## 检测与防御

- 依赖治理：升级 fastjson 到安全版本或迁移 fastjson2，SCA 门禁阻断不安全版本。
- 代码规范：禁止对外部输入使用 parse/parseObject，必要时显式指定目标类型（expectClass）并开启 safeMode。
- SAST：把本查询纳入 CI，对新增的外部输入→fastjson 数据流直接告警；结合运行时 RASP 监控反序列化异常类加载。
