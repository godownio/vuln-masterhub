---
id: code-analysis-sast-codeql-jfinal-controller-getter-source
title: CodeQL path-injection 漏报 JFinal 应用：自定义 RemoteFlowSource 匹配 Controller/BaseController 的 get 前缀 getter
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-jfinal-controller-getter-remote-flow-source
tags:
- codeql
- sast
- java
- jfinal
- taint-tracking
- remote-flow-source
- path-injection
- false-negative
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1082
  verified_at: '2026-12-12T17:51:57+08:00'
  notes: 已对照全文与全部27张图核对：图08 webapps 根 a.txt 写入结果；图09/12 save() 中 getPara(res_path/dirs/file_name)与 getRequest().getParameter(file_content)及 FileUtils.writeString；图13 writeString 内 FileOutputStream(file) sink；图14/26 官方 ThreatModelFlowSource Quick Evaluation 仅19个 Servlet/holder 命中(getParameter/getHeader/getRequestURL/getParameterMap/getReader)，无 JFinal getPara；图15/24 Controller 与 BaseController 的 get 前缀 getter 列表；图16/17 JfinalSource 匹配 com.jfinal.core.Controller + get 前缀，Quick Evaluation 124 results；图18 官方查询经自定义 source 后检出 TemplateController.save 的 getPara->new File->writeString 流(第2行高亮)；图19-27 柚屿i查询的 OfCmsSource 四声明类型(BaseController/Controller/HttpServletRequest/ApiBase)、new File sink 与结果。卡中 RemoteFlowSource 子类 PoC、get 前缀局限、BaseController/ApiBase 追加声明类型与原文一致。无比赛名/URL/作者泄漏字段；affected_versions 不适用未填；dedup 判 new 成立(最高 related 0.8902 为 Controller 接口作 sink 卡)。未验证点：未在本地 CodeQL 环境复跑查询；原文作者查询的 OfCmsSource MethodAccess 旧式 Configuration 未在卡中完整复述，但已在原理与变体中覆盖其建模要点。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-jfinal-controller-getter-source/
draft: false
kb_aliases:
- CodeQL JFinal source
- JfinalSource
- Controller getPara 污点源
- path-injection 漏报框架 getter
- 框架 getter 建模为 source
---

## 一句话结论

用 CodeQL 官方 path-injection 查询审计基于 JFinal 的 Java 应用时，`Controller.getPara`、项目自建 `BaseController`/`ApiBase` 的 getter 等框架封装的请求参数不会被 `ThreatModelFlowSource` 识别（官方源只覆盖 Servlet/Spring 等已知模型），导致 `TemplateController.save` 里 `getPara("file_name") -> new File -> FileUtils.writeString` 的路径穿越写入漏报；自定义一个 `RemoteFlowSource` 子类，按声明类型与方法名前缀 `get` 匹配这些 getter 调用并加入 source，即可检出该流。

## 原理

- **官方 source 的覆盖边界**：CodeQL 官方 path-injection 的 `TaintedPathConfig.isSource` 写作 `source instanceof ThreatModelFlowSource`。`ThreatModelFlowSource` 由库模型/框架模型构成，Servlet 的 `getParameter`/`getHeader`/`getRequestURL`、Spring 参数等会被标注为远程源；而 JFinal 的 `Controller.getPara(name)` 只是普通 Java 方法，库模型不知道它内部调用了 `request.getParameter`，因此污点不会从它开始。
- **框架 getter 的封装模式**：JFinal 应用通常把请求参数读取全部封装成 getter：`getPara`、`getParaMap`、`getParaJson`、`getParamsMap` 等；业务 Controller 继承 `Controller` 或项目自建的 `BaseController`，代码里看不到 Servlet API。污点值从 getter 返回值流向 `new File`/文件写入等 sink，只有把 getter 调用本身声明为 source，CodeQL 才能从这里起步。
- **匹配方式**：`MethodCall.getMethod().getDeclaringType*().hasQualifiedName("com.jfinal.core", "Controller")` 用于匹配声明在框架 Controller 上的方法（子类继承调用时方法声明仍指向父类）；对项目自建 `BaseController`、API 侧 `ApiBase` 等要分别追加 `hasQualifiedName`；`getName().substring(0, 3) = "get"` 覆盖 `getPara*`、`getParamsMap` 等 getter。`this.asExpr() = method` 表示把该调用表达式本身作为源节点。
- **加入查询**：自定义 config 的 `isSource` 改为 `source instanceof ThreatModelFlowSource or source instanceof JfinalSource`（或直接以更宽的 `RemoteFlowSource` 为源，但要评估误报）。扩展后 Quick Evaluation 从官方源的少量 Servlet 命中扩展到 124 个 JFinal getter 调用，官方查询随即检出 `save()` 的 `file_name -> new File -> writeString`。
- **sink 侧配合**：官方 path-injection 用 `TaintedPathSink`（`sinkNode(this, "path-injection")`）建模 sink；若 `FileUtils.writeString` 未被官方模型覆盖，可自定义 `ClassInstanceExpr` 中 `new java.io.File` 的构造参数为 sink。但 `new File` 在正常代码中大量出现，需结合参数是否来自可控 getter、是否拼接 `../`、是否有规范化校验来筛选，否则误报较多。
- **为什么有效**：漏报的根因是「框架封装 + 官方模型未覆盖」，不是污点传播本身断了；补上框架 getter 这个源起点后，默认污点传播即可覆盖 `String` 返回、`new File` 构造参数与写文件调用。局限是 `get` 前缀会命中 `getClass`、`getUser` 等非请求参数方法，需要用声明类型和人工 triage 收敛。

## 触发条件

- 已为目标工程生成 CodeQL Java 数据库，查询使用官方 path-injection 或自定义污点配置。
- 目标使用 JFinal 或类似框架（`Controller`/`BaseController`/`ApiBase` 封装 `getPara*` getter），官方 `ThreatModelFlowSource` 未覆盖这些 getter。
- sink 为 `new File`、`FileUtils.writeString`、路径拼接等 path-injection 相关节点。
- 查询结果需要人工核验路径是否可穿越、是否有规范化（`getCanonicalPath`/白名单）拦截。

## 利用步骤

1. 先跑官方 path-injection 查询，用 Quick Evaluation 查看 `ThreatModelFlowSource` 的命中；确认结果只有 Servlet API（`getParameter`/`getHeader`/`getRequestURL` 等），没有 JFinal 的 `getPara`。
2. 编写 `JfinalSource extends RemoteFlowSource`：匹配 `com.jfinal.core.Controller` 声明类型 + 方法名前缀 `get`；对项目自建 `BaseController`、`ApiBase` 等分别追加声明类型。
3. 在自定义 config 的 `isSource` 中加入 `source instanceof JfinalSource`，重新运行查询；观察目标 Controller 的 getter 到 `new File`/写文件 sink 的流。
4. 人工验证：跟踪 `getPara("file_name")` 是否进入 `new File(pathFile, fileName)` 且无规范化；构造 `file_name=../../../../a.txt` 之类的请求，确认文件落到模板目录之外（如 Web 根）。
5. 若官方 sink 未覆盖写文件方法，补充 `new File` 构造参数 sink；最后用 `path-problem`/Path Explorer 逐跳核对，排除 `getClass` 等误报。

## PoC

```ql
import java
import semmle.code.java.dataflow.FlowSources

private class JfinalSource extends RemoteFlowSource {
  JfinalSource() {
    exists(MethodCall method |
      method.getMethod().getDeclaringType*().hasQualifiedName("com.jfinal.core", "Controller") and
      method.getMethod().getName().substring(0, 3) = "get" and
      this.asExpr() = method
    )
  }
  override string getSourceType() { result = "JfinalSource" }
}
```

```ql
// 在自定义配置中把框架 getter 与官方威胁模型源并列
predicate isSource(DataFlow::Node source) {
  source instanceof ThreatModelFlowSource or source instanceof JfinalSource
}
```

```ql
// 可选：官方 sink 未覆盖时，用 new java.io.File 的构造参数作 sink
class FileConstruct extends ClassInstanceExpr {
  FileConstruct() { this.getConstructor().getDeclaringType*().hasQualifiedName("java.io", "File") }
}
predicate isSink(DataFlow::Node sink) {
  exists(FileConstruct fc | sink.asExpr() = fc.getAnArgument())
}
```

```text
# 验证用请求（授权测试）
POST /admin/cms/template/save.json
res_path=/&dirs=/&file_name=../../../../a.txt&file_content=test
```

## 变体与关联

- 变体：其他把 `request.getParameter` 封装成 getter 的框架（自研 MVC、JFinal 派生框架）都可用同样方式按声明类型 + 方法名前缀建模；也可用 `dataExtensions` 的 `sourceModel` 把框架 getter 标注为远程源，便于复用。
- 变体：source 可放宽到 `RemoteFlowSource` 或 `ActiveThreatModelSource` 以覆盖更多库模型，但需评估误报。
- 关联：官方 source 覆盖差异（`ActiveThreatModelSource` vs `SpringRequestMappingParameter`）见 [[code-analysis-sast-codeql-active-threat-model-source-coverage]]；框架 source + 字段跨函数传播的 Struts 建模见 [[code-analysis-sast-codeql-struts-ognl-taint-modeling]]；path-injection sink/guard 与 AdditionalTaintStep 补边见 [[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]；dataExtensions 补模型见 [[code-analysis-sast-codeql-custom-taint-steps]]。
- 关联：被本查询检出的具体 CMS 模板保存路径穿越写文件链见 [[web-generic-file-inclusion-ofcms-template-read-write-path-traversal]] 与 [[web-generic-csrf-ofcms-template-save-arbitrary-file-write]]。
- 边界：目标不是 JFinal/框架 getter 已被官方模型覆盖、sink 方法不在模型内且未自定义、或代码在 getter 之后做了规范化/白名单校验时，本查询会漏报或误报。

## 检测与防御

- 对 SAST 团队：为内部框架维护 CodeQL source/sink 模型（`RemoteFlowSource` 子类或 `dataExtensions`），定期用 Quick Evaluation 对比官方 `ThreatModelFlowSource` 的覆盖；把「框架 getter 是否被建模」纳入查询质量检查。
- 对开发：请求参数 getter 不应直接参与文件路径拼接；使用 `getCanonicalPath` 校验目标路径必须位于允许的根目录内，拒绝 `..`、绝对路径与符号链接。
- 对审计：遇到官方查询 0 结果但代码明显可疑时，先验证 source 覆盖，再怀疑污点传播；用 Partial flow/Path Explorer 定位断点。
- 对防御：文件写入接口增加后缀白名单、路径规范化与目录包含校验；模板/上传目录与 Web 可执行目录分离。
