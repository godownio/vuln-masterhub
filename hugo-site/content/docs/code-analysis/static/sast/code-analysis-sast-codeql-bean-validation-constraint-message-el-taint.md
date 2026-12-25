---
id: code-analysis-sast-codeql-bean-validation-constraint-message-el-taint
title: CodeQL 追踪 Bean Validation 消息 EL 注入：source 取 ConstraintValidator.isValid 首参、sink 取 buildConstraintViolationWithTemplate 首参，补 getter/keySet/HashSet/retainAll 集合传播边后才报出
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-bean-validation-el-taint-collection-taint-steps
tags:
- codeql
- sast
- taint-tracking
- additional-taint-step
- java
- bean-validation
- el-injection
- collections
- source-sink
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V999
  verified_at: '2026-11-22T00:20:56+08:00'
  notes: 已对照原文核对：source 建模 Interface ConstraintValidator + overridesOrInstantiates* + isValid 首参 asParameter、sink 建模 ConstraintValidatorContext 子类型 buildConstraintViolationWithTemplate 首参、四类 AdditionalTaintStep(getter get%/Map.keySet/HashSet 构造/Collection.retainAll)、explorationLimit 4 均与原文 QL 一致；图 01(0 results)/图 02(1 result，路径 SchedulingConstraintSetValidator.java:56→68)与原文第二版命中一致。卡内 PoC 将原文 MapKeySetCall/HashSetConstructorCall 辅助类合并为直接 MethodAccess 判断，语义等价属简化。无 CVE、无 affected_versions、无 sources/URL。dedup：与 additionaltaintstep-partialflow、CodeQL Struts/Spring/Log4j 等卡 verdict=related，补边清单与 JSR-380 source/sink 为新增内容，非重复。未运行查询。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-bean-validation-constraint-message-el-taint/
draft: false
kb_aliases:
- CodeQL Bean Validation 污点
- ConstraintValidator source
- buildConstraintViolationWithTemplate sink
- keySet/retainAll taint step
- AdditionalTaintStep 集合传播
- CodeQL EL 注入挖掘
---

## 一句话结论

用 CodeQL 排查 JSR-380 自定义校验器里的 EL 注入时，source 应定义为 `javax.validation.ConstraintValidator` 接口 `isValid` 实现的首个参数（`Interface` + `overridesOrInstantiates*`），sink 定义为 `ConstraintValidatorContext` 子类型上 `buildConstraintViolationWithTemplate` 的第一个实参；默认污点传播遇到 `getSoftConstraints()`、`keySet()`、`new HashSet<>(...)`、`retainAll(...)` 这类包装调用会断链导致零结果，需要按调用形态补四条 `TaintTracking::AdditionalTaintStep`（getter、Map.keySet、HashSet 构造、Collection.retainAll），第二次运行才能报出 `Container` 约束键到错误消息模板的完整路径。

## 原理

- **source 建模**：`ConstraintValidator` 是泛型接口，`isValid(T, ConstraintValidatorContext)` 的实现类才是真实入口。用 `class TypeConstraintValidator extends Interface { hasQualifiedName("javax.validation","ConstraintValidator") }` 与 `overridesOrInstantiates*(any(TypeConstraintValidator t).getIsValidMethod())` 找到所有实现方法，再以 `DataFlow::Node.asParameter() = isValidMethod.getParameter(0)` 作为 source（并用 `fromSource()` 排除依赖库代码）。
- **sink 建模**：`ConstraintValidatorContext.buildConstraintViolationWithTemplate(String)` 的首参会被当作消息模板插值；用 `RefType` 限定 `javax.validation.ConstraintValidatorContext`、`getASupertype*()` 兼容实现类，再取 `MethodAccess.getArgument(0)` 作为 sink。
- **为什么第一版零结果**：真实数据流是 `container → getSoftConstraints().keySet() → new HashSet<>(...) → retainAll(hard.keySet()) → common → buildConstraintViolationWithTemplate`，默认污点不认为 getter、集合视图、构造器参数、`retainAll` 调用会把污点传下去；`TaintTracking::Configuration` 的 `explorationLimit` 也限制了绕行深度。
- **四类 AdditionalTaintStep**：
  - getter：`ma.getMethod() instanceof GetterMethod or ma.getMethod().getName().matches("get%")`，`n1 = ma.getQualifier()`、`n2 = ma`；
  - `Map.keySet`：用 `semmle.code.java.Maps` 的 `MapMethod` 限定方法名 `keySet`，qualifier → 调用结果；
  - `HashSet` 构造：`ConstructorCall.getConstructedType().getSourceDeclaration().hasQualifiedName("java.util","HashSet")`，任一参数 → 构造调用；
  - `Collection.retainAll`：用 `semmle.code.java.Collections` 的 `CollectionMethod` 限定 `retainAll`，参数（另一集合）→ qualifier（被修改的集合）——因为 retainAll 后交集内容来自两个集合，污点从参数流入调用者集合。
- **效果**：补边后 path-problem 查询在 Titus 源码中报出从 `SchedulingConstraintSetValidator.isValid` 首参到 `buildConstraintViolationWithTemplate` 的路径，从而定位 CVE-2020-9297 一类「校验失败消息拼接用户键名」的 EL 注入；后续再人工确认消息插值是否执行 EL 并构造 PoC。
- 该思路可迁移到任何「接口实现方法首参 → 多次包装调用 → 模板/日志 sink」的 Java 污点查询。

## 触发条件

- 有目标 Java 项目的 CodeQL 数据库（源码 + 依赖可构建）；
- 目标使用 Bean Validation（Hibernate Validator 等）且存在自定义约束校验器；
- 允许编写自定义 source/sink 与 `AdditionalTaintStep` 查询（QL 语言）；
- 代码中的数据流经过 getter/集合/构造器等默认模型未覆盖的包装调用。

## 利用步骤

1. 构建 CodeQL Java 数据库（`codeql database create`）。
2. 编写 source/sink：接口 + 实现方法首参；`ConstraintValidatorContext` 上 `buildConstraintViolationWithTemplate` 首参。
3. 先跑第一版 `TaintTracking::Configuration` path-problem 查询；若为空，阅读校验器代码列出 source→sink 之间的包装调用（如 getter、keySet、HashSet 构造、retainAll）。
4. 逐类添加 `AdditionalTaintStep`：getter 用 `getQualifier`，集合视图方法用 qualifier，构造器用 `getAnArgument`，`retainAll` 用参数→qualifier；必要时用 `DataFlow::PartialPathGraph` 的 `hasPartialFlow` 观察半程流定位断点。
5. 重跑查询，审阅报出的路径，确认 sink 的消息模板确实会被消息插值执行（Hibernate Validator/JSR-380 规范）。
6. 结合 REST 入口（如创建 JobDescriptor 的接口）构造可提交的 EL payload，人工验证 RCE。

## PoC

```ql
class GetterTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
    exists(MethodAccess ma |
      (ma.getMethod() instanceof GetterMethod or ma.getMethod().getName().matches("get%")) and
      n1.asExpr() = ma.getQualifier() and n2.asExpr() = ma
    )
  }
}

class KeySetTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
    exists(MethodAccess ma | ma.getMethod().(MapMethod).getName() = "keySet" |
      n1.asExpr() = ma.getQualifier() and n2.asExpr() = ma)
  }
}

class HashSetTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
    exists(ConstructorCall call |
      call.getConstructedType().getSourceDeclaration().hasQualifiedName("java.util","HashSet") |
      n1.asExpr() = call.getAnArgument() and n2.asExpr() = call)
  }
}

class RetainAllTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
    exists(MethodAccess ma | ma.getMethod().(CollectionMethod).getName() = "retainAll" |
      n1.asExpr() = ma.getAnArgument() and n2.asExpr() = ma.getQualifier())
  }
}
```

说明：配套 `TaintConfig` 以 `isValid` 实现方法首参为 source、`buildConstraintViolationWithTemplate` 首参为 sink；原文第一版无结果，补齐上述四类边后报出路径。

## 变体与关联

- 通用 AdditionalTaintStep 断点修复（getter/setter、Mapper、参数入对象、实例化）与 Partial flow 定位：[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]；Global/dataExtensions 模型补全：[[code-analysis-sast-codeql-custom-taint-steps]]。本卡补充的是**集合 API（keySet/HashSet 构造/retainAll）**这类 Java 集合传播边与 JSR-380 source/sink 的定义。
- 用该方法找到的漏洞实例：[[web-java-component-netflix-titus-cve-2020-9297-constraint-key-el-injection]]；漏洞类通用原理：[[web-java-expression-bean-validation-message-interpolation-el-rce]]。

## 检测与防御

- 对 CodeQL 使用者：为集合视图/构造器/retainAll 等标准库调用补模型或在查询中加 AdditionalTaintStep；对可疑来源（接口实现方法首参）优先建模；用 PartialPathGraph 验证断点位置，避免死盯空结果。
- 对防御方：把用户输入拼进约束消息模板是根因，应按 EL 注入类卡片修复（消息参数占位、转义表达式特征、升级组件）。
