---
id: code-analysis-sast-ql-spel-verifypath-dominance-fix-completeness
title: QL 验证 SpEL 注入补丁完整性：ActionConfiguration.callAlwaysPerformsAction + dominates 判断 verifyPath 是否支配全部求值路径，flowsTo 追出未校验字段 from 流入 parseExpression，polyCalls 找 TypedSpelPath 之外漏网的 Evaluate 调用
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: ql-spel-verifypath-dominance-fix-completeness
tags:
- codeql
- ql
- sast
- java
- spring
- spel
- control-flow
- data-flow
- patch-verification
- variant-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:15:55+08:00'
  notes: 已对照原文核对：ActionConfiguration.callAlwaysPerformsAction、dominates、UnsafeEvaluateCall 递归、flowsTo、polyCalls 各 QL 片段逐字与原文一致，结论(copy/move/remove 漏洞、from 字段、SpelPath 重写后 polyCalls 无漏网、CVE-2017-4971/8039)与时间线一致；未在 LGTM/CodeQL 环境实跑查询。
url: /docs/code-analysis/static/sast/code-analysis-sast-ql-spel-verifypath-dominance-fix-completeness/
draft: false
kb_aliases:
- QL 补丁完整性验证
- callAlwaysPerformsAction
- dominates verifyPath
- UnsafeEvaluateCall
- flowsTo parseExpression
- polyCalls Evaluate
- SpEL 注入变体分析
- LGTM QL 变体分析
- VerifyPathActionConf
---

## 一句话结论

安全补丁常常只堵住报告的那条路径：用 QL（LGTM/Semmle QL）对「SpEL 求值」建 sink 模型，用 `ActionConfiguration.callAlwaysPerformsAction` 与 `dominates(verify, this)` 判断校验函数 `verifyPath` 是否支配每一次求值——由此发现 `copy`/`move`/`remove` 操作绕过了校验；再用 `flowsTo` 追出其它流入 `parseExpression` 的字段（`copy`/`move` 的 `from`），最后用 `polyCalls` 确认所有 `Evaluate` 调用都落进新增的 `TypedSpelPath`，才算补丁完整。

## 原理

- **场景**：某个 SpEL 注入漏洞（Spring Data REST 的 PATCH `path` 字段，CVE-2017-8046）修复后，补丁在 `PatchOperation` 加入 `verifyPath(entityType)` 做校验、再求值 `spelExpression.getValueType(targetObject)`。要回答「新加校验是否覆盖全部求值路径、是否还有其它输入字段流入解析器」，用 QL 把补丁完整性变成可执行查询。
- **QL 建模的可复用原语**：
  - `RefType.hasQualifiedName("org.springframework.expression", "ExpressionParser")` 定位 `ExpressionParser`；`MethodAccess.getMethod().getName().matches("parse%")` 或 `hasName("doParseExpression")` 匹配解析表达式的方法；
  - Javadoc 提示（`Javadoc.toString().regexpMatch(...)` + `Callable.getDoc().getJavadoc()`）用来从文档/注释反查「负责路径→SpEL 转换」的类（`PatchOperation`/`PathToSpEL`）；
  - `ActionConfiguration` 的 `isAction(node)`（`node.(MethodAccess).getMethod() instanceof VerifyPath`）+ `callAlwaysPerformsAction(ma)`：判断某个方法调用 `ma` 是否在所有代码路径上都会执行到目标动作；
  - `dominates(verify, this)`：CFG 支配关系，判断 `verifyPath` 调用是否支配当前求值点；
  - 递归 `UnsafeEvaluateCall`：基例 `this.getMethod() instanceof Evaluate`，递归 `exists(UnsafeEvaluateCall unsafe | this.getMethod() = unsafe.getEnclosingCallable())`，且 `not exists(VerifyPathCallerAccess verify | dominates(verify, this))`——把「直接或间接调用求值、且未被校验支配」的调用点一网打尽；
  - `FlowSource.flowsTo(Expr sink)`：数据流查询，sink 是解析方法的 `getAnArgument()`，限定声明类型继承自 `ExpressionParser`（`getASupertype*()`）、所在类属于 `PathToSpEL` / `PatchOperation`，再排除已校验的 `path` 字段（`not exists(PathField path ...)`）；
  - `Method.polyCalls(Method e)`：多态调用闭包，用来判断某方法是否可能调到 `Evaluate`。
- **为什么有效**：`callAlwaysPerformsAction`/`dominates` 查校验覆盖（控制流），`flowsTo` 查未建模输入（数据流），`polyCalls` 查是否还有绕过新封装类的调用（调用图）；三者合起来把「看 diff 猜补丁完整不完整」变成可执行判定。
- **原文得到的结论**：`copy`/`move`/`remove` 操作在 `verifyPath` 之外求值（仍可利用）；修复后再查发现 `from` 字段（`FromOperation`、`CopyOperation`）同样被 SpEL 解析；最终所有解析改入 `SpelPath`/`TypedSpelPath`（初始化时 `verifyPath`），`polyCalls` 查询确认再无 `TypedSpelPath` 之外的 `Evaluate` 调用；同类查询还可识别 Spring Web Flow 的 CVE-2017-4971、CVE-2017-8039。
- **补丁反复的时间线**：2017-09-07 报告 → 09-21 公告 → 09-22 验证不完整 → 09-26 第二版补丁 → 09-27 再次不完整 → 10-25 完全修复（重写 `SpelPath`）。

## 触发条件

- 手上有目标 Java 项目的源码与 QL/CodeQL 数据库（LGTM 或本地快照），可运行 Semmle QL 查询。
- 已有「校验函数（如 `verifyPath`）+ 危险 sink（如 SpEL `Evaluate`/`parseExpression`）」的补丁或校验逻辑，需要确认覆盖完整性，或需要找同类 SpEL 求值入口做变体分析。
- 使用 LGTM 时代的 Semmle QL Java 库语义（`MethodAccess`、`ActionConfiguration`、`FlowSource`、`polyCalls` 等）；迁移到现代 CodeQL 时类名/API 可能不同，需按当前库调整。

## 利用步骤

1. 建模解析器：`ExpressionParser`（qualified name `org.springframework.expression`）与解析方法 `ParseExpression`（`parse%` 或 `doParseExpression`）。
2. 用 Javadoc 提示（`DocHasPath`/`CallHasPath`）在候选类中找「把路径串转成 SpEL」的代码，定位 `PatchOperation` 与 `PathToSpEL`。
3. 定义校验器：`VerifyPath`（`PatchOperation` 的 `verifyPath` 方法）；用 `VerifyPathActionConf extends ActionConfiguration` 的 `isAction` 匹配对 `verifyPath` 的 `MethodAccess`。
4. 跑 `conf.callAlwaysPerformsAction(ma)` 与 `UnsafeEvaluateCall`（`dominates(verify, this)`）查询，列出没有先 `verifyPath` 就直接求值的操作（`copy`/`move`/`remove`）。
5. 跑 `flowsTo` 查询：`FlowSource -> parseExpression 实参`，限定所属类继承 `PatchOperation`/`PathToSpEL`，排除已校验的 `path` 字段，得到还有哪些表达式流入解析器（`from`）。
6. 补丁重写后（`SpelPath`/`TypedSpelPath` 初始化时 `verifyPath`），跑 `from Method m where exists(Method e | e instanceof Evaluate and m.polyCalls(e)) select m, m.getDeclaringType()` 验证所有 `Evaluate` 调用者都在 `TypedSpelPath` 内。
7. 把同样的查询套到其它 Spring SpEL 解析点做变体分析（原文示例定位 CVE-2017-4971、CVE-2017-8039）。

## PoC

```ql
/** The class `ExpressionParser` in spring. */
class ExpressionParser extends RefType {
  ExpressionParser() {
    this.hasQualifiedName("org.springframework.expression", "ExpressionParser")
  }
}

/** Methods to parse an expression. */
class ParseExpression extends MethodAccess {
  ParseExpression() {
    exists (Method m |
      (m.getName().matches("parse%") or m.hasName("doParseExpression"))
      and this.getMethod() = m
    )
  }
}

/** The sanitization method `verifyPath` */
class VerifyPath extends Method {
  VerifyPath() {
    this.hasName("verifyPath") and
    this.getDeclaringType().hasQualifiedName("org.springframework.data.rest.webmvc.json.patch", "PatchOperation")
  }
}

/** A control flow node that represents a call to `verifyPath`. */
class VerifyPathActionConf extends ActionConfiguration {
  VerifyPathActionConf() { this = "VerifyPathActionConf" }
  override predicate isAction(ControlFlowNode node) {
    node.(MethodAccess).getMethod() instanceof VerifyPath
  }
}

from MethodAccess ma, VerifyPathActionConf conf
where conf.callAlwaysPerformsAction(ma)
select ma
```

```ql
/** A method that evaluates the expression before calling `verifyPath`. */
class UnsafeEvaluateCall extends MethodAccess {
  UnsafeEvaluateCall() {
    (
      //Base of the recursion.
      this.getMethod() instanceof Evaluate
      or
      //recursive definition: This calls another `UnsafeEvaulateCall`
      exists(UnsafeEvaluateCall unsafe |
        this.getMethod() = unsafe.getEnclosingCallable()
      )
    )
    and
    //Does not always call verify before this.
    not exists(VerifyPathCallerAccess verify |
      dominates(verify, this)
    )
  }
}
```

```ql
from FlowSource source, Expr sink
where source.flowsTo(sink)
  and exists(ParseExpression m | sink = m.getAnArgument() and
    m.getQualifier().getType().(RefType).getASupertype*() instanceof ExpressionParser and
    m.getEnclosingCallable().getDeclaringType() instanceof PathToSpEL)
  //Exclude the field `path` that have been checked by `verifyPath` already.
  and source.getEnclosingCallable().getDeclaringType().getASupertype*() instanceof PatchOperation
  and not exists(PathField path, FlowSource commonSource |
                 commonSource.flowsTo(path.getAnAccess()) and commonSource.flowsTo(source)
                 )
select source, sink
```

```ql
from Method m
where exists(Method e | e instanceof Evaluate and m.polyCalls(e))
select m, m.getDeclaringType()
```

## 变体与关联

- **换校验函数/换 sink**：把 `VerifyPath`/`Evaluate` 换成目标项目的 sanitizer（如 `checkPath`）与危险 sink（`parseExpression`、`getValue`、模板求值），同一套 `dominates` + `callAlwaysPerformsAction` + `flowsTo` 查询即可复用。
- **传递闭包**：`UnsafeEvaluateCall` 用递归把「调用了不安全求值的方法」也标成不安全，避免漏掉经工具方法转发的调用。
- **字段注入变体**：`flowsTo` + 排除已校验字段（`PathField`）能找出只校验了 `path` 却漏了 `from`/`value` 等第二个输入字段的情况。
- **调用图变体**：`polyCalls` 适于确认重构后（新封装类）是否还有绕过的 `Evaluate` 调用。
- **关联**：[[web-java-expression-spel-spring-data-rest-cve-2017-8046-patch-path-rce]]（被验证的 CVE 漏洞卡）、[[web-java-expression-spel-injection-to-rce]]（SpEL 注入原理）、[[code-analysis-sast-ql-mcopydata-tainted-size-m-mtod-xnu]]（另一篇 QL 变体分析卡）、[[code-analysis-sast-codeql-custom-taint-steps]]（CodeQL 污点建模）、[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]。
- **边界**：查询写成于 LGTM/Semmle QL 时期（`MethodAccess`、`ActionConfiguration` 等类名/API 与当前 CodeQL 可能有差异）；QL 结果只是候选，需要人工确认；反射、回调、动态代理等动态调用可能不被静态 CFG/调用图覆盖。

## 检测与防御

- **防御（补丁验证）**：修复安全漏洞时把「所有同类操作/所有输入字段/所有调用路径」纳入验证：安全公告前跑 `callAlwaysPerformsAction`/`dominates`/`flowsTo`/`polyCalls` 类查询，并补齐覆盖这些路径的单元测试（原文提到厂商最终补了单测）。
- **CI 门禁**：把「危险 sink 未被校验函数支配」「其它字段流入解析器」的 QL 查询放进 CI，新增代码触发即告警。
- **检测**：对补丁后仍可被绕过的操作（未校验的 op、未校验的 `from` 字段）做回归测试；结合安全公告的修订单逐条比对修复提交。
- **边界**：QL 只是静态近似，动态调用与反射需额外建模；补丁完整性最终仍需人工审计与实测验证。
