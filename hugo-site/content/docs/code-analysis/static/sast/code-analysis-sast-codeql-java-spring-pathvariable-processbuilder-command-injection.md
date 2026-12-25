---
id: code-analysis-sast-codeql-java-spring-pathvariable-processbuilder-command-injection
title: CodeQL 查 Java 命令注入：@RequestMapping/@PathVariable 作 source、ArgumentToExec（ProcessBuilder）作 sink、调用实参→返回值补边复现 1day
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-java-spring-annotation-processbuilder-command-injection-query
tags:
- codeql
- sast
- taint-tracking
- java
- command-injection
- processbuilder
- spring
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V987
  verified_at: '2026-11-21T02:04:51+08:00'
  notes: 已对照原文与 5 张截图核对：runNativeCommand 的 /bin/bash -c 与 ProcessBuilder(cmd)、ExternalProcess.qll ArgumentToExec 定义、Kylin dumpProjectDiagnosisInfo 的 @RequestMapping 与 @PathVariable、Path 结果 project 到 cmd 均一致；原文将 CVE 写成 CVE-2020-1392 为笔误，卡片按后文 13925/1956 表述正确。原文为查询教程，未标注组件版本；未执行查询
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-java-spring-pathvariable-processbuilder-command-injection/
draft: false
kb_aliases:
- CodeQL 命令注入查询
- ArgumentToExec
- ExternalProcess.qll
- Spring 注解作 source
- Kylin 命令注入 CodeQL
- 调用实参到返回值补边
---

## 一句话结论

对 Java Web 项目做 1day 复现或源码审计时，用 CodeQL 把「`@RequestMapping` 方法上带 `@PathVariable` 注解的参数」定义为 source、官方 `ExternalProcess.qll` 中的 `ArgumentToExec`（`new ProcessBuilder(...)` 第一参数及 exec 系方法第一参数）定义为 sink，再加一条「方法调用实参 → 调用表达式」的 `AdditionalTaintStep` 连通业务分层，就能从 Controller 路径变量一路追到 ProcessBuilder 命令拼接点；但数据流通不等于可利用，路径上若存在字符白名单（如只允许 `[\w%,@/:=?."\[\]]`）仍需单独评估绕过。

## 原理

- **Sink 形态（以 Apache Kylin 为例）**：`CliCommandExecutor.runNativeCommand(command)` 在 Linux 下组装 `String[] cmd = {"/bin/bash", "-c", command}`，随后 `ProcessBuilder builder = new ProcessBuilder(cmd); builder.start();`。命令字符串一旦可控，就经 shell `-c` 执行，属于典型命令注入 sink。
- **ArgumentToExec 覆盖常见执行原语**：CodeQL 官方 `ExternalProcess.qll` 的 `ArgumentToExec` 类同时匹配：
  - `MethodAccess` 中方法属于 `MethodRuntimeExec` / `MethodProcessBuilderCommand` / `MethodCommandLineParse` / `MethodCommandLineAddArguments` 的第一实参；
  - `ConstructorCall` 中构造的是 `java.lang.ProcessBuilder` 且取第一个实参。
  因此用它作 sink 可以一次覆盖 `Runtime.exec`、`ProcessBuilder(cmd)`、`ProcessBuilder.command`、`CommandLine.parse/addArguments` 等 Java 命令执行写法。
- **Source 用注解模式定义**：文章把所有「方法上有 `@*Mapping` 注解、且某个参数带 `@PathVariable` 注解」的方法抽象成 QL 类，例如 `DumpProjectDiagnosisInfoMethod`：`getSourceDeclaration().getAnAnnotation().toString().matches("%Mapping%")` 且 `getAParameter().getAnAnnotation().toString().matches("PathVariable")`。这对应 Spring MVC 中由 URL 路径变量直接进入 Controller 的输入。
- **补边让污点穿过业务分层**：默认污点传播不把「方法返回值」与「方法实参」直接关联，而真实漏洞链是 `Controller(project) → Service(projectName) → 工具方法(cmd) → CliCommandExecutor(command) → ProcessBuilder(cmd)`。加一条 `TaintTracking::AdditionalTaintStep`：`n1.asExpr() = call.getAnArgument() and n2.asExpr() = call`，把任意调用的实参污染传递到调用表达式，即可连通这类调用链。
- **数据流可达 ≠ 可利用**：文章跑出 3 条 source→sink 流，其中 CubeController.java、DiagnosisController.java 的 2 个注解方法分别对应 CVE-2020-13925、CVE-2020-1956；另一条流经过 `CubeService.checkParameterWhiteList`，其正则 `[^\w%,@/:=?."\[\]]` 只允许少量字符，作者未能绕过——数据流仍然连通，但实际不可利用。CodeQL 结果必须叠加 sanitizer/白名单人工判定。

## 触发条件

- 目标为 Java Web 项目，已用 CodeQL CLI/VS Code 建好 Java 数据库（含依赖）；项目使用 Spring MVC 注解路由。
- 存在从注解参数流入命令执行原语的调用链。
- 查询使用 `ArgumentToExec` 作 sink（需 import 官方 ExternalProcess 库或自行定义等价类），并为目标项目的分层调用补 `AdditionalTaintStep`。

## 利用步骤

1. 建库：CodeQL CLI `database create` 或 VS Code 插件，确保依赖与编译产物完整，否则 sink/source 类可能缺失。
2. 定义 sink：

```ql
override predicate isSink(DataFlow::Node sink) {
    sink.asExpr() instanceof ArgumentToExec
}
```

3. 定义 source（按项目注解习惯调整）：

```ql
class DumpProjectDiagnosisInfoMethod extends Method {
    DumpProjectDiagnosisInfoMethod() {
        this.getSourceDeclaration().getAnAnnotation().toString().matches("%Mapping%") and
        this.getAParameter().getAnAnnotation().toString().matches("PathVariable")
    }
}
```

4. 在 `TaintTracking::Configuration` 中加入补边，连通调用实参到调用结果：

```ql
class CallTaintStep extends TaintTracking::AdditionalTaintStep {
    override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
        exists(Call call |
            n1.asExpr() = call.getAnArgument() and
            n2.asExpr() = call
        )
    }
}
```

5. 运行查询并在结果里查看 source→sink 路径（`@kind path-problem`）；文章在 Kylin 上得到 3 条流，分别落在 `CubeController.java`、`DiagnosisController.java` 的两个注解方法。
6. 对每条路径人工核对 sanitizer：文章多出的那条流经过 `checkParameterWhiteList`，正则为 `[^\w%,@/:=?."\[\]]`，只允许 `\w`、`%`、`,`、`@`、`/`、`:`、`=`、`?`、`.`、`"`、`[`、`]`；作者未能绕过，故不构成新漏洞。
7. 对确认为真的流，按目标版本/接口构造请求复现（例如 Kylin `GET /kylin/api/diag/project/{project}/download` 的 `project` 路径变量）。

## PoC

原文给出的核心 QL 片段（sink/source/补边）：

```ql
override predicate isSink(DataFlow::Node sink) {
    sink.asExpr() instanceof ArgumentToExec
}

class DumpProjectDiagnosisInfoMethod extends Method {
    DumpProjectDiagnosisInfoMethod() {
        this.getSourceDeclaration().getAnAnnotation().toString().matches("%Mapping%") and
        this.getAParameter().getAnAnnotation().toString().matches("PathVariable")
    }
}

class CallTaintStep extends TaintTracking::AdditionalTaintStep {
    override predicate step(DataFlow::Node n1, DataFlow::Node n2) {
        exists(Call call |
            n1.asExpr() = call.getAnArgument() and
            n2.asExpr() = call
        )
    }
}
```

文章 Query 结果（截图路径）：`project`（CubeController）→ `projectName`（CubeService）→ `checkParameterWhiteList(...)` → `cmd` → `command`（CliCommandExecutor）→ `ProcessBuilder` 构造参数。

## 变体与关联

- CodeQL 数据流补边与断点定位（getter/setter、Mapper、参数入对象、实例化、Partial flow）：[[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]。本卡是「从零构造 Java 命令注入查询」，补的是调用实参→返回值这一种边。
- CodeQL 查 C/C++ `system` 命令注入（source/sink/sanitizer 与 `localTaint` 局限）：[[code-analysis-sast-codeql-cpp-system-command-injection-taint]]。
- Spring 路由清单与完整路径还原：[[code-analysis-sast-codeql-spring-bindpath-route-inventory]]；手工 Java Web 请求链路审计：[[code-analysis-source-audit-java-web-request-chain-injection-trace]]。
- 案例漏洞本身：[[web-java-component-apache-kylin-cve-2021-45456-diag-project-command-injection]]（同一 `DiagnosisController#dumpProjectDiagnosisInfo → runDiagnosisCLI → ProcessBuilder` sink 家族，不同 CVE/版本）；文章复现的是 CVE-2020-13925、CVE-2020-1956。
- 变体：把 source 换成 `@RequestParam`/`@RequestBody`/Servlet 参数、把 sink 换成 `ScriptEngine`/反射 exec 等；对大项目可直接复用官方 `CommandInjection` 查询再加自定义 source。
- 边界：CodeQL 建库不完整、注解字符串匹配过宽/过窄、缺少 sanitizer 建模都会导致漏报/误报；数据流命中后仍需人工判断白名单、编码与版本分支。

## 检测与防御

- 本卡是审计/复现方法，防御侧同样可用该查询做 CI 门禁：把 `ProcessBuilder`/`Runtime.exec` 的 shell 拼接模式设为必查项。
- 代码层：避免 `bash -c`/`cmd /c` 拼接用户输入；必须执行外部命令时使用参数数组、固定命令白名单与严格字符校验（白名单需覆盖所有入口，且与执行值使用同一份净化结果）。
- 检测：命令执行点出现字符串拼接、`StringUtils.join(args)` 后再 `ProcessBuilder`、路径变量/查询参数直达 `CliCommandExecutor`；上线前用 CodeQL/SAST 扫描并人工复核 sanitizer。
