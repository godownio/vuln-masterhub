---
id: code-analysis-sast-codeql-spring-bindpath-route-inventory
title: CodeQL 自定义 QL 还原 Spring 完整 Web 路径：类级 + 方法级注解拼接的接口清单
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-spring-class-method-bindpath-inventory
tags:
- codeql
- sast
- java
- spring
- route-enumeration
- attack-surface
- ql
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:44:05+08:00'
  notes: 已对照原文与图 10 核对：SpringWebApiBindMethod/SpringMvcControllerMethod 类结构、getBindPath/getControllerClassBindPath、path-list 查询与 187 条结果、classBindPath+methodBindPath 拼接均一致。修正 PoC：原文将注解匹配拆为 SpringRequsetMappingCustomAnnotation（RequestMapping，含 RestController）与 SpringRestMappingCustomAnnotation 两个类，卡片此前用未定义的 SpringRequestMappingAnnotation 统称，已加注释说明。图 01 全黑（原作 AST 图未显示），已由 worker notes 注明。
url: /docs/code-analysis/static/sast/code-analysis-sast-codeql-spring-bindpath-route-inventory/
draft: false
kb_aliases:
- CodeQL SpringPath
- Spring Web Path 枚举
- 类级方法级 RequestMapping 拼接
- SpringCustomController.qll
- 接口清单生成
---

## 一句话结论

Spring 的真实访问路径是“类级 `@RequestMapping` 前缀 + 方法级 `@GetMapping/@PostMapping/...` 值”拼出来的，直接 grep 只能看到半截；用 CodeQL 自定义 QL 类匹配 Spring Controller 方法及其路由注解，分别取方法注解 value 与声明类注解 value，就能批量输出完整 Web 路径清单，作为漏洞扫描与手动测试的目标列表。

## 原理

- CodeQL 的 Java 数据库保存了类、方法、注解及注解值的结构化信息，`getAnAnnotation()` / `Annotation.getType().hasQualifiedName(...)` 能精确识别 `org.springframework.web.bind.annotation` 下的路由注解，不受注释、字符串、同名注解干扰。
- Spring MVC 的路径解析规则：类上 `@RequestMapping("/api")` 提供前缀，方法上 `@GetMapping("/user")` 提供后缀，实际路径为二者拼接；类上无前缀时方法路径即完整路径。只枚举方法注解会丢掉前缀，导致扫描目标错误。
- 自定义 QL 的做法：定义 `SpringMvcControllerMethod`（声明类型的祖先类型是 `SpringController`）与 `SpringWebApiBindMethod`（带 Spring 路由注解的 Controller 方法），在后者上提供 `getBindPath()`（方法注解的 value）与 `getControllerClassBindPath()`（类注解的 value，不存在返回空串）两个成员谓词。
- 查询以 `path-list` 形式输出 `controllerMethod`、`location`、`methodBindPath`、`classBindPath`，把类路径与方法路径相加即得完整 Web 路径（如 `/fastjson` + `/deserialize` = `/fastjson/deserialize`），并附带代码位置，方便回到源码审计参数与 sink。
- 该清单是“入口面”数据，不判断漏洞；可与污点查询、未授权注解检查、上传点枚举等组合，或直接喂给动态扫描器。

## 触发条件

- 目标为 Java/Spring 项目，能构建 CodeQL Java 数据库（有源码或可反编译的 jar）。
- CodeQL 版本包含 `semmle.code.java.frameworks.spring` 基础库（SpringController 等）。
- 项目使用标准 Spring 路由注解（自定义组合注解需要补充匹配规则）。

## 利用步骤

1. 创建 CodeQL Java 数据库：`codeql database create cq-db --language=java --command="mvn clean install -DskipTests" --source-root=. --overwrite`。
2. 在 `java/ql/src/semmle/code/java/frameworks/spring/` 下新增自定义 qll（或在查询内直接定义），实现 `SpringMvcControllerMethod` / `SpringWebApiBindMethod` 与两个取路径的谓词。
3. 编写查询 `SpringPath.ql`，`@kind path-list`，select 出方法、位置、方法级路径、类级路径。
4. 运行查询，将 `classBindPath + methodBindPath` 拼接去重，得到完整 URL 清单。
5. 对每个 URL 标注 HTTP 方法（GetMapping/PostMapping 等）与代码位置，按“返回数据、执行动作、文件操作”优先级排序。
6. 把清单交给动态扫描或人工测试；结果可回填到污点查询的入口模型。

## PoC

```ql
// 原文把路由注解拆成两个自定义类：
//   SpringRequsetMappingCustomAnnotation（@RequestMapping，原文还并入了 @RestController）
//   SpringRestMappingCustomAnnotation（@GetMapping/@PostMapping/@PutMapping/@DeleteMapping/@PatchMapping）
// 下文的 SpringRequestMappingAnnotation 为二者的统称，实际使用时按原文拆开定义
class SpringMvcControllerMethod extends Method {
  SpringMvcControllerMethod() {
    getDeclaringType().getAnAncestor() instanceof SpringController
  }
}

class SpringWebApiBindMethod extends SpringMvcControllerMethod {
  SpringWebApiBindMethod() {
    getAnAnnotation() instanceof SpringRequestMappingAnnotation
  }

  Expr getBindPath() {
    result = getAnAnnotation().(SpringRequestMappingAnnotation).getValue("value")
  }

  string getControllerClassBindPath() {
    if exists(Annotation a |
      a = getDeclaringType().getAnAnnotation() and
      a.getType().hasQualifiedName("org.springframework.web.bind.annotation", "RequestMapping") and
      a.getValue("value").toString().length() > 0
    )
    then result = getDeclaringType().getAnAnnotation()
             .(Annotation).getValue("value").toString()
    else result = ""
  }
}

// 查询
from SpringWebApiBindMethod m
select m, m.getLocation(), m.getBindPath(), m.getControllerClassBindPath(), "Spring bindPath"
```

```text
# 输出示例（fastjson demo）
Deserialize | Fastjson.java:19 | /deserialize | /fastjson
=> 完整路径 /fastjson/deserialize
```

## 变体与关联

- 路由注解覆盖 `@RequestMapping`、`@GetMapping`、`@PostMapping`、`@PutMapping`、`@DeleteMapping`、`@PatchMapping`；value 为数组时要逐个展开。
- 类级注解也可能是 `@RestController` 组合注解，需按 `hasQualifiedName` 的祖先类型匹配。
- 与 [[code-analysis-sast-codeql-spring-missing-auth-annotation]] 组合：先列完整路径，再筛未带权限注解的方法，得到可直接访问的未授权接口清单。
- 与 [[code-analysis-sast-codeql-spring-multipartfile-upload-endpoints]] 组合：在路径清单上标记 MultipartFile 参数，但上传点枚举本身用单独查询更直接。

## 检测与防御

- 代码审计侧：把路径清单与鉴权注解、拦截器配置交叉核对，发现“有路由无鉴权”的接口。
- 工程侧：在 CI 中定期生成路由清单做资产比对，新增接口必须附带鉴权声明与测试；对外网关默认拒绝未登记路由。
- 防守方视角：路由清单本身就是攻击面地图，应确保敏感管理接口不暴露在公网，并对扫描器请求做告警。
