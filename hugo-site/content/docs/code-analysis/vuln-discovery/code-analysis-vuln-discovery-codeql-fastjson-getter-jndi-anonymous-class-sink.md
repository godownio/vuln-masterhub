---
id: code-analysis-vuln-discovery-codeql-fastjson-getter-jndi-anonymous-class-sink
title: 用 CodeQL 结构递归从 fastjson getter/setter 入口挖 JNDI lookup 链：额外匹配方法参数中的匿名类，产出 shiro JndiObjectFactory / commons-configuration getBaseContext 等 gadget 候选
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: codeql-fastjson-getter-setter-jndi-anonymous-class-sink-mining
tags:
- codeql
- fastjson
- jndi
- gadget
- static-analysis
- vulnerability-discovery
- java
- anonymous-class
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1200
  verified_at: '2026-12-14T00:40:42+08:00'
  notes: 已对照原文全文与3张图片核对：FastJsonGet/SetMethod规则、JNDIMethod、seekSink结构递归与匿名类参数sink分支、shiro getInstance/getRealms与commons-configuration getBaseContext查询结果均与原文一致；原文未给最终payload，卡内按候选处理；未在本机运行CodeQL复现
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-codeql-fastjson-getter-jndi-anonymous-class-sink/
draft: false
kb_aliases:
- CodeQL 挖 fastjson 利用链
- FastJsonGetMethod FastJsonSetMethod
- seekSink 递归
- 匿名类 JndiCallback lookup
- shiro JndiObjectFactory gadget
- getBaseContext lookup
- fastjson JNDI gadget 挖掘
---

## 一句话结论

fastjson 的利用链主要落在 getter/setter 中，可用 CodeQL 先按规则枚举 public 无参 `getXxx` 与单参 void `setXxx` 作为入口，再对方法体内的 `MethodAccess` 递归 `seekSink`，找到最终调用 `javax.naming.Context.lookup` 的链；当 `lookup` 写在匿名类（如 shiro 的 `JndiCallback.doInContext`）里并作为方法参数传入时，还要额外判断「方法调用的第一个参数是匿名类实例，取其匿名类中的方法」作为下一跳，才能挖出 `org.apache.shiro.jndi.JndiObjectFactory`、commons-configuration `getBaseContext` 这类 fastjson JNDI gadget 候选。

## 原理

- **fastjson 入口即 getter/setter**：fastjson 反序列化会按字段名调用 setter/getter（不要求同名属性真实存在），历史防御是类黑名单，因此新 gadget 多来自依赖库 getter/setter 内的危险调用；source 候选就是这些方法。
- **入口 QL 规则**：getter 为 `get` 开头、名字长度大于 3、public、无参、来自 code database；setter 为 `set` 开头、长度大于 3、public、恰好一个参数、返回 void。用 `Method` 的子类 `FastJsonGetMethod`/`FastJsonSetMethod` 表达。
- **sink 定义**：`JNDIMethod` = 方法名为 `lookup` 且声明类型沿继承链实现 `javax.naming.Context`（`getDeclaringType().getASupertype*().hasQualifiedName("javax.naming","Context")`）。危险 sink 也可扩展到 DNS 查询等。
- **为什么用结构递归而不是污点追踪**：文章没有定义精确 source 做全局数据流，而是用「方法体内出现某个方法调用」的语法结构：`ma.getEnclosingStmt() = sourceMethod.getBody().getAChild*()` 判断 `MethodAccess` 位于入口方法体内；若被调方法不是 `JNDIMethod`，就递归进入被调方法继续找。这样能低成本覆盖多层内部调用，参数可控性留给人工确认。
- **匿名类参数 sink**：shiro `JndiObjectFactory.getInstance` 把 `ctx.lookup(name)` 写在 `new JndiCallback(){ public Object doInContext(Context ctx){ ... ctx.lookup(name); } }` 的匿名类方法里，再作为 `CacheManagerLookup(...)` 的参数传入。此时 `ma.getMethod()` 是外层方法而不是 `lookup`，普通递归看不到 sink；需要增加分支：若 `ma.getArgument(0)` 是 `ClassInstanceExpr` 且其匿名类 `isAnonymous()`，则取匿名类中的方法 `getAMethod()` 作为下一跳（同样递归判断是否为 `JNDIMethod`）。
- **产出与验证**：对 shiro 依赖运行查询命中 `getInstance`/`getRealms` → `lookup`；对 commons-configuration 命中 `getBaseContext` → `lookup`。这些是 fastjson 1.2.66 时代可尝试的 JNDI 注入候选，仍需人工确认 getter 参数可由 JSON 字段控制、类未被黑名单拦截。
- **为什么成立（本质）**：fastjson 只关心方法名与调用副作用，依赖库里任何在 getter/setter 内触达 `Context.lookup` 的类都可能成为 gadget；CodeQL 把「方法体内调用」与「匿名类方法」变成可递归的结构谓词，从而在大量依赖中批量筛候选，而不是逐个人工读源码。

## 触发条件

- 能获得目标依赖库源码或反编译代码，并建立 CodeQL Java 数据库；shiro 等编译报错时可用 `mvn compile -fn` 忽略错误完成 database 构建。
- 目标使用存在 AutoType 风险的 fastjson 版本（文章以 1.2.66 的 shiro gadget 为例）。
- 已知或可枚举 sink（`Context.lookup` 等）；查询结果需人工确认参数可控性与黑名单约束。
- 仅用于授权代码审计与漏洞挖掘。

## 利用步骤

1. 对依赖源码建立 CodeQL 数据库（`codeql database create ... --language=java`；构建失败时忽略编译错误）。
2. 定义 `FastJsonGetMethod`/`FastJsonSetMethod` 入口类与 `JNDIMethod` sink 类。
3. 编写 `seekSink(Method sourceMethod)`：遍历入口方法体内的 `MethodAccess`，命中 `JNDIMethod` 即返回；否则递归进入被调方法；同时处理「第一个参数为匿名类实例」的分支，取匿名类方法继续判断。
4. 执行 `from FastJsonGetMethod getMethod select getMethod, seekSink(getMethod)`，得到 getter→lookup 候选（setter 同理）。
5. 对候选（如 shiro `JndiObjectFactory.getRealms`、commons-configuration `getBaseContext`）人工核对 lookup 参数是否来自可控字段、类是否在 fastjson 黑名单内。
6. 按候选类构造对应 fastjson `@type` JSON（字段名与 lookup 参数对应关系需按源码确认；原文只给出候选，未给出最终 payload）在授权环境验证 JNDI 注入。

## PoC

```ql
class FastJsonGetMethod extends Method {
  FastJsonGetMethod() {
    this.getName().indexOf("get") = 0 and this.getName().length() > 3 and
    this.isPublic() and this.fromSource() and this.hasNoParameters()
  }
}
class FastJsonSetMethod extends Method {
  FastJsonSetMethod() {
    this.getName().indexOf("set") = 0 and this.getName().length() > 3 and
    this.isPublic() and this.fromSource() and
    this.getNumberOfParameters() = 1 and
    exists(VoidType vt | vt = this.getReturnType())
  }
}
class JNDIMethod extends Method {
  JNDIMethod() {
    this.getDeclaringType().getASupertype*().hasQualifiedName("javax.naming", "Context") and
    this.hasName("lookup")
  }
}
MethodAccess seekSink(Method sourceMethod) {
  exists(MethodAccess ma, Method method |
    (ma.getEnclosingStmt() = sourceMethod.getBody().getAChild*() and
     method = ma.getMethod())
    or
    (ma.getEnclosingStmt() = sourceMethod.getBody().getAChild*() and
     ma.getArgument(0).(ClassInstanceExpr).getAnonymousClass().isAnonymous() and
     method = ma.getArgument(0).(ClassInstanceExpr).getAnonymousClass().getAMethod())
  |
    if method instanceof JNDIMethod then result = ma else result = seekSink(method)
  )
}
```

```ql
import java
import semmle.code.java.dataflow.DataFlow
import fastjson
from FastJsonGetMethod getMethod
select getMethod, seekSink(getMethod)
```

原文结果：shiro 命中 `getInstance`、`getRealms`；commons-configuration 命中 `getBaseContext`。

## 变体与关联

- **变体**：匿名类可能不在第一个参数，需遍历全部参数；sink 可扩展到 lambda、`Runtime.exec`、DNS 查询等；可引入 DataFlow 污点追踪减少人工确认成本。
- **关联**：[[code-analysis-vuln-discovery-javalang-ast-fastjson-jndi-gadget-scanner]]（另一种 fastjson JNDI gadget 自动化筛选，按 checkAutoType 类约束 + lookup 检测，未覆盖匿名类参数 sink）；[[code-analysis-vuln-discovery-codeql-java-gadget-chain-mining]]（CodeQL 反序列化 gadget 链逐段反查方法论）；[[code-analysis-vuln-discovery-codeql-pathproblem-taint-gadget-chain-mining]]（path-problem + DataFlow 挖 getter→Context.lookup 桥链）。
- **边界**：结构查询只给候选，不证明参数可控；fastjson 黑名单随版本更新，候选类可能已被封禁；依赖源码缺失/混淆会影响结果。

## 检测与防御

- **防御**：fastjson 升级到安全版本并开启 safeMode/关闭 AutoType；对依赖做 SCA 与 gadget 审查；JNDI 出站与 `Context.lookup` 调用做限制与监控。
- **检测**：应用日志/流量中出现 `@type` 指向 `JndiObjectFactory`、`getBaseContext` 等 gadget 类；JNDI 外连与异常 lookup。
- **代码审计**：对依赖库 getter/setter 内的 `Context.lookup`、`Runtime.exec` 等危险调用做静态扫描（CodeQL/javalang），并人工确认 JSON 字段可控性。
