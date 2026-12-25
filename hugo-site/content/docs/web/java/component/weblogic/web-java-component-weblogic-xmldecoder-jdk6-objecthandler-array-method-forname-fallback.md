---
id: web-java-component-weblogic-xmldecoder-jdk6-objecthandler-array-method-forname-fallback
title: WebLogic CVE-2019-2729 成因：JDK6 XMLDecoder 的 ObjectHandler 按属性统一 setTarget/setMethodName 且不校验 array 标签的 method 属性，Statement.invokeInternal 在目标 Class 上找不到方法时回退 Class.class → array method="forName" 取任意 Class 绕过 class 黑名单
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-xmldecoder-jdk6-objecthandler-array-method-forname-fallback
tags:
- java
- weblogic
- xmldecoder
- jdk6
- objecthandler
- blacklist-bypass
- cve-2019-2729
- cve-2019-2725
- wls-wsat
- source-analysis
- rce
cve:
- CVE-2019-2729
- CVE-2019-2725
severity: critical
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1307
  verified_at: '2026-12-15T19:53:18+08:00'
  notes: 已对照原文与 15 张截图核对：CVE-2019-2725 黑名单限制 void(仅 index)与 array(class=byte/length)、JDK6 ObjectHandler#startElement 先按 class/method 属性 setTarget/setMethodName、string/基础类型分支覆盖、array 分支不覆盖 methodName、Expression unbound 与 getValue、lookup/idref、field 仅 public static、eval、Statement#invokeInternal 的 target instanceof Class 分支及 m==null 时 ReflectionUtil.getMethod(Class.class, methodName, argClasses) 回退均与原文一致；原文只给到 array method=forName 原语与挖掘思路，卡片 PoC 已注明为按机制还原的最小结构示意。dedup：tmp/5079/dedup.json 推荐 new（0 dup/0 likely_dup/8 related），最相近 related 的 2729 完整利用链卡（cos 0.9122）与本卡为同一原语但层级不同（机制/成因+死路记录 vs 完整链），dedup_review 理由成立，保留。affected_versions 未设（原文无受影响版本区间声明，仅提 10.3.6 自带 JDK6）。
url: /docs/web/java/component/weblogic/web-java-component-weblogic-xmldecoder-jdk6-objecthandler-array-method-forname-fallback/
draft: false
kb_aliases:
- CVE-2019-2729 挖掘思路
- ObjectHandler MutableExpression 标签属性覆盖
- array method=forName 原理
- Statement.invokeInternal 容错回退 Class.class
- JDK6 XMLDecoder 标签属性未校验
- class 黑名单被 array method 属性绕过
---

## 一句话结论

CVE-2019-2725 的补丁在 `WorkContextXmlInputAdapter.validate()` 里只按标签名做黑名单（`object`/`class`/`new`/`method` 全禁；`void` 只许 `index` 属性；`array` 只检查 `class=byte` 与 `length` 上限），却不检查 `array` 标签上的 `method` 属性。JDK 1.6（WebLogic 10.3.6 自带）的 XMLDecoder `ObjectHandler#startElement` 对所有标签统一处理属性：先按 `class` 属性 `setTarget`、按 `method` 属性 `setMethodName`，再进入标签名分支（分支内会再覆盖一次）；`array` 分支只把 target 覆盖成 `Array.class`/数组类而**不覆盖 methodName**。于是 `<array method="forName"><string>目标类名</string></array>` 会以「`Object[].class` 的 Class 对象」为 target 去调 `forName`；而 JDK6 的 `java.beans.Statement#invokeInternal` 在 `target instanceof Class` 分支里对 target 找不到该方法（返回 null）时，还有最后的容错回退 `m = ReflectionUtil.getMethod(Class.class, methodName, argClasses)`，于是在 `Class.class` 上找到并执行 `forName(String)`，返回目标类 `Class`——等价于被禁的 `<class>` 元素，成为 CVE-2019-2729 的绕过原语。

## 原理

- **补丁黑名单**：WebLogic 用 `weblogic.wsee.workarea.WorkContextXmlInputAdapter` 以 XMLDecoder 解析 SOAP 的 WorkContext（公开包 `bea_wls9_async_response.war`、`wls-wsat.war`）。CVE-2019-2725 的 validate 黑名单完全禁止 `object`/`class`/`new`/`method`，对 `void` 遍历属性只要出现非 `index` 属性即抛错；`array` 取 `class` 属性若非 `byte` 抛错，并对 `length` 做 `MAXARRAYLENGTH`/`OVERALLMAXARRAYLENGTH` 长度检查。全部是「按标签名 + 少数属性」的黑名单，`array` 的 `method` 属性不在检查范围内。
- **JDK6 XMLDecoder 解析模型**：SAXParser + `ObjectHandler`。`startElement` 为标签 new 一个 `MutableExpression`（四个字段 target / methodName / property / argV）；`endElement` 调 `Expression#getValue()`：`if (this.value == unbound) { this.setValue(this.invoke()); } return this.value;`（`unbound` 是静态 `new Object()`，只要没被 `setValue` 过首次必走 `invoke`）→ `java.beans.Statement#invokeInternal` 做反射调用。Java/object 标签在 startElement 里已 `setValue`（java 设为输入流 this.is）故后续不会再次 invoke；`lookup`（idref）也会 `return this.getValue(e)` 触达 Expression。
- **属性在分支前统一生效**：`ObjectHandler#startElement` 在解析标签名前先做：`className = attributes.get("class"); if (className != null) e.setTarget(classForName2(className));`、`methodName = attributes.get("method"); if (methodName == null && property == null) methodName = "new"; e.setMethodName(methodName);` 以及 `index`/`property`/`id`/`idref`/`field` 的通用处理。之后按 `name` 分支：`string` 和基础类型分支会 `setTarget(String.class/基础包装类)`+`setMethodName("new")` 覆盖掉用户给的 class/method（不可控）；`class` 分支 `setTarget(Class.class)、setMethodName("forName")`（已被禁）；`void` 分支只有 `if (e.getTarget()==null) e.setTarget(this.eval())`（eval 取父标签 Expression 的 getValue，无起始入口）；`array` 分支：`subtype = attributes.get("class") ?? Object.class`，`length` 非空时 `setTarget(Array.class)+addArg(subtype)+addArg(Integer(length))`，否则 `setTarget(Array.newInstance(subtype,0).getClass())` —— **不调用 setMethodName**，用户写的 `method` 属性原样保留。
- **array 的 target 限制与枚举**：因 `class` 只能是 `byte` 或省略，array 的 target 要么 `Array.class`、`byte[].class`，要么 `Object[].class`（Class 实例，但不是 `Class.class`），所以不能直接调 `Class.forName`。调试时可用 `<array method="getMethods">` 列出 target（如 `Object.class` 的 9 个 public 方法）方法集合观察方法查找路径。
- **invokeInternal 的容错回退（关键）**：`target instanceof Class` 分支按 methodName 处理 `new`→`newInstance`、`newInstance` 且 `((Class)target).isArray()`→`Array.newInstance(...)` 等特殊情形；随后 `m = ReflectionUtil.getConstructor((Class)target, argClasses);`；`if (m == null && target != Class.class) { m = ReflectionUtil.getMethod((Class)target, methodName, argClasses); }`（在 `Object[].class`/`byte[].class` 上找 `forName` 得 null）；最后 `if (m == null) { m = ReflectionUtil.getMethod(Class.class, methodName, argClasses); }` —— 用 `Class.class` 兜底找到了 `forName(String)` 并执行。
- **成型**：`<array method="forName"><string>目标类</string></array>` 返回 `Class.forName("目标类")` 的 Class，达到 `<class>` 标签的等价效果（即 CVE-2019-2729）；拿到 Class 后在没有被覆盖的 methodName（默认 `new`）下用 `<void>` 子元素按任意构造参数实例化目标类，重建 `class` 标签+任意构造器的能力。原文总结根因：JDK1.6 的 XMLDecoder 把所有标签属性统一处理却没有有效性验证，精心构造即产生解析偏差。
- **白名单补丁后的封堵**：后续补丁改为 `validateFormat()`/`WorkContextFormatInfo` 白名单，`array` 仅允许 `class=byte`/`length` 属性、不再接受 `method`，`forName` 一类等价属性整体失效。

## 触发条件

- WebLogic 10.3.6 等自带 JDK 1.6 的版本（JDK6 的 `ObjectHandler`/`Statement.invokeInternal` 实现是此偏差前提）；已打 CVE-2019-2725 的 class 黑名单补丁但未打 CVE-2019-2729 白名单补丁。
- `/_async/*` 或 `/wls-wsat/*` 端点可达且未授权（WorkContext 反序列化发生在认证前）。
- 攻击者能向端点提交 `Content-Type: text/xml` 的 SOAP 请求，WorkContext 内可控 XML 标签。
- 目标 JDK6 的 XMLDecoder 支持 `<array method=...>` 属性流（JDK 1.7 之后修正，不再受理 array 的 method 属性；文章只说明 JDK6 下的现象）。

## 利用步骤

1. 用 WorkContext 探针确认补丁状态：`<void>` 带非 index 属性会抛 "Invalid attribute for element void"，`<array class="非byte">` 会抛 "The value of class attribute is not valid for array element."（对应 2725 黑名单已生效、class 已被禁）。
2. 在 `<java class="java.beans.XMLDecoder">` 下放 `<array method="forName"><string>目标类全名</string></array>`（不写 length → target 被设为 `Object[].class`，`method` 属性不在 validate 检查内）。
3. XMLDecoder 解析：startElement 设 `target=Object[].class`、`methodName=forName`；endElement → `Expression.getValue()` → `Statement.invokeInternal`：`target instanceof Class` 分支在 `Object[].class` 上找不到 `forName` → 回退 `ReflectionUtil.getMethod(Class.class, "forName", ...)` → 执行 `Class.forName(目标类名)` 返回目标类 Class（等价被禁的 `<class>` 标签）。
4. 以该 Class 为父表达式 target，用 `<void>` 等元素传任意构造参数实例化目标类并调用方法（默认 methodName 为 `new` 即 newInstance；公开利用中可接 `oracle.toplink.internal.sessions.UnitOfWorkChangeSet` 类构造器做二次反序列化）。
5. 排查/调试时可先 `<array method="getMethods">` 枚举 target 的方法，或利用 `id`/`idref` 的 lookup（会触发 Expression 求值）拼链式调用。

## PoC

按机制还原的最小 WorkContext 结构示意（原文为挖掘思路分析，只给到 array method 原语，未附完整 POST 利用链）：

```xml
<work:WorkContext xmlns:work="http://bea.com/2004/06/soap/workarea/">
  <java class="java.beans.XMLDecoder">
    <!-- array 分支不覆盖 methodName；无 length 时 target=Object[].class -->
    <array method="forName">
      <string>TARGET_CLASS</string>
      <void><!-- 可选：以返回的 Class 为 target 传构造参数实例化 --></void>
    </array>
  </java>
</work:WorkContext>
```

## 变体与关联

- 关联：[[web-java-component-weblogic-cve-2019-2729-array-forname-unitofworkchangeset-deserialization]]（同一 `array method="forName"` 原语用于 CVE-2019-2729 完整利用链：取 Class 后借 UnitOfWorkChangeSet(byte[]) 构造器二次反序列化 ysoserial 载荷，并给出白名单 validateFormat 规则）；
- 关联：[[web-java-component-weblogic-cve-2019-2729-xmldecoder-field-property-class-bypass]]（同一 2729 的另一条绕过：field 静态属性 + property 取 Class，针对 12.1.3/JDK 1.7）；
- 关联：[[web-java-component-weblogic-cve-2019-2725-asyncresponse-workcontext-processbuilder]]、[[web-java-component-weblogic-workcontext-xmldecoder-cve-2017-10271]]（同入口家族的 void/array 直接命令执行与 object→void 绕过阶段）；
- 变体/后续方向：原文遗留 `id`/`idref`（lookup 会执行 Expression）构造链式调用、`field` 属性读取 public static 属性（`getFieldValue` 调 `FieldUtil.getField`→`Class.getField`，只限 public static）；白名单补丁后这些属性/标签均被枚举拒绝。

## 检测与防御

- 修复：升级到 CVE-2019-2729 的白名单补丁（`validateFormat()`/`WorkContextFormatInfo` 只放行 string/int/long/byte/boolean/short/char/float/double、array(class=byte,length)、void(index)、java(class=java.beans.XMLDecoder,version)）；无法升级时删除/禁用 `bea_wls9_async_response.war`、`wls-wsat.war` 或限制 `/_async/*`、`/wls-wsat/*` 访问，仅放行受信主机。
- 检测：WorkContext 请求体出现 `<array` 带 `method` 属性（尤其 `method="forName"`、`method="getMethods"`）、出现 `java.beans.XMLDecoder`、异常组合的属性名（class/method 与 array 同时出现）；对 wls-wsat / _async 端点的高频 POST 与异常 XML 结构。
- 加固：对 XMLDecoder 这类按标签+属性驱动的反射解析，白名单应枚举「标签×允许属性×属性值」，仅限制标签名会被未列管属性（如 array 的 method）绕过；最小化 WebLogic 内部 Web 服务暴露面。
