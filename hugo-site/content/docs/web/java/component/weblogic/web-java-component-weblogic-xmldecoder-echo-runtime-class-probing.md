---
id: web-java-component-weblogic-xmldecoder-echo-runtime-class-probing
title: WebLogic XMLDecoder 回显 exp 构造期定位运行期类：不存在的 void method 从 NoSuchMethodException 读出 ExecuteThread，getDate 排除同名类，无 getter 字段只能反射
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-xmldecoder-runtime-class-probing
tags:
- weblogic
- xmldecoder
- echo
- debug
- nosuchmethodexception
- executethread
- wlsrequestexecutor
- connectionhandler
- deserialization
- java
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:13:29+08:00'
  notes: 已对照原文核对：NoSuchMethodException <unbound>=ExecuteThread.xxxxxxx()、getDate 探测、对 response 下断点见同步 ExecuteThread 栈、12.1.3 WlsRequestExecutor.connectionHandler 无 getter 需反射均与原文及图 04/05/09 一致；卡定位为构造期调试定位手法，非黑盒利用；10.0.3/12.1.3 为环境测试版本，未 set-versions。
url: /docs/web/java/component/weblogic/web-java-component-weblogic-xmldecoder-echo-runtime-class-probing/
draft: false
kb_aliases:
- XMLDecoder 报错看类名
- NoSuchMethodException 确定线程类
- getDate 判断 ExecuteThread
- XMLDecoder 回显调试
- connectionHandler 没有 getter 只能反射
- 对 response 下断点找到同步线程
---

## 一句话结论

构造基于当前线程上下文的 WebLogic XMLDecoder 回显 exp 时，若不确定 `Thread.currentThread()`、`getCurrentWork()` 或响应对象的真实类，可在 `<void method="不存在的方法名">` 调用看异常：XMLDecoder 抛出的 `java.lang.NoSuchMethodException: <unbound>=ExecuteThread.xxxxxxx()` 会把接收者的运行期类名带出来；两个同名 `ExecuteThread` 用 `weblogic.work.ExecuteThread` 独有的 `getDate` 做“不报错即命中”的探测区分；在调试器中改为对 response 对象下断点（而非 `getOutputStream`）可跟踪到同步 `ExecuteThread` 调用栈；`WlsRequestExecutor` 的私有 `connectionHandler` 字段没有 getter，XMLDecoder 的 `property` 不可用只能 `getDeclaredField` 反射。

## 原理

- **异常消息即类名 oracle**：XMLDecoder 的 `<void method="m">` 在接收者对象上按方法名做运行期反射查找；对象在 XML 里没有 Java 变量绑定，找不到方法时抛出的异常消息格式为 `<unbound>=<运行期类名>.<方法名>()`。因此故意调用不存在的方法 `xxxxxxx`，就能从服务端异常输出里读出对象的实际类名（如 `ExecuteThread`）。
- **同名类消歧**：存在两个简单类名都叫 `ExecuteThread` 的类（不同包）；对只在 `weblogic.work.ExecuteThread` 中存在的 `getDate` 发起调用，不抛 `NoSuchMethodException` 说明运行时对象正是该类，抛异常则不是——这是一种“方法存在性探测”。
- **响应对象定位**：WebLogic 中很多类都有 `getWriter`/`getOutputStream`，按函数名找候选极多；可按是否实现 `ServletResponse` 接口进一步筛选。调试时对 `ServletResponseImpl.getOutputStream` 下断点会落入异步线程，回显不了；改为对 response 对象自身下断点，可跟踪到同步工作线程 `Thread.currentThread()`（`ExecuteThread`）的调用栈（其间可见 `ServletRequestImpl.getResponse` → `WebAppServletContext` → 请求执行链），并可在调试器 Evaluate 中对当前线程求值验证回显。
- **无 getter 私有字段只能反射**：12.1.3 下 `getCurrentWork()` 返回 `ContainerSupportProviderImpl$WlsRequestExecutor`，它没有 `getResponse` 方法（报 `NoSuchMethodException: <unbound>=ContainerSupportProviderImpl$WlsRequestExecutor.getResponse()`）；其 `private final HttpConnectionHandler connectionHandler` 字段没有 getter，XMLDecoder 的 `property="connectionHandler"` 走 JavaBeans getter 会失败，必须 `getClass().getDeclaredField("connectionHandler")` + `setAccessible(true)` 反射取值，再 `getServletRequest().getResponse()`。
- **适用边界**：这些报错、断点与 Evaluate 都依赖能看到服务端异常输出和进程内调试（本地 IDEA 调试 WebLogic 或 JDWP），异常通常打到控制台/日志而非 HTTP 响应；因此它主要是 exp 本地开发期的定位手法，而非黑盒线上探测。

## 触发条件

- 正在为 WebLogic WorkContext / XMLDecoder 反序列化构造命令回显 exp（原文测试 10.0.3 与 12.1.3），需要确定线程类、WorkAdapter 类或 response 获取链。
- 可在本地或带调试环境复现目标 WebLogic（IDEA 附加调试、控制台可读 XMLDecoder 异常、可下断点 Evaluate）；或异常的日志/输出能被看见。
- XMLDecoder 的 `<void>` 元素未被目标补丁完全禁用（视版本与补丁而定）。

## 利用步骤

1. 在 WorkContext 的 `<java>` 中发送 `<void class="java.lang.Thread" method="currentThread"><void method="xxxxxxx"/></void>`，看异常输出：`java.lang.NoSuchMethodException: <unbound>=ExecuteThread.xxxxxxx()`，得到当前线程类简单名为 `ExecuteThread`。
2. 同名类探测：改调 `<void method="getDate"/>`，没有报错 → 运行时类为 `weblogic.work.ExecuteThread`；若报 `NoSuchMethodException` 则不是该类，换另一候选。
3. 响应对象定位：在调试器中对 `ServletResponseImpl.getOutputStream` 下断点只会落入异步线程；改为对 response 对象下断点，在同步 `Thread.currentThread()`（`ExecuteThread`）调用栈里看到 `ServletRequestImpl.getResponse()`，并在 Evaluate 执行 `((ServletRequestImpl) this.getCurrentWork()).getResponse().getWriter().write("xxxx")` 验证能否写回响应。
4. 12.1.3 下 `getCurrentWork()` 返回 `ContainerSupportProviderImpl$WlsRequestExecutor`，Evaluate `this.connectionHandler` 查看其候选方法（`getServletRequest()`、`getServletResponse()` 等），确认后写 exp 时反射 `getDeclaredField("connectionHandler")` + `setAccessible(true)`。
5. 类与链路确定后，按既有回显卡完成写响应。

## PoC

```xml
<!-- 1) 用不存在的方法让异常带出运行期类名 -->
<void class="java.lang.Thread" method="currentThread">
  <void method="xxxxxxx"/>
</void>
<!-- 控制台异常: java.lang.NoSuchMethodException: <unbound>=ExecuteThread.xxxxxxx() -->

<!-- 2) getDate 仅 weblogic.work.ExecuteThread 有：不报错即命中 -->
<void class="java.lang.Thread" method="currentThread">
  <void method="getDate"/>
</void>
```

```java
// 12.1.3：WlsRequestExecutor 没有 getResponse，connectionHandler 无 getter，只能反射
java.lang.reflect.Field field =
    ((weblogic.servlet.provider.ContainerSupportProviderImpl.WlsRequestExecutor) this.getCurrentWork())
        .getClass().getDeclaredField("connectionHandler");
field.setAccessible(true);
HttpConnectionHandler httpConn = (HttpConnectionHandler) field.get(this.getCurrentWork());
httpConn.getServletRequest().getResponse();
```

## 变体与关联

- 最终回显链（10/12 分流取 ServletResponseImpl、writeStream + 空 write 清理）见 [[web-java-component-weblogic-xmldecoder-universal-echo-servletresponse]]；本卡聚焦构造期的类定位方法与调试观察。
- 入口与补丁背景见 [[web-java-component-weblogic-workcontext-xmldecoder-cve-2017-10271]]、[[web-java-component-weblogic-cve-2019-2725-asyncresponse-workcontext-processbuilder]]。
- 变体：无调试器时可依赖目标版本已知类名（10.0.3 的 `ServletRequestImpl`、12.1.3 的 `WlsRequestExecutor`）直接写死，跳过探测。

## 检测与防御

- 修复 XMLDecoder 反序列化入口（wls-wsat 等），限制外部可达；对 WorkContext 中的 `NoSuchMethodException`/`xxxxxxx` 类探测载荷与 `getCurrentWork`、`connectionHandler` 等特征做 WAF/日志检测。
- 生产环境禁止暴露 JDWP/远程调试端口，避免进程内 Evaluate 与断点跟踪；对 WebLogic 进程开启最小权限与命令执行监控。
