---
id: json-reflection-dispatch-arbitrary-instantiation-invoke
title: JSON 反射调度接口 controller/task/data 可控：任意对象实例化 + 任意无参方法调用（ProcessBuilder.start 命令执行）
type: scenario
domain: web
path: web/java/rce
technique: json-reflection-dispatch-instantiation-invoke
tags:
- java
- rce
- reflection
- processbuilder
- code-audit
- json
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1226
  verified_at: '2026-12-14T07:04:59+08:00'
  notes: 已对照原文任意对象实例化一节与 4/4 图片核对：controller/task/data 三要素可控，排除入口类名仅防递归，ProcessBuilder.start 无参调用 PoC 与生成 hacked.jsp 截图一致；未验证点：原文未写明 JSON 绑定库，Gson/Unsafe 构造细节属推断，confidence 维持 medium
url: /docs/web/java/rce/json-reflection-dispatch-arbitrary-instantiation-invoke/
draft: false
kb_aliases:
- 反射调度接口
- controller task data 反射
- 任意对象实例化任意方法调用
- JSON 驱动反射执行
- ProcessBuilder.start 反射命令执行
---

## 一句话结论

当应用提供"调度/反射执行"接口，把请求 JSON 中的类名（controller）、方法名（task）和构造数据（data）直接交给反射逻辑——`Class.forName` 实例化目标类并按 task 调用其无参方法——攻击者即可实例化 `java.lang.ProcessBuilder`（data 作为命令数组）并调用 `start()`，一步完成任意命令执行；对调度器自身类名的排除（如禁止 controller 等于入口类名）只防递归，不构成安全白名单。

## 原理

- **三要素全部可控**：`controller` 决定 `Class.forName` 的目标类，`data` 决定实例化时灌入的字段/构造参数（具体绑定方式取决于实现所用的 JSON 库：Gson/Jackson 按类型构造并反射填字段，或直接把数组/对象作为构造参数），`task` 决定随后 `getMethod(task).invoke(obj)` 调用的方法名。
- **ProcessBuilder 作为现成利用体**：`java.lang.ProcessBuilder` 的命令列表可由 data（字符串数组）提供，`start()` 是无参方法，恰好满足"任意无参方法调用"的限制，进程以应用身份执行命令，无需额外 gadget 或出网。
- **为什么排除入口类名无效**：实现通常写成"若 controller 等于调度器自身类名则拒绝"，目的是防止递归实例化调度器；这只排除了一个类，classpath 上其它类（ProcessBuilder、文件操作类等）仍然可用，本质是无类/方法白名单的反射原语。
- **对象构造的细节**：若实现用 Gson/Jackson 从 data 反序列化为目标类型，需目标类可被实例化（无参构造或库的 Unsafe 路径）；ProcessBuilder 仅有 `ProcessBuilder(List<String> command)` 构造器，Gson 会走 Unsafe 分配并反射写入 command 字段，因此 payload 中 data 用字符串数组即可。
- **危害边界**：即使目标只允许调用"无参方法"，可用类仍很多（`ProcessBuilder.start`、各类 `open()`/`connect()`/`load()` 等），足以扩大为命令执行、SSRF、文件操作等；有类/方法白名单时才可能收敛。

## 触发条件

- 存在把用户可控的类名、方法名、参数数据交给反射执行的接口（JSON 字段名常见为 controller/task/data、className/methodName/params 等）；
- 未对类名、方法名做白名单（或白名单可绕过）；
- 调用目标方法的参数形态可控（无参或与 data 绑定一致）；
- 应用 classpath 含可利用类（JDK 自带 `java.lang.ProcessBuilder` 即可）。

## 利用步骤

1. 定位调度接口：审计/黑盒寻找接收 controller+task+data（或 className+methodName+params）并做反射调用的接口。
2. 先用无副作用类验证调度生效（如调用某个类的 toString/getClass 等无参方法），确认 data 的绑定形态（数组/对象/构造参数）。
3. 构造 RCE payload：controller 指向 `java.lang.ProcessBuilder`，task 为 `start`，data 为命令 argv 数组。
4. 发送请求，观察命令副作用（写文件/回连/DNS）。
5. 若被类名黑名单拦截，换其它含危险无参方法的类，或利用 data 绑定其它 gadget。

## PoC

```json
{"controller":"java.lang.ProcessBuilder","task":"start","data":["touch","hacked.jsp"]}
```

命令列表为 `touch hacked.jsp`，`start()` 无参调用即创建进程；把 argv 换成反弹 shell 或下载命令可进一步利用。

## 变体与关联

- 变体：controller/task/data 换成 `className/methodName/params`、`beanName.method(args)` 字符串等命名；绑定库换成 fastjson/Jackson/Gson 时构造细节不同。
- 变体：task 指向其它危险无参方法（`openConnection`、`load`、`close` 等）做 SSRF/文件操作。
- 关联：[[web-java-rce-reflect-invoke-endpoint-zipslip-jre-classes-bcel]]（同为参数化反射调用接口原语，但其利用体是 zip-slip 写 jre/classes + BCEL，复杂链）；[[web-java-rce-ruoyi-job-invoke-target-reflection-snakeyaml]]（产品化的 JobInvokeUtil 任意类方法调用 + SnakeYAML gadget）；[[web-java-rce-processimpl-constructor-reflect-exec]]（拿到反射后的进程创建底层替代）。
- 边界：类/方法白名单、禁用反射（SecurityManager 已废弃）、或调度接口仅允许固定 Bean 方法时链失效。

## 检测与防御

- 检测：请求体出现 `controller`/`task`/`data` 且 controller 为 JDK/危险类名（ProcessBuilder、Runtime、URLClassLoader 等）；反射日志出现 `Class.forName`、`getMethod`、`Method.invoke` 调用非业务类；应用进程派生异常子进程。
- 防御：禁止把用户输入用作类名/方法名；改为枚举/映射表分发；必须动态调度时使用固定白名单（类+方法签名）并校验参数类型；对调度接口加鉴权与审计。
