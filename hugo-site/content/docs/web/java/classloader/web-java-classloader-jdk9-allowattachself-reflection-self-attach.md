---
id: web-java-classloader-jdk9-allowattachself-reflection-self-attach
title: JDK 9+ 反射改写 HotSpotVirtualMachine.ALLOW_ATTACH_SELF 绕过 allowAttachSelf 限制，实现进程内 self-attach
type: scenario
domain: web
path: web/java/classloader
technique: jdk9-allowattachself-reflection-self-attach
tags:
- java
- jvm
- attach
- instrument
- reflection
- jdk9
- self-attach
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: JDK 9+
verification:
  verified_by: verifier-V891
  verified_at: '2026-11-17T05:21:15+08:00'
  notes: 已对照原文与43张截图核对：ALLOW_ATTACH_SELF 静态字段/ProcessHandle::current 源码、JDK 9.0.4 与 11.0.11 均 Class changed! 实测一致；版本 JDK9+ 为原文明确
url: /docs/web/java/classloader/web-java-classloader-jdk9-allowattachself-reflection-self-attach/
draft: false
kb_aliases:
- allowAttachSelf
- ALLOW_ATTACH_SELF
- jdk.attach.allowAttachSelf
- self attach 自身 JVM
- Can not attach to current VM
- Attach API 自附加绕过
---

## 一句话结论

JDK 9 起默认禁止 Attach API 连接当前 VM，直接 attach 自身 PID 会抛 `java.io.IOException: Can not attach to current VM`。限制来自 `sun.tools.attach.HotSpotVirtualMachine` 的静态 final 字段 `ALLOW_ATTACH_SELF`（读取 VM 参数 `jdk.attach.allowAttachSelf`）；用反射取到该字段、通过 `Field.modifiers` 去掉 final 修饰符后 `setBoolean(null, true)`，即可在进程内完成 self-attach，随后正常走 instrument/agent 流程（原文实测 JDK 9.0.4 与 JDK 11.0.11 均成功）。

## 原理

- **限制点**：`HotSpotVirtualMachine` 静态初始化时执行 `ALLOW_ATTACH_SELF = "".equals(s) || Boolean.parseBoolean(s)`，其中 `s = VM.getSavedProperty("jdk.attach.allowAttachSelf")`；构造器中若 `(!ALLOW_ATTACH_SELF && (pid == 0 || pid == CURRENT_PID))` 则抛出 `IOException("Can not attach to current VM")`。`CURRENT_PID` 在静态块中通过 `ProcessHandle::current` 获取。
- **为什么能绕过**：`ALLOW_ATTACH_SELF` 虽是 `private static final`，但 JVM 对实例字段的 final 语义并不阻止通过反射修改“非静态常量”形态的 static final 字段；只需先用 `Field.class.getDeclaredField("modifiers")` 拿到修饰符字段，`setInt(field, field.getModifiers() & ~Modifier.FINAL)` 去掉 FINAL 位，再 `field.setBoolean(null, true)` 写入布尔值。类是静态初始化时读取该字段的，改完后新的 attach 调用即被放行。
- **为什么有价值**：在无法修改 JVM 启动参数（不能加 `-Djdk.attach.allowAttachSelf=true`）的场景里，只要能在目标 JVM 内执行 Java 代码，就能自行打开 self-attach，从而使用 Attach API/instrument 做内存马、动态 agent 加载或本地调试等后续操作。
- **边界**：该类位于 `jdk.attach` 模块，JDK 9～11 上反射会打印 illegal reflective access 警告；模块强封装更严格的版本（如默认 deny illegal access 的 JDK）可能需要额外的 `--add-opens jdk.attach/sun.tools.attach=ALL-UNNAMED`，原文未覆盖这些版本。原文实测环境为 JDK 9.0.4 与 JDK 11.0.11。

## 触发条件

- 目标 JVM 为 JDK 9 及以上，且 `jdk.attach.allowAttachSelf` 未显式设为 true。
- 攻击者已能在该 JVM 内执行 Java 代码（JSP、反序列化、表达式注入、脚本等），并且可以访问 `sun.tools.attach`（反射或 `--add-opens`）。
- 无 SecurityManager/自定义限制阻止 `setAccessible` 与 `Field.modifiers` 修改。

## 利用步骤

1. 先直接 attach 当前 PID，确认抛出 `Can not attach to current VM`（原文 `Test.main` 在 JDK 9.0.4 下复现）。
2. 反射获取 `sun.tools.attach.HotSpotVirtualMachine` 的 `ALLOW_ATTACH_SELF` 字段。
3. 将字段的 `modifiers` 去掉 `Modifier.FINAL`，并把值设为 `true`。
4. 再次调用 `VirtualMachine.attach(String.valueOf(ProcessHandle.current().pid()))`，attach 成功（原文随后用 attach 提供者/加载逻辑验证可用）。
5. 在其上继续执行 instrument 相关操作（加载 agent、redefine/retransform 等）。

## PoC

```java
Class<?> cls = Class.forName("sun.tools.attach.HotSpotVirtualMachine");
Field field = cls.getDeclaredField("ALLOW_ATTACH_SELF");
field.setAccessible(true);
Field modifiersField = Field.class.getDeclaredField("modifiers");
modifiersField.setAccessible(true);
modifiersField.setInt(field, field.getModifiers() & ~Modifier.FINAL);
field.setBoolean(null, true);

// 之后即可 attach 自身
VirtualMachine vm = VirtualMachine.attach(
        String.valueOf(ProcessHandle.current().pid()));
```

原文在 JDK 9.0.4 与 JDK 11.0.11 上执行上述代码后，self-attach 成功，控制台出现 `Class changed!` 与 `sun.tools.attach.AttachProviderImpl...: <pid>`。

## 变体与关联

- 等价的合法配置是启动参数 `-Djdk.attach.allowAttachSelf=true`；本卡适用于无法控制启动参数的场景。
- 与库内 `web-java-classloader-attach-api-jvmti-agent-memory-shell` 对比：该卡是“外部 shell 通过 Attach API 装载 agent”，本卡解决的是 JDK 9+ 下“在目标进程内部 self-attach”被默认禁止的问题，二者可组合（先绕过限制，再走 attach 内存马流程）。
- 后续若把 attach 用于加载恶意 agent，可关联 `deser-attach-agent-filterchain-memshell`、`memfd-fileless-agent-injection` 等卡。

## 检测与防御

- 启动参数显式设置 `-Djdk.attach.allowAttachSelf=false` 并保持默认；生产 JVM 禁用或限制 Attach API（如 JDK 21 的 `-XX:+DisableAttachMechanism`）。
- 监控对 `sun.tools.attach.HotSpotVirtualMachine`、`Field.modifiers` 的反射访问；JDK 17+ 启用强封装，避免 `--illegal-access=permit`。
- 对 `VirtualMachine.attach` 自身 PID、异常 `setAccessible` 与 illegal reflective access 警告做告警；RASP 可 hook Attach API 调用链。
