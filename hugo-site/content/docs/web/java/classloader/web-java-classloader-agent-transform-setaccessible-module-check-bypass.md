---
id: web-java-classloader-agent-transform-setaccessible-module-check-bypass
title: Agent 改写 java.lang.reflect.Field/Method.setAccessible：关闭 JDK9+ 模块访问检查，解锁依赖私有字段/方法的 JDK17 gadget
type: scenario
domain: web
path: web/java/classloader
technique: agent-transform-setaccessible-module-check-bypass
tags:
- java
- java-agent
- instrumentation
- javassist
- bytecode
- jdk17
- module
- reflection
- deserialization
- gadget
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:25:43+08:00'
  notes: 已对照原文通读全文与2张图片核对；agentmain 注入 Filter 内存马弹计算器、premain 删除 BaseJsonNode.writeReplace 的 VM options、Field/Method.setAccessible 改写 body 与原文逐句一致；改写后 gadget 成功执行无截图，confidence medium 合理，已知局限与全局副作用已写明
url: /docs/web/java/classloader/web-java-classloader-agent-transform-setaccessible-module-check-bypass/
draft: false
kb_aliases:
- setAccessible 模块检查绕过
- premain 改 Field.setAccessible
- agentmain 改 Method.setAccessible
- JDK17 反射私有字段
- InaccessibleObjectException 绕过
- 模块封装绕过
---

## 一句话结论

JDK9+ 的模块封装会让 gadget 对非 open 包的私有字段/方法 `setAccessible` 抛 `InaccessibleObjectException`；若能控制 JVM 启动参数（`-javaagent` 的 premain）或通过 Attach API 注入 agentmain，就用 `ClassFileTransformer` + javassist 把 `java.lang.reflect.Field.setAccessible`（及 `Method.setAccessible`）的方法体改成跳过 `checkCanSetAccessible(...)` 分支，之后再执行原 gadget 即可正常反射访问私有成员，在 JDK17 上复用原本被模块机制卡住的链。

## 原理

- **模块封装拦截点**：JDK9 起 `AccessibleObject.setAccessible(flag)` 先 `checkPermission()`，再在 `flag=true` 时调用 `checkCanSetAccessible(Reflection.getCallerClass())`，后者查询字段/方法所属包是否对调用方模块 `opens`；未开放即抛 `InaccessibleObjectException`（如 `module java.desktop does not "opens javax.swing.undo"`）。
- **改写而非绕过**：用 agent 在类加载/重转换阶段替换 `java.lang.reflect.Field` 的字节码，把 `setAccessible` 方法体改为“保留权限检查、但把 `checkCanSetAccessible` 的条件恒置为 false，直接 `setAccessible0($1)`”。此后 JVM 内所有 `Field.setAccessible(true)` 都不再做模块开放检查。
- **为什么用 agent**：`java.lang.reflect.Field` 是 JDK 核心类，普通反射改不了自己的 `setAccessible`；premain 在类加载阶段由 `ClassFileTransformer` 直接返回篡改后的字节码（启动前加载），agentmain 则对已加载类 `addTransformer(..., true)` + `retransformClasses`（重转换方法体）。两种方式都需要 agent jar 的 manifest 声明 `Can-Redefine-Classes`/`Can-Retransform-Classes: true`。
- **解锁的对象**：需要 `setAccessible` 写私有字段的 JDK17 gadget（如 EventListenerList/UndoManager 链要访问 `javax.swing.undo.CompoundEdit.edits`）、需要反射调用 `ClassLoader.defineClass`（把 `Method.setAccessible` 同样改写）或需要读 `TemplatesImpl._bytecodes` 等的场景。
- 为什么成立：模块检查是 `setAccessible` 方法体内的普通分支，不是 JVM 强制的内存保护；只要能在类定义层面改掉这个分支，后续所有反射调用共享同一份被改写的 `Field` 类，检查对全 JVM 失效。
- **适用边界要认清**：premain 需要目标 JVM 启动时带上 `-javaagent`（服务端通常不可控）；agentmain 可以运行中附加，但改写核心类受目标 JDK/JVMTI 限制，且能 attach 的场景往往直接注入内存马收益更高。该手法更常用于本地/受控环境构造与验证 JDK17 gadget，或有启动参数控制权的场景。

## 触发条件

- 目标为 JDK9+（模块封装生效），gadget 需要对非 open 包的字段/方法执行 `setAccessible(true)`。
- 能控制 JVM 启动参数（premain）或具备同 UID 的 Attach 权限（agentmain，配合 `com.sun.tools.attach.VirtualMachine`）。
- agent jar 打包了 javassist 等依赖，manifest 声明 `Premain-Class`/`Agent-Class` 与 `Can-Redefine-Classes`/`Can-Retransform-Classes: true`。
- 目标 JDK 的 `AccessibleObject` 内部实现与文章环境一致（不同大版本方法体/内部方法名可能变化，需要按版本调整 body）。

## 利用步骤

1. 复现拦截：在 JDK17 上运行依赖私有字段的 gadget/代码，确认抛 `InaccessibleObjectException` 并记录涉及的 module/package。
2. 编写 `ClassFileTransformer`：按 `className.replace("/", ".")` 匹配 `java.lang.reflect.Field`，用 javassist 取 `setAccessible`，`setBody` 为“checkPermission → if(false) checkCanSetAccessible → setAccessible0($1)”的等价体，返回新字节码。
3. 编写 agent：premain/agentmain 中 `inst.addTransformer(transformer, true)`，对已加载的 `java.lang.reflect.Field` 调 `retransformClasses`；需要改写 `Method.setAccessible` 时把目标类名换成 `java.lang.reflect.Method`。
4. 打 jar 并在 manifest 写 `Premain-Class`（或 `Agent-Class`）与两个 Can-*；premain 用 `-javaagent:agent.jar` 启动目标，agentmain 用 Attach API `attach(pid)` + `loadAgent(jar)`。
5. 再次运行 gadget：`setAccessible` 不再抛异常，私有字段读写/`defineClass` 反射调用成功；完成链后按需清理（premain 需重启，agentmain 可 `removeTransformer` 并重转换还原）。
6. 注意副作用：改写是 JVM 全局的，所有代码的 `setAccessible` 都失去模块检查，测试环境外使用需谨慎。

## PoC

```java
public class MyClassFileTransformer implements ClassFileTransformer {
    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        String className2 = className.replace("/", ".");
        if ("java.lang.reflect.Field".equals(className2)) {
            ClassPool pool = ClassPool.getDefault();
            try {
                CtClass c = pool.getCtClass(className2);
                CtMethod m = c.getDeclaredMethod("setAccessible");
                m.setBody("{ java.lang.reflect.AccessibleObject.checkPermission();\n" +
                          "  if (false) checkCanSetAccessible(java.lang.reflect.Reflection.getCallerClass());\n" +
                          "  setAccessible0($1); }");
                byte[] bytes = c.toBytecode();
                c.detach();
                return bytes;
            } catch (Exception e) { e.printStackTrace(); }
        }
        return new byte[0];
    }
}
```

```java
public class MyAgent {
    public static void premain(String args, Instrumentation inst) throws UnmodifiableClassException {
        inst.addTransformer(new MyClassFileTransformer(), true);
        for (Class<?> c : inst.getAllLoadedClasses()) {
            if ("java.lang.reflect.Field".equals(c.getName())) {
                inst.retransformClasses(c);   // 若在类加载前已注册 transformer，可省去
            }
        }
    }
}
```

```text
Manifest-Version: 1.0
Premain-Class: MyAgent
Can-Redefine-Classes: true
Can-Retransform-Classes: true
```

启动：`java -javaagent:agent.jar -jar gadget-runner.jar`；agentmain 场景把 manifest 改为 `Agent-Class` 并用 `VirtualMachine.attach(pid).loadAgent("agent.jar")`。

## 变体与关联

- 变体：改写 `java.lang.reflect.Method.setAccessible` 后，可反射调用 `ClassLoader.defineClass(String, byte[], int, int)` 在 JDK17 加载恶意类（否则同样被模块检查拦截）。
- 变体：直接改写 `java.lang.reflect.AccessibleObject.checkCanSetAccessible` 比逐个改 Field/Method 更彻底，但方法签名/内部实现随 JDK 版本变化更大。
- 关联：[[web-java-classloader-jdk17-class-module-field-spoof]]（用 Unsafe 伪造 `Class.module` 绕过同一限制的另一种思路）；[[web-java-deser-spring-aop-jdk17-templatesimpl-chain]]（JDK17 TemplatesImpl 链的模块兼容构造）；[[web-java-classloader-agentmain-javassist-filterchain-password-cmd-memshell]]（同一 agent+retransform 机制落到内存马的用法）；JDK EventListenerList 链卡（需要该绕过才能访问 `javax.swing.undo` 私有字段的 gadget）。
- 边界：premain 需要启动参数控制；agentmain 改写核心类可能受 JVMTI/类加载器约束；JDK 版本升级可能改变 `AccessibleObject` 内部结构导致 body 编译失败；全局关闭检查有副作用；能用 `--add-opens` 时那是最简单的配置替代。

## 检测与防御

- 检测：生产 JVM 启动参数中出现未知 `-javaagent`；运行中通过 Attach 加载 agent（jcmd `VM.command_line`/`VM.system_properties`、attach 审计、agent jar 文件出现）；`java.lang.reflect.Field`/`Method` 出现在类重转换事件中；JVM 日志中 agent load/unload 记录。
- 防御：`-XX:+DisableAttachMechanism` 关闭动态 attach（不影响启动参数）；生产环境审计 `-javaagent` 与 classpath 变化；运行账号最小权限；`--add-opens` 只按需开放。
- 加固：对 JVM 启动参数与 agent 加载做基线监控；关键服务使用不可变镜像/受控启动脚本；升级 JDK 后复核 `AccessibleObject` 行为；RASP 监控 Instrumentation/retransform 行为。
