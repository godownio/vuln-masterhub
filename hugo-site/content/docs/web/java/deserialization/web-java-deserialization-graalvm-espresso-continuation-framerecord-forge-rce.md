---
id: web-java-deserialization-graalvm-espresso-continuation-framerecord-forge-rce
title: GraalVM Espresso Continuation 反序列化：伪造 FrameRecord 栈帧（method/bci/pointers）劫持 resume 执行流实现命令执行
type: scenario
domain: web
path: web/java/deserialization
technique: graalvm-espresso-continuation-framerecord-forge-rce
tags:
- java
- deserialization
- graalvm
- espresso
- continuation
- jdk-internals
- framerecord
- bytecode-bci
- rce
- ctf
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1062
  verified_at: '2026-12-11T04:32:55+08:00'
  notes: 已对照原文全文及10张图核对：FrameRecord链结构、bci只能指invoke且从下一条执行、PrinterSpooler bci83→exec、HashMap.removeNode bci283→aload10/areturn控制返回值、前两帧校验、动态代理+h换AnnotationInvocationHandler、lock/ensureMaterialized物化等均与原文一致；已补全PoC中原文exp的primitives[0]=89/284与pointers9/10/11取值说明；未设affected_versions（原文仅目标环境JDK21 GraalVM Espresso，非受影响区间）；未在本机复跑
url: /docs/web/java/deserialization/web-java-deserialization-graalvm-espresso-continuation-framerecord-forge-rce/
draft: false
kb_aliases:
- Espresso Continuation 反序列化
- ContinuationImpl stackFrameHead 伪造
- FrameRecord 篡改
- GraalVM 反序列化 RCE
- Continuation 栈帧劫持
- Espresso Coffee
---

## 一句话结论

GraalVM Espresso（Java on Truffle）的 `Continuation` 对象可被 Java 原生序列化，且官方明确声明其反序列化"不安全、等同于把 JVM 控制权交给攻击者"。攻击者拿到（或诱导程序读取）一个 Continuation 序列化文件后，可反射拿到内部的 `stackFrameHead` 栈帧链表，把中间帧的 `method`/`bci`/`pointers` 改写成任意 JDK 方法和字节码位置并重新序列化；目标程序 `resume()` 时会从伪造位置继续执行，配合嵌套帧控制返回值，最终拼出 `Runtime.exec("calc")` 式的任意命令执行。

## 原理

- Espresso 的 Continuation 为实现"挂起/恢复"，把执行状态保存在 `ContinuationImpl` 的 `stackFrameHead` 字段中：一条 `ContinuationImpl$FrameRecord` 链表，每个节点记录 `method`（java.lang.reflect.Method）、`bci`（字节码索引）、`pointers`（Object[] 局部变量表：实例方法 [0]=this、之后为参数与局部变量；静态方法 [0] 为第一个参数）和 `primitives`（long[]，存基本类型槽位）。
- 反序列化时这些字段被原样重建，`resume()` 直接信任它们：VM 认为"执行到 method 的 bci 处的一个 invoke 调用刚返回"，于是**从 bci 指向指令的下一条指令继续解释执行**。因此改 `method` 与 `bci` 就等于改写程序计数器与调用上下文。
- 实测约束：`bci` 只能指向 invoke 类指令（否则报 `Target bci is not a valid bytecode`）；帧链表最外层两帧受校验，第一帧必须是 `ContinuationImpl.run`，第二帧必须是 `ContinuationEntryPoint.start`（否则 `Wrong method on the recorded frames`），但中间帧完全可控——校验只认这两帧的方法身份，没有对帧内容做任何完整性/签名保护。
- 命令执行由两段伪造帧组合完成：第一段选 `sun.print.PSPrinterJob$PrinterSpooler.run`（Windows）中 bci=83 的 `invokestatic access$700(...)`（获取 `String[] execCmd`）调用点，从 86 的 `astore_2` 继续执行，随后 `Runtime.getRuntime().exec(execCmd)`；第二段利用"帧链中后一帧是前一帧的‘被调者’，其返回值会作为前一帧 bci 处 invoke 的返回值"这一语义，插入 `java.util.HashMap.removeNode` bci=283 的帧，从 286 执行 `aload 10; areturn`，把 `pointers[10]`（攻击者放入的 `String[]{"calc"}`）当作 `execCmd` 返回给 PrinterSpooler，从而控制 exec 的参数。
- 第一帧受校验的接口问题用动态代理解决：`ContinuationEntryPoint` 是接口且目标环境没有自定义实现类，用 `Proxy.newProxyInstance` 生成实现该接口的代理作为 entryPoint；再把代理的 `h` 字段换成 JDK 自带的 `sun.reflect.annotation.AnnotationInvocationHandler`（可序列化），使序列化文件在无自定义类的远程环境也能反序列化，而代理 handler 不参与恢复后的实际调用。
- 恢复前还需让待序列化的状态真正物化：反射调用 `ContinuationImpl.lock()` 与 `ensureMaterialized()`（首次 resume 前 `stackFrameHead` 为 null，仅存在于 native 内存），改完帧后 `unlock` 再写回文件，受害者下次启动读取该文件即触发。

## 触发条件

- 目标应用运行在 GraalVM Espresso（如 JDK 21 的 Java on Truffle，启用 `--experimental-options --java.Continuum=true`）并使用 `org.graalvm.continuations` Continuation 持久化/传输执行状态（文件、数据库、网络）。
- 攻击者能够向应用提供/替换 Continuation 的序列化数据（例如上传 state 文件、污染共享存储）。
- 目标 JDK 中存在可用作伪造帧的类与字节码位置（如 `sun.print.PSPrinterJob$PrinterSpooler` 与 `HashMap.removeNode`；bci 值随 JDK 版本/平台不同，需用 `javap` 现场定位）。
- 反序列化入口使用标准 ObjectInputStream 读取该对象图（无白名单/签名校验）。

## 利用步骤

1. 本地复现目标运行环境（Espresso + Continuation），先用 `Continuation.create()` + `resume()` 生成一份合法的 `state.serial.bin`，确认 `stackFrameHead` 帧链形状（run → start → ...）。
2. 写反射工具（createWithoutConstructor/createWithConstructor/get/setFieldValue），并准备 `ContinuationImpl$FrameRecord` 构造器 `(Object[], long[], Method, int)`。
3. 构造第一段伪造帧：`sun.print.PSPrinterJob$PrinterSpooler.run` + bci=83（`invokestatic access$700` 调用点），执行将从 86 `astore_2` 开始，随后 `Runtime.getRuntime().exec(execCmd)`。
4. 构造第二段伪造帧：`java.util.HashMap.removeNode` + bci=283（`invokevirtual afterNodeRemoval` 调用点），执行从 286 的 `aload 10; areturn` 开始，把 `pointers[10]` 作为返回值交给上一帧——即 execCmd。
5. 反射 `entryPoint`，把动态代理的 `h` 换成 `AnnotationInvocationHandler`，保证序列化文件在远程环境可反序列化。
6. `lock()` + `ensureMaterialized()` 物化帧链，读取 `stackFrameHead.next(第二帧).next`，将伪造帧插入到第二帧之后、并与原第三帧重新接链；`unlock()` 后把 Continuation 写回序列化文件。
7. 让受害者进程反序列化该文件并 `resume()`，执行流沿伪造帧走到 `Runtime.getRuntime().exec(["calc"])`，命令执行。

## PoC

关键帧构造（反射骨架，完整反射工具略）：

```java
// FrameRecord(Object[] pointers, long[] primitives, Method method, int bci)
long[] prim1 = new long[15];
prim1[0] = 89;                            // 原文 exp 取值（原文未解释语义，复现时照抄）
Object f1 = makeFrame(new Object[15], prim1,
        getMethod(Class.forName("sun.print.PSPrinterJob$PrinterSpooler"), "run", new Class[]{}),
        83); // 从 86 的 astore_2 继续，随后 Runtime.getRuntime().exec(execCmd)

Object[] p2 = new Object[15];
p2[9] = p2[10] = p2[11] = new String[]{"calc"}; // 返回值 = execCmd（原文同时置 9/10/11）
long[] prim2 = new long[15];
prim2[0] = 284;                           // 原文 exp 取 bci+1（原文未解释语义）
Object f2 = makeFrame(p2, prim2,
        getMethod(Class.forName("java.util.HashMap"), "removeNode",
                new Class[]{int.class, Object.class, Object.class, boolean.class, boolean.class}),
        283); // 从 286 的 aload 10; areturn 继续，返回 pointers[10]

// handler 换成 JDK 可序列化类
Object ep = getFieldValue(continuation, "entryPoint");
setFieldValue(ep, "h", makeAnnotationInvocationHandler());

// 物化后接链：run -> start -> f1 -> f2 -> 原第三帧
Object lockState = lockAndEnsureMaterialized(continuation);
Object head = getFieldValue(continuation, "stackFrameHead");
Object start = getFieldValue(head, "next");
Object third = getFieldValue(getFieldValue(start, "next"), "next");
setFieldValue(start, "next", f1);
setFieldValue(f1, "next", f2);
setFieldValue(f2, "next", third);
unlock(continuation, lockState);
writeObject(continuation, stateFile); // 受害者读入并 resume 即执行 calc
```

## 变体与关联

- 平台差异：Linux/macOS 对应 `sun.print.UnixPrinterJob$PrinterSpooler`；其他 JDK 版本中各方法 bci 与可用调用点需重新 `javap -c -p` 定位，可替换为任何"invoke 后紧跟可控参数装载 + 危险调用"的类（如执行链、加载链的 JDK 内部方法）。
- 返回值控制是通用子原语：任意"从 bci+ 开始执行 aload N; areturn"的帧都能把 `pointers[N]` 注入为上一层 invoke 的返回值；也可用这样做参数/局部变量注入，未必只用于命令参数。
- 关联：Java 原生反序列化入口与 gadget 链（`AnnotationInvocationHandler` 作为可序列化 Handler 复用）、GraalVM JS 沙箱逃逸类漏洞（同为 Graal 运行时信任边界问题）、Spring/业务层对反序列化数据缺少签名的场景。

## 检测与防御

- 根本防御：绝不反序列化不可信的 Continuation 状态（官方文档明确"只反序列化你自己挂起的 Continuation"）；对持久化状态文件做 HMAC/加密与完整性校验，或仅存于受控本地路径、限制跨信任边界传输。
- 若业务必须持久化，使用严格白名单的 ObjectInputFilter（仅允许预期类，拒绝 `ContinuationImpl` 之外的任意对象图/反射类）仍难覆盖帧内容篡改，故签名校验优先。
- 运行面加固：Espresso 进程降权、容器/沙箱隔离（seccomp、只读文件系统），限制可执行子进程；对 state 文件读取点做来源审计与告警。
- 升级/关注 GraalVM 安全公告；该风险属 API 设计边界（文档自述不安全），不能仅靠升级修补。
