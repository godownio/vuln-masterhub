---
id: web-java-classloader-fake-jvmtienv-allocate-jit-native-rce
title: 伪造 JVMTIEnv 覆写 Allocate 函数指针，借 JIT 可执行区写 shellcode，实现纯 Java 跨平台任意 Native 代码执行
type: scenario
domain: web
path: web/java/classloader
technique: java-fake-jvmtienv-allocate-jit-native-code-exec
tags:
- java
- jvm
- jvmti
- jplisagent
- native
- shellcode
- jit
- aslr
- dep
- unsafe
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V891
  verified_at: '2026-11-17T05:21:21+08:00'
  notes: 已对照原文与截图核对：0x168 Allocate 偏移、fake env 自指布局、crash pc=0x219d1b1a990、JIT ERW 0x600000 区、8u271 弹计算器均一致；Linux 侧仅注释未实测，卡中已标 medium
url: /docs/web/java/classloader/web-java-classloader-fake-jvmtienv-allocate-jit-native-rce/
draft: false
kb_aliases:
- JVMTIEnv 函数指针劫持
- Allocate 偏移 0x168
- JIT RWE shellcode
- 纯 Java 任意 Native 代码执行
- 绕过 NX/DEP
- 内存扫描绕过 ASLR
- Java 绕过 RASP
---

## 一句话结论

在已能伪造 `JPLISAgent`/`JVMTIEnv` 的前提下，把伪造 `JVMTIEnv` 对象中偏移 `0x168`（JDK 8 x64 的 `Allocate` 函数指针槽）改写为 shellcode 地址；反射构造 `InstrumentationImpl` 并调用 `redefineClasses` 触发 native 代码里的 `allocate(jvmtienv, ...) → (*jvmtienv)->Allocate(...)` 间接调用，即可劫持 RIP。首次在堆内存执行会因 NX/DEP 崩溃（崩溃 PC 正是 shellcode 地址，证明控制成功）；再利用 JVM 的 JIT code cache（天生 RWE）写入 shellcode，并用内存扫描绕过 ASLR 找到该区域，即可在纯 Java 环境下执行任意 native 代码（原文在 Win10 + JDK 8u271 x64 弹出计算器），可用于绕过 RASP 做命令执行、文件读写、数据库连接等。

## 原理

- **间接调用点**：native `redefineClasses` 中 `jvmtienv = jvmti(agent) = agent->mNormalEnvironment.mJVMTIEnv`，随后的 `allocate(jvmtienv, bytecount)` 实现为 `(*jvmtienv)->Allocate(jvmtienv, bytecount, &resultBuffer)`。`jvmtienv` 完全来自攻击者伪造的 `JPLISAgent` 字段，因此其指向的“JVMTIEnv 对象”和其中的函数表指针都可控。
- **函数指针布局**：真实 JVMTIEnv 对象的第一个字段是函数表指针（原文内存窗中可见大量函数指针）。攻击者把 fake env 的首字段指向自身（`[fakeEnv] = fakeEnv`），再把 `fakeEnv + 0x168` 写成 shellcode 地址——这样 `(*jvmtienv)->Allocate` 就跳到 shellcode。原文第一次尝试即得到 `EXCEPTION_ACCESS_VIOLATION ... at pc=<shellcode地址>`，说明 RIP 已被精确接管。
- **绕过 NX（DEP）**：堆内存默认可写不可执行，直接执行 shellcode 会访问违例。JVM 的 JIT 代码缓存区天生具备 RWE（原文 x64dbg 内存布局显示一块 `ERW`、大小 0x600000 的区域），只要把 shellcode 写进该区域并从那里执行即可。
- **绕过 ASLR（找 JIT 区）**：JIT 区地址随机。原文改用内存扫描：从 `Unsafe.allocateMemory` 返回地址附近按 4 字节步进读指针，筛选落在“与 allocateMemory 同一高 32 位地址段、但不是同一 0xffffff 段、16 进制串不以连续 0 结尾、不以 `bebeb0`/`abebeb` 等可疑尾缀结尾”的候选，再检查该地址首字节是否为 `0x55`、`0xE8`、`0xA0`、`0x48`、`0x66` 等 JIT 函数序言特征，命中即视为 JIT code bed；随后把 fake env 与 shellcode 一起布局到该区域，并让 `+0x168` 指向紧随其后的 shellcode。
- **跨平台性**：Offset 0x168、指针位数（Linux 12 位 16 进制地址）、`jvmtiOffset` 与指纹字典随平台/JDK 版本不同；原文给出一套 Linux JDK8u301 的指纹与偏移注释，但实际成功弹计算器的截图是 Windows（Win10 + 8u271 x64），Linux 侧按 `confidence: medium` 对待。

## 触发条件

- 已能在目标 JVM 内执行 Java 代码并使用 `Unsafe`（JDK 8 为主；JDK 9+ 模块封装会显著增加难度）。
- 能伪造或取得 `JPLISAgent`/`JVMTIEnv` 并反射构造 `sun.instrument.InstrumentationImpl`（参见指纹伪造 / AgentNoFile 等路线）。
- 目标进程存在可写可执行的 JIT code cache 区（默认 JVM 即有），且未开启 W^X/写保护加固。
- 已知当前 JDK 构建的 `Allocate` 偏移（0x168）与定位 JIT 区的扫描参数；无 RASP 对内联调用与 `Unsafe` 任意写进行阻断。

## 利用步骤

1. 取得 `Unsafe` 与 `allocateMemory` 返回地址（作为内存扫描锚点）。
2. 扫描定位 JIT code cache 区域（按地址区间、可疑尾缀过滤 + 序言字节 `0x55/0xE8/0xA0/0x48/0x66` 判定）。
3. 在选定地址 `bed` 处布局：`bed + 8 = bed + 0x10`（`mNormalEnvironment.mJVMTIEnv` 指向 fake env），`bed + 0x10 = bed + 0x10`（fake env 自指作为函数表），`bed + 0x10 + 0x168 = bed + 0x10 + 0x168 + 8`（`Allocate` 槽指向紧随其后的 shellcode）。
4. 把 shellcode 字节写入 `bed + 0x10 + 0x168 + 8` 起的位置。
5. 以 `bed` 为 agent 地址构造 `InstrumentationImpl(bed, true, true)`，调用 `redefineClasses(...)` 触发 native `allocate`，RIP 进入 shellcode。
6. 验证：原文成功执行弹计算器 shellcode；崩溃实验里 `Problematic frame` 的 PC 与 shellcode 首地址一致，可作为 RIP 劫持证据。

## PoC

```java
long bed = scanForJitCodeBed(unsafe, allocateMemory); // JIT RWE 区地址
unsafe.putLong(bed + 8, bed + 0x10);                  // **jvmtienv
unsafe.putLong(bed + 8 + 8, bed + 0x10);              // *jvmtienv 自指
unsafe.putLong(bed + 0x10 + 0x168, bed + 0x10 + 0x168 + 8); // 覆写 Allocate 函数指针
for (int k = 0; k < shellcode.length; k++) {
    unsafe.putByte(bed + 0x10 + 0x168 + 8 + k, shellcode[k]);
}
Class<?> cls = Class.forName("sun.instrument.InstrumentationImpl");
Constructor<?> ctor = cls.getDeclaredConstructors()[0];
ctor.setAccessible(true);
Object impl = ctor.newInstance(bed, true, true);
Method redefine = cls.getMethod("redefineClasses", ClassDefinition[].class);
ClassDefinition cd = new ClassDefinition(Class.class, new byte[]{});
redefine.invoke(impl, new Object[]{ new ClassDefinition[]{ cd } }); // 触发 allocate
```

内存扫描的核心判定（原文）：候选指针需落在 `allocateMemory` 同一 4GB 段内、避开同 `0xffffff` 段与可疑尾缀，且 `unsafe.getByte(target)` 为 `0x55/0xE8/0xA0/0x48/0x66` 之一。`0x168` 为 JDK 8 x64 的 `Allocate` 偏移，其他版本需按实际内存布局确认。

## 变体与关联

- 与 `web-java-classloader-agent-self-build-jplisagent-java-vm-method-parse`、`web-java-classloader-agentnofile-jni-getcreatedjavavms-jvmtienv` 等卡共用伪造/取得 `JPLISAgent` 的思路，但本卡目标是“函数指针劫持 + native 代码执行”，不是类重定义。
- 与 `web-java-classloader-agentnofile-jni-getcreatedjavavms-jvmtienv` 对比：该卡用 shellcode 精确取 `JVMTIEnv` 后走正规 `redefineClasses`；本卡把 `JVMTIEnv` 本身当攻击面，改写函数表获得任意 native 执行。
- 与二进制/JIT 相关利用（如浏览器 JIT ROP）思路相通，但发起点与载荷注入均在纯 Java 层，最终可绕过依赖 Java 层的 RASP 实现命令执行/文件操作。

## 检测与防御

- 监控 `Unsafe.putLong/putByte` 对非 Java 堆、尤其是 JIT/code cache 区域的写入（RASP 可插桩 `Unsafe` 关键方法）。
- 对 `InstrumentationImpl` 的反射构造与 `redefineClasses/retransformClasses` 异常调用做告警；校验 JVMTI 函数表指针是否指向合法模块区间。
- 启用 JVM W^X/代码缓存写保护（较新 JDK 的 `-XX:+UseWX`/相关加固）、限制 `Unsafe` 使用与模块强封装。
- 升级 JDK 并使用受支持版本，减少已知偏移；结合类字节码完整性、JVMTI 事件与离线内存取证。
