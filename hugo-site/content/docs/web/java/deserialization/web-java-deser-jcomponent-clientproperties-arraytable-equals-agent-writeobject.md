---
id: web-java-deser-jcomponent-clientproperties-arraytable-equals-agent-writeobject
title: JComponent clientProperties ArrayTable 反序列化 equals 触发：动态 Agent 改写 writeObject 消除序列化期提前触发
type: scenario
domain: web
path: web/java/deserialization
technique: jcomponent-arraytable-equals-entry-agent-writeobject
tags:
- java
- deserialization
- gadget
- javax-swing
- jcomponent
- arraytable
- equals
- javaagent
- javassist
- instrumentation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1156
  verified_at: '2026-12-13T12:39:27+08:00'
  notes: 已对照原文全文核对，readObject的ArrayTable put触发equals入口与writeObject经get提前触发问题、Agent改写方案均与原文代码一致；原文无图且未演示端到端危害，confidence medium 合理
url: /docs/web/java/deserialization/web-java-deser-jcomponent-clientproperties-arraytable-equals-agent-writeobject/
draft: false
kb_aliases:
- JComponent readObject 触发 equals
- ArrayTable 反序列化入口
- clientProperties 键值对
- Java Agent 改写 writeObject
- Javassist retransform JComponent
- 序列化提前触发 equals 绕过
- 避免 writeObject 触发 gadget
---

# 一句话结论

`javax.swing.JComponent.readObject` 会把序列化流中的 `clientProperties` 键值对逐对放进 `ArrayTable`，第二次 `put` 时 `containsKey` 遍历已有键并调用第一个键的 `equals`——这是一个不依赖 hashCode 的反序列化 equals 触发入口；但 `JComponent.writeObject` 经 `ArrayTable.writeArrayTable → table.get(key)` 会先在**序列化阶段**触发同一个 equals，使 payload 在构造端就被点燃或破坏。用 Java 动态 Agent（Javassist retransform）临时改写 `JComponent.writeObject`，直接反射取出 `ArrayTable.table` 数组、按"数量 + 键值对"原样写出，即可产出 victim 端 `readObject` 可正常消费的字节流，把 equals 触发推迟到反序列化时刻。

# 原理

- **readObject 的 equals 入口**：`JComponent.readObject` 先 `defaultReadObject()`，再 `s.readInt()` 读键值对数量 `cpCount`，然后循环 `clientProperties.put(s.readObject(), s.readObject())`。`clientProperties` 是 `ArrayTable`。
- **ArrayTable.put**：表为空时直接存成 `Object[]{key, value}`；未超过数组阈值时先 `containsKey(key)`，其实现是遍历数组执行 `array[i].equals(key)`，命中则替换对应值。因此依次放入 `(o1, v1)`、`(o2, v2)` 时，第二次 put 会调用 `o1.equals(o2)`——第一个键的 `equals` 直接被调用，不需要 hashCode 相等或碰撞，key 可以是任意可序列化对象。
- **为什么能当触发点**：只要 `o1.equals(o2)` 的下游会走向危险方法（如 XString.equals 调对方 toString、集合 equals 调元素比较等），就等于在反序列化阶段获得一个"equals→下游链"的入口；它可作为 HashMap/HashSet（依赖 hashCode）之外的另一类触发容器，常用于绕开只封 hashCode 入口的黑名单。
- **序列化阶段的问题**：`JComponent.writeObject` 调用 `ArrayTable.writeArrayTable(s, table)`，后者为判断每对键值是否可序列化，会对每个 key 调用 `table.get(key)`；`get` 与 `containsKey` 一样遍历数组执行 `array[i].equals(key)`。于是攻击者在自己的 JVM 里 `serialize(payload)` 时就提前触发了 gadget（可能在构造端执行命令，或使对象状态改变、导致最终字节流不是想要的图），payload "造不出来"。
- **Agent 改写方案**：`writeArrayTable` 的语义只是"写数量 + 写键值对"，`get` 调用只是校验用途。用 javaagent 的 `Instrumentation.retransformClasses` + Javassist 把 `JComponent.writeObject` 的方法体替换为：`defaultWriteObject()` → 反射读 `$0.clientProperties` 的 `table` 字段 → `writeInt(键值对数量)` → 依次 `writeObject` 每个 key/value。这样完全跳过 `get/equals`，仍产出 `readObject` 期望的"cpCount + 2×cpCount 个对象"结构。
- **为什么 victim 不需要 agent**：序列化流格式只由攻击端写出的内容决定；victim 侧用原生 `JComponent.readObject` 读取同样的结构，`ArrayTable` 被重建时 `put` 自然触发 `o1.equals(o2)`，gadget 在反序列化时刻才执行。

# 触发条件

- 存在 Java 原生反序列化入口，且目标 classpath 含 `javax.swing.JComponent`（JDK 8 完整版/桌面模块常见；精简 JRE、`jlink` 裁剪或模块封装可能没有）。
- `JComponent`、`ArrayTable` 未在反序列化黑名单中。
- 需要 equals 型触发链：`o1.equals(o2)` 的下游能导向 toString/getter/任意方法等；本卡只提供入口，最终危害取决于所选 equals 链路。
- 构造 payload 的攻击端 JVM 能加载 javaagent（JDK 自带 `Instrumentation`，需 `-javaagent` 或 attach）；victim 端无此要求。

# 利用步骤

1. **选桥接对象**：确定一对 `o1`（equals 会调用对方 toString 等危险方法的对象）与 `o2`（下游 gadget 入口），保证二者可序列化且 victim classpath 中存在。
2. **构造 JComponent**：`new JPanel()`（JComponent 子类），反射创建 `javax.swing.ArrayTable`，把其 `table` 字段设为 `new Object[]{o1, v1, o2, v2}`（值可为任意占位串），再把该 ArrayTable 写入 JPanel 的 `clientProperties` 字段。
3. **加载改写 Agent**：agent 的 `ClassFileTransformer` 命中 `javax/swing/JComponent` 时，用 Javassist 取 `writeObject` 方法并 `setBody` 为直写逻辑（见 PoC），返回新字节码后 retransform。
4. **序列化**：`serialize(jpanel)` 在 agent 生效的 JVM 中执行，不再提前触发 equals，得到结构为 `defaultWriteObject + cpCount + 键值对` 的字节流。
5. **投递反序列化**：victim `readObject` 读入两对键值，第二次 `put(o2, v2)` 时 `containsKey` 调用 `o1.equals(o2)`，进入下游链。
6. **验证**：在 equals 桥接对象里放可观测副作用（如 log/命令），先证明触发点，再替换为实际利用链。

# PoC

```java
// javaagent 的 transformer：改写 JComponent.writeObject，直接按 table 数组写键值对
public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                        ProtectionDomain pd, byte[] classfileBuffer) {
    if (!"javax/swing/JComponent".equals(className)) return null;
    try {
        ClassPool pool = ClassPool.getDefault();
        CtClass cc = pool.get("javax.swing.JComponent");
        CtMethod w = cc.getMethod("writeObject", "(Ljava/io/ObjectOutputStream;)V");
        w.setBody(
          "{" +
          "  $1.defaultWriteObject();" +
          "  try {" +
          "    Object t = $0.clientProperties;" +
          "    java.lang.reflect.Field f = t.getClass().getDeclaredField(\"table\");" +
          "    f.setAccessible(true);" +
          "    Object[] tab = (Object[]) f.get(t);" +
          "    $1.writeInt(tab.length / 2);" +
          "    for (int i = 0; i < tab.length; i++) { $1.writeObject(tab[i]); }" +
          "  } catch (Exception e) { throw new java.io.IOException(e.toString()); }" +
          "}");
        byte[] bytes = cc.toBytecode();
        cc.detach();
        return bytes;
    } catch (Exception e) { return null; }
}
```

```java
// 构造 payload：clientProperties.table = {o1, "1", o2, "2"}
JPanel j = new JPanel();
Class<?> atClass = Class.forName("javax.swing.ArrayTable");
Object arrayTable = ReflectionUtil.createWithoutConstructor(atClass);
Object[] table = new Object[]{o1, "1", o2, "2"};
ReflectionUtil.setField(arrayTable, "table", table);
ReflectionUtil.setField(j, "clientProperties", arrayTable);
byte[] stream = SerializeUtil.serialize(j);   // 需在 agent 生效的 JVM 中执行
```

# 变体与关联

- **不写 agent 的替代**：手工拼字节流（按 `JComponent` 的 classdesc + `defaultWriteObject` 字段 + `cpCount` + 键值对的格式）或在序列化后离线修补字节，目标同样是跳过 `get` 调用、只保结构。
- **JComponent 家族的其它入口**：`AbstractAction`、`actionMap` 等同样使用 `ArrayTable`；`AbstractAction.readObject → putValue → firePropertyChange` 是另一条以 ArrayTable 同名键触发 equals 的路径，见 [[web-java-deserialization-abstractaction-putvalue-firepropertychange-xstring-tostring]]（本卡触发点是 `JComponent.readObject` 的 `clientProperties`，无需修改键名）。
- **equals 桥接下游**：XString.equals→toString（[[web-java-deser-jdk-xstring-equals-tostring]] 等）、其它"equals 调对方 toString/getter"的桥接类；触发容器角度与 HashMap/HashSet（[[web-java-deser-commonscollections-cc7-hashtable-equals-lazymap]]）互为替代。
- **动态 Agent 的通用价值**：凡"writeObject/writeReplace 在序列化阶段改变对象图或提前触发 gadget"的场景，都可用同法在构造端临时改写，产出 victim 兼容的流；这是 gadget 链验证与构造（证明非误报）的通用手段。
- **边界**：目标无 `javax.swing`、黑名单封 `JComponent`/`ArrayTable`、存在 `ObjectInputFilter` 深度/类限制时触发点不可用；agent 只能解决构造端问题，不能绕过 victim 端过滤。

# 检测与防御

- 检测：反序列化流中出现 `javax.swing.JPanel`/`JComponent` 与 `javax.swing.ArrayTable`、且 `clientProperties` 含多个键值对；键对象类型可疑（XString、代理、fastjson 容器等）；同一流中 equals 桥接类与下游 gadget 类共现。
- 防御：`ObjectInputFilter` 黑名单覆盖 `javax.swing.JComponent`/`JPanel`/`ArrayTable` 及桥接类（不能只封 HashMap/HashSet 等高危 hashCode 入口）；限制 `TemplatesImpl` 等下游反射利用面。
- 加固：精简 JRE 移除未使用的 Swing/桌面模块；升级 JDK 的序列化过滤能力；避免对不可信数据做原生反序列化；对反序列化入口做类白名单。
