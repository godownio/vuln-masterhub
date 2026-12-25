---
id: web-java-component-weblogic-coherence-permissioninfo-readexternal-dataInput-remoteconstructor
title: WebLogic Coherence 二阶反序列化：PermissionInfo.readExternal 隐式转 DataInput 进入 ExternalizableHelper.readObject，复用 RemoteConstructor 实现 RCE
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-coherence-readexternal-permissioninfo-datainput-readexternalizablelite
tags:
- java
- weblogic
- coherence
- deserialization
- second-order-deserialization
- externalizable
- t3
- iiop
- gadget-chain
- rce
- cve-2020-14756
cve:
- CVE-2020-14756
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V913
  verified_at: '2026-11-17T16:57:34+08:00'
  notes: 已对照8608原文与全部33张图核对：img03/04 readExternalizableLite(readUTF类名→loadClass→newInstance→value.readExternal→realize readResolve)、img08 case10、img09 readObject(DataInput)、img14 PermissionInfo.readExternal→readCollection、img15 readCollection(DataInput)→readObject、img22 RemoteConstructor implements ExternalizableLite、img17/img19 TemplatesImpl 走 ServerChannelInputStream.resolveClass 黑名单、img18 nType=11→readSerializable，链路与卡文一致。判重：与既有14756卡为同CVE架构下不同链（本卡PermissionInfo+readCollection+RemoteConstructor，既有卡AttributeHolder+PartialResult/extract），与2394/2135/14644非同链，force保留成立。修正：删除「非ObjectInputStream才走case10」误述（case由类型字节决定）；ServerChannelInputStream实为ObjectInputStream子类，readExternalizableLite经readUTF+loadClass绕过resolveClass；TemplatesImpl失败改为类型字节11→readSerializable→OIS黑名单；RemoteConstructor实例化归位realize→readResolve→defineClass并链接14644卡；触发条件按原文「打上10月补丁仍成功」；防御改为确认补丁覆盖loadClass路径。版本原文未给，已--clear。未复现。
url: /docs/web/java/component/weblogic/web-java-component-weblogic-coherence-permissioninfo-readexternal-datainput-remoteconstructor/
draft: false
kb_aliases:
- CVE-2020-14756 原始链
- PermissionInfo readExternal
- readCollection DataInput
- ExternalizableHelper readObject 黑名单绕过
- RemoteConstructor ExternalizableLite
- WebLogic 二阶反序列化
---

## 一句话结论

CVE-2020-14756 的另一条原始利用链：`com.tangosol.net.security.PermissionInfo.readExternal(ObjectInput)` 把入参传给声明为 `DataInput` 的 `readCollection`，后者对每个元素调用 `ExternalizableHelper.readObject(DataInput)`；该方法读取流中的类型字节，为 10 时进入 case 10 的 `readExternalizableLite`，按流中类名 `loadClass().newInstance()` 回调 `readExternal`，攻击者传入实现 `ExternalizableLite` 的 `RemoteConstructor` 即可绕过 JEP290 黑名单执行任意代码。

## 原理

- **入口类合法**：`PermissionInfo` 实现 `java.io.Externalizable`，标准反序列化会调用其 `readExternal(ObjectInput in)`。其中 `readCollection(in, setPrincipals, ...)` 的形参是 `DataInput`（`ObjectInput extends DataInput`，这是引用拓宽而非强制转换），因此 `ObjectInput` 被当作 `DataInput` 继续向下传递。
- **二阶 readObject**：`readCollection(DataInput in, Collection c, ClassLoader loader)` 在非 `PofInputStream` 分支循环调用 `ExternalizableHelper.readObject(in, loader)`。
- **黑名单盲区**：`ExternalizableHelper.readObject(DataInput)` 先判断 `in instanceof PofInputStream`，否则 `readObjectInternal(in, in.readUnsignedByte(), loader)`。类型字节为 10 时调用 `readExternalizableLite`：`readUTF` 读类名 → `loadClass(...).newInstance()` → 回调 `value.readExternal(DataInput)` → `realize` 中按需调用 `SerializationSupport.readResolve` 并给 `SerializerAware` 注入 serializer。类名完全由攻击者控制，且这条路径不经过 `ObjectInputStream.resolveClass`，因此不查 JEP290 黑名单。
- **gadget 约束**：类型字节 10 分支只接受实现 `ExternalizableLite` 的类。`RemoteConstructor` 正好实现 `ExternalizableLite, PortableObject, SerializationSupport, SerializerAware`，`readExternalizableLite` 回调其 `readExternal` 读入类定义与参数，随后 `realize` 调其 `readResolve → newInstance → RemotableSupport.defineClass` 加载攻击者字节码并实例化（静态代码块执行命令，gadget 细节见 [[web-java-component-weblogic-cve-2020-14644-remoteconstructor-defineclass-rce]]）。反之 `TemplatesImpl` 等标准 Serializable gadget 不满足条件：按 Serializable 写入时类型字节为 11，`readObjectInternal` 走 case 11 的 `readSerializable`（非 PofInputStream 时把 `DataInput` 转回/复用 `ObjectInputStream`）并调用 `readObject`，在 `ServerChannelInputStream.resolveClass` 处被黑名单拦截；强行把类型字节改成 10 也会因其未实现 `ExternalizableLite` 而强转/回调失败（原文实测）。
- **判据**：一个可用的首跳类需同时满足：实现 `Externalizable`；其 `readExternal(java.io.ObjectInput)` 能把入参传到声明为 `DataInput` 的 `readObject`/`readCollection` 等二阶 sink；二阶元素按类型字节 10 写入且实现 `ExternalizableLite`。case 10/11 由流中的类型字节决定，与流是否为 `ObjectInputStream` 无关：即使运行时流就是 `InboundMsgAbbrev$ServerChannelInputStream`（它继承 `ObjectInputStream` 并在 `resolveClass` 查黑名单），`readExternalizableLite` 走的是 `readUTF`+`loadClass`，不经过 `resolveClass`；只有按 Serializable 写入的元素走 `readSerializable` 时才会复用该 OIS 并在 `resolveClass` 被拦截。

## 触发条件

- 目标 WebLogic 的 classpath 含受影响 Coherence 组件（`ExternalizableHelper`、`PermissionInfo`、`RemoteConstructor` 等）。
- T3/IIOP 反序列化入口对攻击者可达且无需认证。
- 标准反序列化黑名单未拦截 `PermissionInfo`；且二阶类经 `readExternalizableLite` 的 `loadClass` 加载时未被有效黑名单拦截（原文实测在打上 10 月补丁的环境仍一发成功，说明当时补丁未覆盖该链；后续 CPU 若将链上类拉黑则失效）。

## 利用步骤

1. 在目标同版本 Coherence jar 中枚举实现 `readExternal(java.io.ObjectInput)` 且向下调用 `DataInput` 版 `ExternalizableHelper.readObject` 的类；`PermissionInfo.readExternal` 经 `readCollection` 满足条件。
2. 构造 `PermissionInfo` 序列化对象：写入 serviceName、可由标准反序列化产生的 signedPermission，并置位触发 readCollection 的布尔字段，使集合元素交给 `ExternalizableHelper.readObject`。
3. 集合元素使用实现 `ExternalizableLite` 的 `RemoteConstructor`，填入目标类定义与参数；也可换用 `AbstractExtractor` 子类（`MvelExtractor`/`ReflectionExtractor` 等实现 `ExternalizableLite`，原文 CASE2 即 extractor 方向）。
4. 经 T3/IIOP 发送序列化流；服务端 `readExternal → readCollection → readObjectInternal(case 10) → readExternalizableLite` 实例化并回调 `RemoteConstructor.readExternal`，执行代码。
5. 调试时可对照：若二阶元素按 Serializable 写入（类型字节 11），会进入 `readSerializable` 并在 `WebLogicObjectInputFilter` 报黑名单；改用实现 `ExternalizableLite` 的 gadget 并按类型字节 10 写入，才会走 `readExternalizableLite`。

## PoC

原文未给出可直接运行的完整 PoC，仅给出链结构与关键源码；最小链形状：

```
标准反序列化 PermissionInfo
  → PermissionInfo.readExternal(ObjectInput in)
    → readCollection(in /* 形参 DataInput */, ...) 
      → ExternalizableHelper.readObject(DataInput)
        → readObjectInternal(type=10)
          → readExternalizableLite: readUTF 类名 → loadClass → newInstance → readExternal
            → RemoteConstructor.readExternal → 实例化/执行 → RCE
```

## 变体与关联

- 同 CVE 的其它上报链：[[web-java-component-weblogic-cve-2020-14756-externalizablehelper-partialresult-loadclass]]（`AttributeHolder`（coherence-web.jar）作为首跳进入 `ExternalizableHelper.readObject`，接 `TopNAggregator$PartialResult` 走 comparator/extract 链）；`CoherenceEntryProcessorResult.readExternal` 读取 `Binary` 后 `fromBinary` 重建 `BufferInput`，可承载标准字节流但要求 `SerializerAware` 自动注入非空 serializer（`SimpleBinaryEntry` 的 `m_serializer` 为 transient）。
- 与 [[web-java-component-weblogic-cve-2021-2135-bufferinput-frombinary-simplebinaryentry-xstring]]（BufferInput 绕过）、[[web-java-component-weblogic-cve-2021-2394-attributeholder-filterextractor-jndi]]（FilterExtractor 链）同属 `ExternalizableHelper` 二阶反序列化架构。
- 挖掘方法：以 `readExternal(java.io.ObjectInput)` 为 source，以 `ExternalizableHelper.readObject(DataInput)`/`fromBinary` 为二阶 sink 做 source→sink 搜索；注意只接受 `ExternalizableLite` 实现。

## 检测与防御

- 流量中出现 `com.tangosol.net.security.PermissionInfo`、`readCollection` 后紧跟 `com.tangosol.io.ExternalizableHelper`/`RemoteConstructor` 类名或异常栈含 `readExternalizableLite`，应告警。
- 安装 Oracle CPU 补丁（14756 及后续累计补丁），确认 `readExternalizableLite` 对由 `readUTF`+`loadClass` 加载的类也执行黑名单校验；升级 Coherence。
- 限制 T3/IIOP 暴露面、启用连接筛选器和 JEP290 过滤器；监控异常 `loadClass`/`newInstance` 与 `readResolve` 调用。
