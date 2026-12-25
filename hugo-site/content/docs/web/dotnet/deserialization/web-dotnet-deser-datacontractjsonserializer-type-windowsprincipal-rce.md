---
id: web-dotnet-deser-datacontractjsonserializer-type-windowsprincipal-rce
title: DataContractJsonSerializer 类型注入：__type/knownTypes 命中 WindowsPrincipal gadget，经 WindowsIdentity actor 二次 BinaryFormatter 反序列化 RCE
type: scenario
domain: web
path: web/dotnet/deserialization
technique: datacontractjsonserializer-type-windowsprincipal-second-order-binaryformatter
tags:
- dotnet
- deserialization
- datacontractjsonserializer
- datacontractserializer
- windowsprincipal
- windowsidentity
- claimsidentity
- binaryformatter
- second-order
- ysoserial
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V904
  verified_at: '2026-11-17T13:27:35+08:00'
  notes: 已对照原文与5张截图核对：DataContractJsonSerializer 的 __type/knownTypes/type 三条触发路径、yso 载荷结构（__type=WindowsPrincipal、m_identity 内 System.Security.ClaimsIdentity.actor base64 内层流，内层含 Microsoft.PowerShell.Editor TFRP）、IDataContractSurrogate 风险描述均一致；原文未给受影响版本故未设 versions；修正 tags 中 windowspricipal 拼写；未复现。
url: /docs/web/dotnet/deserialization/web-dotnet-deser-datacontractjsonserializer-type-windowsprincipal-rce/
draft: false
kb_aliases:
- DataContractJsonSerializer 反序列化
- DataContractJsonSerializer __type
- DataContractJsonSerializer knownTypes
- WindowsPrincipal gadget
- WindowsIdentity actor 二次反序列化
- ysoserial DataContractJsonSerializer
- System.Runtime.Serialization.Json
---

## 一句话结论

应用用 `DataContractJsonSerializer.ReadObject` 反序列化不可信 JSON，且构造函数 `type` 参数可被外部影响、或根类型通过 `[KnownType]`/`knownTypes` 把 `WindowsPrincipal` 等身份类加入已知类型时，JSON 里的 `__type` 就能让反序列化落到 `WindowsPrincipal`；它经 `m_identity`（`WindowsIdentity`）的 `System.Security.ClaimsIdentity.actor` 等键把 base64 字符串再次交给 `BinaryFormatter.Deserialize`，最终触发内层 gadget（如 `TextFormattingRunProperties` 的 `XamlReader.Parse`）命令执行。

## 原理

- **组件定位**：`DataContractJsonSerializer` 位于 `System.Runtime.Serialization.Json`（程序集 `System.Runtime.Serialization.Json.dll`），继承抽象类 `XmlObjectSerializer`；构造函数必须传入 `Type`，用 `WriteObject`/`ReadObject` 完成 JSON 序列化与反序列化。
- **类型信息的来源**：默认不输出类型信息；传入 `DataContractJsonSerializerSettings` 且 `EmitTypeInformation = EmitTypeInformation.Always` 时，序列化出的 JSON 会带 `__type` 字段（程序集限定类型名）。反序列化侧，`__type` 只用于在“已知类型集合”内选择具体类型，因此让 `WindowsPrincipal` 可被命中有三条路：
  1. 构造函数 `type` 参数由攻击者控制（如 `Type.GetType(userInput)`），直接把根类型指定为 `System.Security.Principal.WindowsPrincipal`；
  2. 根 DTO 标 `[KnownType(typeof(WindowsPrincipal))]`，使其进入已知类型集合（原文评价此路较难利用，需要目标代码恰好这样标注）；
  3. 构造函数 `knownTypes` 列表包含 `typeof(WindowsPrincipal)`。
- **WindowsPrincipal gadget 的二次反序列化**：该类型反序列化时其 `m_identity` 字段按 `WindowsIdentity` 处理；`WindowsIdentity` 的反序列化构造函数从 SerializationInfo 读取 `System.Security.ClaimsIdentity.actor`、`System.Security.ClaimsIdentity.bootstrapContext`、`System.Security.ClaimsIdentity.claims` 等键，把其中的 base64 字符串 `Convert.FromBase64String` 后再次交给 `BinaryFormatter.Deserialize`；`claims` 键经 `DeserializeClaims` 同样进入 BinaryFormatter。ysoserial.net 生成的 `WindowsPrincipal` 载荷正是多层嵌套的 base64 BinaryFormatter 流：外层 JSON 的 `m_identity` 内是 `WindowsIdentity` 流，其中再嵌 `ClaimsIdentity`/claims 流，最内层是 `Microsoft.PowerShell.Editor` 的 `TextFormattingRunProperties` gadget（由载荷明文可见其程序集名），构造时经 `XamlReader.Parse` 落到 `ObjectDataProvider` 执行命令。
- **为什么成立**：DataContract 序列化体系本身允许通过 `__type` 做多态类型选择，而 .NET 身份类在设计上会把 SerializationInfo 里的“已序列化身份数据”转交给 BinaryFormatter 还原；把“类型选择权”和“二次反序列化载体”同时暴露给不可信 JSON，就形成从 JSON 解析器到 BinaryFormatter gadget 的桥。原文自评该序列化器整体“比较难利用”，前提是代码把上述可控点交给了外部。

## 触发条件

- 应用调用 `DataContractJsonSerializer.ReadObject` 处理攻击者可控 JSON 流/字符串。
- 满足三者之一：构造函数 `type` 参数受外部控制；根 DTO 通过 `[KnownType]` 声明了危险类型；`knownTypes` 列表含 `WindowsPrincipal`（或同类身份 gadget）。
- 目标为 Windows 上的 .NET Framework（`System.Security.Principal.WindowsIdentity` 等类型可用）；内层 BinaryFormatter gadget 依赖满足（如 TFRP 需 `Microsoft.PowerShell.Editor.dll`，也可换 TypeConfuseDelegate 等）。
- 未知类型不在已知类型集合时 `__type` 不生效，反序列化抛异常，链不成立。

## 利用步骤

1. 审计入口：全局搜索 `DataContractJsonSerializer`、`ReadObject`，核对构造函数实参——`type` 是否来自 `Type.GetType`/配置/请求参数，`knownTypes` 是否包含身份类或危险类型，`settings.EmitTypeInformation` 是否开启，是否实现了自定义 `IDataContractSurrogate`。
2. 生成载荷：用 ysoserial.net 的 `WindowsPrincipal` gadget 生成 DataContractJsonSerializer 格式 JSON（原文只给出生成后的 JSON 载荷，未给命令行；按 yso 命名推断形式为 `-f DataContractJsonSerializer -g WindowsPrincipal -c "<命令>"`）。
3. 投递 JSON：根对象 `__type` 指向 `WindowsPrincipal:#System.Security.Principal`，`m_identity` 下以 `System.Security.ClaimsIdentity.actor` 等键携带 base64 内层流。
4. 目标 `ReadObject` 时：类型解析 → `WindowsPrincipal`/`WindowsIdentity` 构造 → base64 解码 → 内层 `BinaryFormatter.Deserialize` → TFRP → `XamlReader.Parse` → 命令执行。
5. 验证回显/DNSlog；若 TFRP 被拦，换其他 BinaryFormatter gadget（TypeConfuseDelegate、ActivitySurrogateSelector 等）重新生成载荷。

## PoC

载荷结构（base64 内层流由 ysoserial.net 生成，原文载荷为多层嵌套、长达数 KB，此处只保留骨架）：

```json
{"__type":"WindowsPrincipal:#System.Security.Principal","m_identity":{"System.Security.ClaimsIdentity.actor":"<base64: BinaryFormatter(WindowsIdentity → ClaimsIdentity → TextFormattingRunProperties)>"}}
```

原文演示的易受攻击调用方式（`type` 可控或 `knownTypes` 含 gadget）：

```csharp
var settings = new DataContractJsonSerializerSettings();
settings.EmitTypeInformation = EmitTypeInformation.Always;
// 路径一：type 参数可控
var ser = new DataContractJsonSerializer(Type.GetType(userControlledType), settings);
// 路径三：knownTypes 直接包含身份类
// var ser = new DataContractJsonSerializer(typeof(Person), new List<Type> { typeof(WindowsPrincipal) });
ser.ReadObject(requestStream);
```

## 变体与关联

- 变体（审计重点）：`IDataContractSurrogate` 重载 `(type, knownTypes, maxItemsInObjectGraph, ignoreExtensionDataObject, dataContractSurrogate, alwaysEmitTypeInformation)`。原文指出两个风险点：`GetDataContractType` 中如果传入 type 可控，可替换为攻击者期望的代理类型；`GetDeserializedObject`/`GetObjectToSerialize` 中如果直接用其他 formatter 处理字段（原文 demo 用 `XmlSerializer` 反序列化 JSON 里的 XML 字符串字段，并提到可换成 base64 的 BinaryFormatter），则形成二次反序列化 RCE——原文仅给出风险描述与 benign demo，未打通完整链，遇到此类实现时按二次反序列化思路单独验证。
- 关联 [[web-dotnet-deser-losformatter-objectstateformatter-claims-identity-second-order]]：同一批 `WindowsIdentity`/`ClaimsIdentity` 二次反序列化载体，本卡的 `m_identity` 桥即该卡中 WindowsPrincipal/WindowsIdentity 链在 JSON formatter 下的用法。
- 关联 [[web-dotnet-deser-textformattingrunproperties-xamlreader-odp-gadget]]：本卡载荷最内层实际使用的 gadget。
- 关联 [[web-dotnet-deser-javascriptserializer-simpletyperesolver-objectdataprovider-rce]]：同为 .NET JSON `__type` 类型注入，区别在类型解析器（`DataContractJsonSerializerSettings`/knownTypes vs `SimpleTypeResolver`）。
- 边界：根类型固定为安全 DTO 且 knownTypes 不含危险类型时，`__type` 不能逃逸；DataContractSerializer（XML 版）机制同源，可类比审计。

## 检测与防御

- 检测：请求体 JSON 出现 `__type` 且指向 `WindowsPrincipal`、`WindowsIdentity`、`ClaimsIdentity`、`TextFormattingRunProperties` 等类型；反序列化异常堆栈出现 `DataContractJsonSerializer`/`XmlObjectSerializer`；随后异常进程创建 cmd/powershell。
- 防御：`type` 参数与 `knownTypes` 绝不接受外部输入；不要对不可信 JSON 使用带类型信息/多态解析的序列化器；对自定义 `IDataContractSurrogate` 做类型白名单，并禁止在代理中调用 XmlSerializer/BinaryFormatter 处理不可信字段；在可达 .NET Framework 上禁用 BinaryFormatter（升级/配置）；无法改造时在网关侧拦截 `__type` 及上述类型名（辅助手段）。
- 审计：搜索 `DataContractJsonSerializer`、`EmitTypeInformation`、`KnownType(`、`IDataContractSurrogate`，逐处核对可控性。
