---
id: web-dotnet-deser-solarwinds-orion-actionpluginbaseview-typenamehandling
title: SolarWinds Orion RenderControl.aspx 控件属性反射赋值 + ActionPluginBaseView 的 Json.NET TypeNameHandling.Objects 反序列化 RCE（CVE-2021-35215）
type: scenario
domain: web
path: web/dotnet/deserialization
technique: solarwinds-orion-actionpluginbaseview-jsonnet-deserialization
tags:
- dotnet
- json.net
- newtonsoft
- deserialization
- typenamehandling
- solarwinds
- orion
- rce
- cve-2021-35215
cve:
- CVE-2021-35215
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V873
  verified_at: '2026-11-16T19:45:23+08:00'
  notes: '已对照 9861 原文与 img/01-09 逐项核对：OnInit 的 ParamControl→ctrl（SolarWinds.Orion.Web 前缀 Activator.CreateInstance / 否则 LoadControl）+ ApplyPropertiesAndAttributes 的 config./attr. 反射赋值；ActionPluginBaseView.ViewContextJsonString setter→ParseViewContext 的 JsonSerializerSettings TypeNameHandling.Objects，Alerting 分支 DeserializeObject<AlertingActionContext>；ActionContextBase.MacroContext→MacroContext.List<ContextBase>（KnownType SwisEntityContext）→SwisEntityContext.EntityProperties（PropertyBag : Dictionary<string,object>, IXmlSerializable）链均与截图一致。CVE-2021-35215 标注正确；PoC 占位 gadget（SessionSecurityToken）与原文一致，原文无完整 HTTP 报文/执行截图，confidence medium 合理。dedup：与同厂商 ARM IFormTemplate、PM BinaryFormatter、WHD 等卡入口/机制不同，非同链；dup-scan 未覆盖本卡。未验证点：未复现该 CVE；原文未写受影响版本区间，未设 versions。'
url: /docs/web/dotnet/deserialization/web-dotnet-deser-solarwinds-orion-actionpluginbaseview-typenamehandling/
draft: false
kb_aliases:
- CVE-2021-35215
- SolarWinds Orion 反序列化
- ActionPluginBaseView
- RenderControl.aspx RCE
- ViewContextJsonString
- ParseViewContext TypeNameHandling.Objects
---

## 一句话结论

SolarWinds Orion 的 `RenderControl.aspx` 允许请求指定控件名并用 JsonData 字典对其属性做反射赋值；选择 `SolarWinds.Orion.Web.Actions.ActionPluginBaseView` 并给它传入恶意的 `ViewContextJsonString`，其 setter 触发的 `ParseViewContext()` 会以 Json.NET `TypeNameHandling.Objects` 反序列化 `AlertingActionContext`，而 `ActionContextBase.MacroContext` → `MacroContext` 的 `List<ContextBase>`（KnownType `SwisEntityContext`）→ `SwisEntityContext.EntityProperties`（`PropertyBag : Dictionary<string, object>`）这条链可承载任意 `$type` 对象，放入 `SessionSecurityToken` 等 Json.NET gadget 即可 RCE。

## 原理

- **入口一：任意控件加载**。`RenderControl.aspx` 的 `OnInit()` 从请求参数 `ParamControl` 取 `ctrl`：以 `SolarWinds.Orion.Web` 开头时走 `Activator.CreateInstance("OrionWeb", ctrl)`，否则 `LoadControl(ctrl)`，两种方式都允许请求指定控件类型/路径。
- **入口二：控件属性反射赋值**。`ApplyPropertiesAndAttributes()` 先处理 `config.` 前缀的 QueryString 并调用 `PropertySetter.SetProperty`；再用 `JsonData.TryGetValue("config", out fetch)` 取出 `Dictionary<string, object>`，交给 `PropertySetter.SetProperties(controlToRender, fetch)` 批量调用控件属性 setter。`JsonData` 来自初始化阶段用 `JavaScriptSerializer` 对请求数据的反序列化，键值对可控。
- **危险 setter**。`SolarWinds.Orion.Web.Actions.ActionPluginBaseView` 的 `ViewContextJsonString` setter 在赋值后立即调用 `ParseViewContext()`；该方法在 `EnvironmentType == Alerting` 时执行 `JsonConvert.DeserializeObject<AlertingActionContext>(this.ViewContextJsonString, settings)`，settings 明确设置 `TypeNameHandling = TypeNameHandling.Objects`，即信任 JSON 中的 `$type` 并实例化任意可解析类型。
- **gadget 承载链**：`AlertingActionContext` 继承 `ActionContextBase`，后者有 `[DataMember] public MacroContext MacroContext`；`MacroContext` 有 `[DataMember] private List<ContextBase> contexts`；`ContextBase` 是抽象类，`[KnownType]` 包含 `SwisEntityContext`；`SwisEntityContext` 有 `[DataMember] public PropertyBag EntityProperties`；`PropertyBag` 继承 `Dictionary<string, object>` 并实现 `IXmlSerializable`，value 可以是任意 `$type` 对象。Json.NET 在按 `$type` 反序列化该字典值时会调用对应类型的构造/反序列化逻辑，放入 `SessionSecurityToken` 一类可触发 BinaryFormatter 或其他危险操作的 gadget 即形成 RCE。
- **为什么成立**：第一层只实例化白名单前缀/合法控件路径（服务端已安装的 Orion 控件），真正的任意类型反序列化发生在第二层 Json.NET；`TypeNameHandling.Objects` 是 Json.NET 官方标注的危险配置，一旦对攻击者可控 JSON 使用，等价于把类型选择权交给攻击者。

## 触发条件

- 目标为存在该缺陷版本的 SolarWinds Orion Platform，`RenderControl.aspx` 可访问（原文未说明认证要求，按描述控件名与属性数据均来自请求）。
- 服务端加载 Newtonsoft.Json 且走 `TypeNameHandling.Objects` 的 `ParseViewContext` 代码路径；`SolarWinds.Orion.Web` 程序集与所需 gadget 类型（如 `SessionSecurityToken`）在应用上下文可用。
- 能向 `RenderControl.aspx` 提交 `ParamControl` 与 `config`/JsonData 数据（具体参数名以目标版本页面实现为准）。

## 利用步骤

1. 用 PoC 代码构造对象图：`AlertingActionContext` → `MacroContext` → `SwisEntityContext`，把 `SwisEntityContext.EntityProperties` 设为包含 gadget 的 `PropertyBag`（`Dictionary<string, object>` 中填入 `SessionSecurityToken` 实例或其它 Json.NET 链）。
2. 使用 `JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Objects }` 将对象序列化为 JSON（会带上 `$type`）。
3. 向 `RenderControl.aspx` 提交：`ctrl`/`ParamControl` 设为 `SolarWinds.Orion.Web.Actions.ActionPluginBaseView`，并通过 `config`/JsonData 把 `ViewContextJsonString` 赋值为上一步 JSON。
4. 属性 setter 触发 `ParseViewContext()`，Json.NET 反序列化到 `SwisEntityContext.EntityProperties` 时实例化 gadget，执行任意代码。
5. 验证：以无害 gadget 观察是否发生对应副作用（如文件写入/回调），再替换为实际命令执行链。

## PoC

文章给出的 payload 构造代码（gadget 位置留占位，需替换为 `SessionSecurityToken` 等实际链）：

```csharp
using System;
using System.Collections.Generic;
using System.IO;
using Newtonsoft.Json;
using SolarWinds.InformationService.Contract2;
using SolarWinds.Orion.Core.Models.Actions.Contexts;
using SolarWinds.Orion.Core.Models.MacroParsing;

class Program {
    static void Main(string[] args) {
        var alertingActionContext = new AlertingActionContext();
        var macroContext = new MacroContext();
        var swisEntityContext = new SwisEntityContext();
        var dictionary = new Dictionary<string, Object>();
        dictionary["1"] = new Object(); // replace here with SessionSecurityToken gadget
        var propertyBag = new PropertyBag(dictionary);
        swisEntityContext.EntityProperties = propertyBag;
        macroContext.Add(swisEntityContext);

        alertingActionContext.MacroContext = macroContext;
        JsonSerializerSettings settings = new JsonSerializerSettings {
            TypeNameHandling = TypeNameHandling.Objects
        };
        var serializeObject = JsonConvert.SerializeObject(alertingActionContext, settings);
        var streamWriter = new StreamWriter(@"poc.json");
        streamWriter.Write(serializeObject);
        streamWriter.Close();
    }
}
```

生成的 JSON 作为 `ViewContextJsonString` 属性值提交；原文未给出完整 HTTP 请求报文。

## 变体与关联

- **gadget 变体**：`PropertyBag` 的 value 换成其他 Json.NET 可利用类型（`SessionSecurityToken`、`ObjectDataProvider`/`XamlReader` 等），或使用 `TypeNameHandling.All` 场景下的其它 gadget。
- **触发点变体**：除 `ActionPluginBaseView.ViewContextJsonString` 外，任何在 setter 内对攻击者可控字符串使用 TypeNameHandling 的 Orion 控件都可用同一套「控件属性注入」入口。
- **关联**：`web-dotnet-deser-solarwinds-pm-chart-ashx-xmlserializer-rce`（同产品线另一处反序列化）、`web-dotnet-deser-solarwinds-arm-iformtemplate-typenamehandling`（同产品线 TypeNameHandling 链）、`web-dotnet-deser-servicehandler-typenamehandling`（Json.NET TypeNameHandling 入口）、`web-dotnet-deser-json-net-serializationbinder-whitelist-bypass`（类型白名单绕过）。
- **边界**：目标版本修复/移除 `TypeNameHandling.Objects`、部署 Json.NET binder 白名单、禁用 `RenderControl.aspx` 或限制可加载控件名后失效；不同版本控件与属性名可能变化。

## 检测与防御

- **检测**：`RenderControl.aspx` 请求中出现 `ctrl`/`config` 参数、`SolarWinds.Orion.Web.` 控件名、`ViewContextJsonString` 或 JSON 中出现 `$type`；请求体/参数中的 Newtonsoft 类型名与 gadget 特征（如 `SessionSecurityToken`、`ObjectDataProvider`、`XamlReader`）。
- **防御**：升级到修复该 CVE 的 Orion 版本；禁用或限制 `RenderControl.aspx` 的可加载控件白名单；Json.NET 反序列化改用 `TypeNameHandling.None` 并配置安全的 `SerializationBinder`；最小权限运行 Orion 服务并监控异常子进程。
- **响应**：发现可疑反序列化请求后检查 w3wp/Orion 进程的子进程、落盘文件与外联，按 RCE 失陷处置并轮换凭据。
