---
id: web-dotnet-deser-remoting-http-soapformatter-typefilterlevel-full
title: .NET Remoting HTTP 通道 SoapFormatter 反序列化：TypeFilterLevel.Full 下 POST 特制 SOAP 对象触发 TextFormattingRunProperties RCE
type: scenario
domain: web
path: web/dotnet/deserialization
technique: dotnet-remoting-http-soapformatter-soap-request-deserialization
tags:
- dotnet
- deserialization
- remoting
- soapformatter
- http-channel
- typefilterlevel
- textformattingrunproperties
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V899
  verified_at: '2026-11-17T10:05:05+08:00'
  notes: 已对照原文与14张图核对：HttpServerChannel 默认 sink 链 Sdl→Soap→Binary(图07/08)、Soap TypeFilterLevel 默认 Low(图08)、Full 枚举文档(图10)、ysoserial soapformatter TextFormattingRunProperties 载荷(ForegroundBrush XAML→ObjectDataProvider→sd:Process cmd /c calc)、删除 SOAP-ENV:Body 后保留 Envelope POST .rem 弹计算器(图11)、500+InvalidCastException 栈(图11)、TCP 链 Binary→Soap(图09)、Wireshark 2e4e4554 .NET 流(图12)、ExploitRemotingService raw 弹计算器(图13)、nmap MS .NET Remoting(图14)均一致。dedup_review 成立：与既有 verified 卡 web-dotnet-deser-remoting-typefilterlevel-full 虽同大类同 gadget，但通道(BinaryServerFormatterSink vs SoapServerFormatterSink)、载荷格式(二进制帧 vs SOAP XML)、工具链(ExploitRemotingService raw vs Burp 直接 POST)与打通结果(既有卡未见回显/medium，本卡实测弹计算器)均不同，非同一条利用链。修正：1) 利用步骤3改为删除 SOAP-ENV:Body 包裹层、保留 Envelope 外壳（与图11一致）；2) TypeConfusedDelegate 拼写改为 TypeConfuseDelegate。原文未标受影响版本，未设 affected_versions；未复跑 PoC。
url: /docs/web/dotnet/deserialization/web-dotnet-deser-remoting-http-soapformatter-typefilterlevel-full/
draft: false
kb_aliases:
- .NET Remoting HTTP 反序列化
- HttpServerChannel 反序列化
- SoapServerFormatterSinkProvider
- SoapFormatter TypeFilterLevel
- remoting .rem 端点
---

## 一句话结论

.NET Remoting 的 HTTP 通道由 `SoapServerFormatterSinkProvider` 处理请求体；当服务端把它的 `TypeFilterLevel` 显式设为 `Full` 时，向 `.rem` 端点 POST 一个以 `TextFormattingRunProperties` 为根的 SOAP 序列化对象（ysoserial.net 的 `soapformatter` 格式，去掉外层 `SOAP-ENV:Body`）即可让服务端在反序列化时实例化 `ObjectDataProvider`/`Process` gadget，实现未授权 RCE。

## 原理

- .NET Remoting 的 `HttpServerChannel` 默认 Sink 链为 `SdlChannelSinkProvider → SoapServerFormatterSinkProvider → BinaryServerFormatterSinkProvider`；HTTP 传输使用 SOAP 序列化（XML），TCP 传输使用二进制序列化。
- `SoapServerFormatterSinkProvider.TypeFilterLevel` 默认 `Low`，只还原基础远程处理类型；显式配置为 `Full` 后，服务端会反序列化任意可序列化类型和 `ISerializable` 构造，包括 `Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties` 这类带 `ForegroundBrush` XAML 字符串的 gadget 入口。
- `TextFormattingRunProperties` 在反序列化时解析其 XAML，其中 `ObjectDataProvider` 绑定 `System.Diagnostics.Process` 启动命令，从而在服务端进程执行任意程序。
- Remoting 请求由客户端完全可控；服务端在 `ProcessMessage` 阶段反序列化消息体，不校验调用者身份（`ChannelServices.RegisterChannel(channel, false)` 不启用安全），网络可达即可攻击。
- 与 BinaryFormatter 形态相比，HTTP 通道的利用载荷是 XML/SOAP 文本，可直接用 Burp 等 HTTP 工具发送，无需构造 `.NET` 二进制帧。

## 触发条件

- 目标运行 .NET Remoting HTTP 通道（`HttpServerChannel`），端点形如 `http(s)://host:port/xxx.rem`。
- 服务端 `SoapServerFormatterSinkProvider.TypeFilterLevel = Full`（常见于显式代码配置）。
- 网络可达且目标 .NET 运行时存在可用 gadget（`TextFormattingRunProperties` 需目标加载 PowerShell/VS 相关程序集）。
- 知道已发布的对象 URI（`.rem` 后缀），可从 nmap 指纹、客户端配置或 `.rem` 路径猜测确认。

## 利用步骤

1. 发现：nmap `-sV` 识别 `MS .NET Remoting` 服务；Web/资产测绘中关注 `.rem` 后缀 URI。
2. 生成载荷：`ysoserial.exe -f soapformatter -g TextFormattingRunProperties -c <command>` 输出 SOAP Envelope 文本。
3. 改造请求：删除 `SOAP-ENV:Body` 包裹层（保留 `SOAP-ENV:Envelope` 外壳与 xmlns 声明），让 `a1:TextFormattingRunProperties` 元素直接位于 Envelope 下；`Content-Type: text/xml; charset=utf-8` POST 到 `.rem` URI。
4. 服务端反序列化触发 gadget，执行命令（实测弹计算器）；响应可能为 500 并带 `InvalidCastException` 栈（gadget 已执行时的常见现象）。
5. 选择与目标 .NET 版本匹配的 gadget/程序集；失败时查看错误响应中的反序列化栈调整。

## PoC

```text
ysoserial.exe -f soapformatter -g TextFormattingRunProperties -c calc
```

将输出中的 `SOAP-ENV:Body` 外层元素去掉后作为请求体：

```http
POST /RemoteDemoObjectClass.rem HTTP/1.1
Host: {target}:9999
Content-Type: text/xml; charset=utf-8

<SOAP-ENV:Envelope ...>
<a1:TextFormattingRunProperties id="ref-1" xmlns:a1="...Microsoft.VisualStudio.Text.Formatting...">
<ForegroundBrush id="ref-3">...ObjectDataProvider/Process XAML...</ForegroundBrush>
</a1:TextFormattingRunProperties>
</SOAP-ENV:Envelope>
```

## 变体与关联

- TCP 通道：`BinaryServerFormatterSinkProvider` 同样配置 `Full` 时，用 ysoserial.net `-f binaryformatter -o base64` + `ExploitRemotingService raw` 发送；见既有卡 [[web-dotnet-deser-remoting-typefilterlevel-full]]。
- IpcChannel 仅限本机进程间，不跨机器，一般不可远程利用。
- gadget 变体：除 `TextFormattingRunProperties` 外，`ActivitySurrogateSelector`、`TypeConfuseDelegate` 等亦可按目标程序集可用性替换。
- 关联通用 gadget 卡：[[web-dotnet-deser-textformattingrunproperties-xamlreader-odp-gadget]]。

## 检测与防御

- 升级/删除不必要的 .NET Remoting；必须使用时将 `TypeFilterLevel` 降到 `Low`，并启用通道认证与加密。
- 防火墙限制 Remoting 端口仅对可信组件开放；服务账户最小权限。
- 检测：访问 `.rem` 端点的请求体以 `<SOAP-ENV:Envelope` 或 `TextFormattingRunProperties` 开头、含 `ObjectDataProvider`/`Process.StartInfo` 片段；服务端日志出现 `SoapServerFormatterSink.ProcessMessage`、`TextFormattingRunProperties`、`InvalidCastException` 反序列化栈；nmap 指纹出现 `MS .NET Remoting` 时纳入资产清单重点审计。
