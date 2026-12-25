---
id: web-dotnet-deser-client-binaryformatter-compress-encrypt-payload
title: C# 客户端 BinaryFormatter 序列化流量逆向：复用客户端压缩与加密函数封装 ysoserial.NET payload 打服务端反序列化 RCE
type: scenario
domain: web
path: web/dotnet/deserialization
technique: client-serialization-pipeline-reuse
tags:
- web
- dotnet
- deserialization
- binaryformatter
- ysoserial
- client-analysis
- rce
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V880
  verified_at: '2026-11-17T00:46:13+08:00'
  notes: 已对照原文与10张图核对；ILSpy 调用链 btnLogin_Click→OnLoginEvent→SendLoginMsg→zip.GetBuffer→ZipData→GetZipBuffer(BinaryFormatter.Serialize+CompressToBytes)→EncryptData(Security.TmpPwd) 与图03-09一致；图10显示 Expert.cs 中 Convert.FromBase64String(ysoserial TypeConfuseDelegate -c calc)→EncryptData(CompressToBytes, key=123456)→本地DecryptData+GetUnZipData解出 System.Collections.Generic.SortedSet'1[System.String]并弹计算器，与卡的PoC逐项一致；目标换多条gadget后命令执行、无回显写IIS aspx与正文一致；产品匿名无版本，未设affected_versions；未复现
url: /docs/web/dotnet/deserialization/web-dotnet-deser-client-binaryformatter-compress-encrypt-payload/
draft: false
kb_aliases:
- C# 客户端反序列化黑盒挖掘
- 复用客户端 EncryptData 封装 gadget
- BinaryFormatter 加密流量 payload
---

## 一句话结论

自研 C# 客户端在登录/RPC 流量中用 `BinaryFormatter.Serialize` 序列化对象，再经自定义压缩与加密后发送，服务端按相反顺序解密、解压并 `BinaryFormatter.Deserialize`；攻击者用 ysoserial.NET 生成 gadget 字节，直接复用客户端的 `CompressToBytes` 与 `EncryptData` 封装并发送，即可在服务端反序列化执行命令，自定义加密不构成障碍反而是免检外衣。

## 原理

- 客户端登录流程（ILSpy 反编译可见）：输入 → `UserInfo` → `MsgSysInfo` → `zip.GetBuffer(msgSysInfo)` → `ZipData` → `GetZipBuffer`：先 `new BinaryFormatter().Serialize(memoryStream, obj)`，再 `CompressToBytes` 压缩，最后 `EncryptData` 加密后交给通信模块发送。
- 服务端的对称流程必然是：接收 → `DecryptData` → `DeCompressToBytes` → `new BinaryFormatter().Deserialize()`。只要反序列化前没有 `SerializationBinder` 类型白名单，客户端能到达的对象类型就可被任意 gadget 替代。
- 关键点：加密/压缩不是防护——算法与密钥就在客户端里（如 `Security.TmpPwd` 静态值），攻击者无需逆向加密算法细节，直接调用客户端自身的 `CompressToBytes` 与 `EncryptData` 把 ysoserial.NET 生成的序列化字节封装一遍即可。
- ysoserial.NET 的 `-f BinaryFormatter -g TypeConfuseDelegate -o base64 -c "<命令>"` 生成 BinaryFormatter gadget；本地可用客户端 `GetUnZipData`/`DecryptData` 反解验证类型（如得到 `SortedSet<string>`）并弹计算器。
- 该架构常见于老式 WinForm 客户端 + 自研 TCP 通信（MsgSysInfo/消息号分发），客户端本身是通用程序，一套 payload 可批量打多个实例。

## 触发条件

- 目标系统使用自研 C# 客户端，登录/业务消息以 BinaryFormatter 序列化后压缩、加密传输。
- 服务端反序列化入口无类型白名单（无自定义 SerializationBinder 或黑名单不全）。
- 能获取客户端程序并反编译（ILSpy/dnSpy），能提取加密密钥或直接复用其封装函数。
- 能向服务端通信端口发送构造的报文（复用客户端或重写协议）。

## 利用步骤

1. ILSpy 反编译客户端，从登录按钮事件一路跟到发送函数，记录调用链（如 `btnLogin_Click → OnLoginEvent → SendLoginMsg → zip.GetBuffer → ZipData → GetZipBuffer → BinaryFormatter.Serialize → CompressToBytes → EncryptData → 发送`）。
2. 定位 `GetZipBuffer` 中的 `BinaryFormatter.Serialize` 与压缩/加密函数、密钥来源（静态字段或配置），确认服务端必然对应 `Deserialize`。
3. 用 ysoserial.NET 按目标环境选择 gadget 生成 BinaryFormatter payload（base64），如 `ysoserial.exe -f BinaryFormatter -g TypeConfuseDelegate -o base64 -c "calc"`。
4. 写一个小的 C# 封装程序（或 patch 客户端），把 payload 字节按 `EncryptData(CompressToBytes(payload))` 处理后 base64/原始字节发送到服务端端口。
5. 本地先用客户端自身的 `DecryptData`+`GetUnZipData` 反解验证类型，确认封装正确；再打目标。本地能执行的 gadget 目标未必可用，需换多条 gadget 重试。
6. 命令无回显时，可通过命令执行向服务器 IIS 默认站点路径写 aspx WebShell，再用 HTTP 访问获得交互 shell。

## PoC

封装流程（C#，函数名以目标客户端为准）：

```csharp
string payload = "<ysoserial.NET -f BinaryFormatter -o base64 输出>";
byte[] raw = Convert.FromBase64String(payload);
byte[] enc = new Encrypt().EncryptData(CompressToBytes(raw), key: "123456");
string result = Convert.ToBase64String(enc);
Console.WriteLine(result);   // 发送 result 到服务端
```

本地验证：

```csharp
byte[] dec = new Encrypt().DecryptData(Convert.FromBase64String(result), key: "123456");
object obj = GetUnZipData(dec);
Console.WriteLine(obj.GetType());   // 期望输出 SortedSet<string> 等 gadget 类型
```

ysoserial.NET 示例：

```text
ysoserial.exe -f BinaryFormatter -g TypeConfuseDelegate -o base64 -c "calc"
```

## 变体与关联

- gadget 变体：TypeConfuseDelegate、TextFormattingRunProperties、ActivitySurrogateSelector 等，按目标 .NET 版本与依赖程序集选择；文章本地与目标可用 gadget 不一致，需多次尝试。
- 加密层变体：自定义类名/密钥不同（`YYEncrypt`、静态 `TmpPwd` 等），但均可从客户端提取或直接调用。
- 关联库内服务端 BinaryFormatter 卡（Remoting TypeFilterLevel.Full、TransactionManager.Reenlist、U9 DataTransfer 等）：那些卡假设攻击者已能构造原始序列化载荷，本卡补充「载荷来自客户端流量逆向 + 复用客户端压缩加密管道」的黑盒发现与封装方法。
- 边界：服务端启用 SerializationBinder 白名单、禁用 BinaryFormatter（.NET 5+ 默认）或换用 JSON 协议时失效。
- 对抗细节：程序自带加密让 payload 在网络层不可读，攻击流量未被发现；防御方事后删除了攻击前会探测的特征文件（治标不治本）。

## 检测与防御

- 服务端：禁用 BinaryFormatter（.NET 5+ 默认禁用；旧版用 `SerializationBinder` 白名单 + `TypeFilterLevel` 收紧）；消息协议改用 JSON/Protobuf 并做 schema 校验。
- 客户端：不要把序列化对象类型交由网络决定；加密密钥不硬编码在客户端可提取位置（只能提高成本，不能替代类型白名单）。
- 检测：网络侧固定密钥加密流量中的重复大报文、向业务端口发送的异常二进制/base64 消息；主机侧反序列化进程加载异常程序集、弹出计算器/子进程；客户端侧同一账号短时间多次登录或非常规客户端指纹。
