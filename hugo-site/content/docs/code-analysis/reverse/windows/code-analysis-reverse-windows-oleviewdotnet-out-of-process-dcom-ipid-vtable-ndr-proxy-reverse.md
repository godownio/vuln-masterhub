---
id: code-analysis-reverse-windows-oleviewdotnet-out-of-process-dcom-ipid-vtable-ndr-proxy-reverse
title: 未知进程外 DCOM 对象接口逆向：OleViewDotNet 从 LocalServices 定位 COM 类（CLSID）→ Marshal ViewProperties 取 PID/IPID → 进程 IPID 视图读 VTable → WinDBG dqs 列方法 + View Proxy Definition 反编译 NDR 代理还原签名/结构
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: oleviewdotnet-dcom-ipid-vtable-ndr-proxy-interface-reverse
tags:
- reverse
- windows
- com
- dcom
- ndr
- oleviewdotnet
- ipid
- vtable
- rpc
- windbg
- interface-reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:55:15+08:00'
  notes: 已对照原文与图 01–11 核对：LocalServices 定位（IMarshal/IStandardCollectorAuthorizationService/IStandardCollectorService）、View Access/Launch Permissions、Properties（IID/Proxy 4323664B-…/Methods 8）、Create Instance CLSID、Marshal ViewProperties 的 PID 4700 与 IPID、IPID 视图 VTable DiagnosticsHub.StandardCollector.Runtime+0x36C78、WinDBG dqs 列 8 方法、View Proxy Definition 的 Proc3–Proc7 与 Struct_24 布局均与原文一致（未在本机复现）
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-oleviewdotnet-out-of-process-dcom-ipid-vtable-ndr-proxy-reverse/
draft: false
kb_aliases:
- OleViewDotNet
- OVDN
- View Proxy Definition
- NDR 代理定义反编译
- IPID 视图
- DCOM 接口逆向
- 进程外 COM 对象逆向
- Marshal ViewProperties
- dqs VTable 符号
- COM CLSID 查找
---

## 一句话结论

面对一个未知的进程外 DCOM 对象，原文的逆向流程是：用 OleViewDotNet（OVDN）`Registry → LocalServices` 找到注册的 COM 服务/对象及其接口（IID、Proxy ID、方法数）→ `Create Instance` 得到 CLSID 并把目标接口 Marshal 后 `ViewProperties` 拿到宿主 PID 与 IPID（OBJREF 里还有 OXID/OID）→ 进宿主进程的 IPID 视图读接口指针与 VTable 地址（如 `DiagnosticsHub.StandardCollector.Runtime+0x36C78`）→ 用 WinDBG `dqs 模块+偏移 L8` 把 VTable 列成方法名 → OVDN `View Proxy Definition` 把 NDR 代理字节码反编译成接口原型（方法签名），再从 `Structures` 页取未公开结构（如 Struct_24）——拼出可直接调用的接口定义。

## 原理

- **进程外 COM 的结构**（图 04）：客户端拿到的只是代理：Client → Proxy → RPC Client →（ALPC 通道）→ RPC Server → Stub → 服务端 Instance。所以客户端看不到真实对象的 VTable，必须到宿主进程内存里看。
- **IPID 是线索**：DCOM 的 OBJREF 里带 IPID（接口指针标识符），它在宿主进程里唯一标识该接口；OVDN 能根据 PID+IPID 找到服务端对象：`Interface` 指针（堆上对象）→ `VTable` 指针（对象第一个字段）→ VTable 指向的模块+偏移就是实现位置。原文案例里 VTable 在 `DiagnosticsHub.StandardCollector.Runtime` 而不是主程序 `DiagnosticsHub.StandardCollector.Server`。
- **方法名**：VTable 条目在符号辅助下可读出来（ATL 的 QueryInterface/AddRef/Release + StandardCollectorService 的 5 个方法，共 8 个，与接口属性里 `Methods: 8` 对上）。
- **方法签名**：类型库常常缺失时，靠 NDR 代理（proxy）的字节码——`View Proxy Definition` 把 NDR 代理解码成类 C# 的接口定义（只给 Proc3/Proc4… 等 NDR 名字与栈偏移）。NDR 还必须知道参数结构怎么序列化，`Structures` 页因此能给出结构布局（Struct_24：Memory Size 48，含 3 个 enum int、1 个 int、GUID@16、BSTR@32、short@40）。把 VTable 的方法名与代理原型、结构定义合在一起，就得到可用接口定义。
- **权限/启动面**：右键树节点可选 `View Access Permissions` / `View Launch Permissions`，原文借此看出该 DCOM 对象能被 IE 保护模式、Edge AppContainer（含 LPAC）激活。
- **坑**：IPID 里进程 ID 字段最大 16 位，而现代 Windows 的 PID 可能更大 → 需要手动找进程或多次重启服务直到拿到合适 PID；OVDN 要以管理员运行才能打开服务进程内存；需配置支持符号服务器的 dbghelp.dll（WinDBG 附带版本）和符号路径（`srv*...`）。
- **View Proxy Definition 的副作用**：还会解析该代理库里实现的其他接口（左侧列表，如 ICollectionSession 等），可顺带发现更多可调用接口。

## 触发条件

- 目标是已注册的进程外 DCOM 对象/服务（LocalServices 中可见），要拿到它未文档化接口的方法原型以便调用。
- 本机有该服务、可管理员运行 OVDN/WinDBG（提权研究、漏洞挖掘场景）。
- 能访问符号服务器或已有本地符号。

## 利用步骤

1. OVDN：`Registry → LocalServices`，按名过滤，找到服务下的 COM 对象与其接口（图 01：IMarshal、IStandardCollectorAuthorizationService、IStandardCollectorService、IUnknown）。
2. 右键节点 `View Access Permissions` / `View Launch Permissions`，看谁（含哪些沙盒/包）能激活（图 02）。
3. 右键接口 → `Properties`：IID、Proxy ID、`Methods` 数（图 03：IID 0D8AF6B7-EFD5-4F6D-A834-314740AB8CAA，Proxy 4323664B-B884-4929-8377-D2FD097F7BD3，Methods 8）。
4. 右键 COM 对象节点 `Create Instance` → 得 CLSID（图 05：42CBFAA7-A4A7-47BB-B422-BD10E9D02700）与接口列表；选中目标接口 → `Operations → Marshal → ViewProperties`（图 06）：拿 PID（4700，进程 DiagnosticsHub.StandardCollector.Service）与 IPID（00002C05-…），以及 OXID/OID。
5. 进宿主进程：OVDN `Object → Processes` 或点 PID 旁的 `View`，检查 IPID 详情（图 08）：Interface 指针、VTable（模块+偏移，如 DiagnosticsHub.StandardCollector.Runtime+0x36C78）、Stub。
6. WinDBG 附加该进程，`dqs DiagnosticsHub_StandardCollector_Runtime+0x36C78 L8`（模块名句点变下划线）列 8 个 VTable 条目（图 09），或下断点观察正常调用。
7. OVDN 里右键接口 `View Proxy Definition`（图 10）：NDR 代理反编译定义；`Structures` 页看 Struct_24（图 11）。
8. 把 VTable 方法名套到代理原型上并补结构定义 → 得到接口定义（见 PoC）。

## PoC

由 VTable 名 + NDR 代理原型整理后的接口定义（原文）：

```c
[uuid("0d8af6b7-efd5-4f6d-a834-314740ab8caa")]
struct IStandardCollectorService : IUnknown {
   HRESULT CreateSession(_In_ struct Struct_24* p0,
                         _In_ IStandardCollectorClientDelegate* p1,
                         _Out_ ICollectionSession** p2);
   HRESULT GetSession(_In_ GUID* p0, _Out_ ICollectionSession** p1);
   HRESULT DestroySession(_In_ GUID* p0);
   HRESULT DestroySessionAsync(_In_ GUID* p0);
   HRESULT AddLifetimeMonitorProcessIdForSession(_In_ GUID* p0, [In] int p1);
}
```

```c
struct Struct_24 {   /* Memory Size: 48 */
    /* Offset: 0  */ int  Member0;   /* enum */
    /* Offset: 4  */ int  Member1;   /* enum */
    /* Offset: 8  */ int  Member2;   /* enum */
    /* Offset: 12 */ int  Member3;
    /* Offset: 16 */ GUID Member4;
    /* Offset: 32 */ BSTR Member5;
    /* Offset: 40 */ short Member6;
};
```

WinDBG 列 VTable：

```
dqs DiagnosticsHub_StandardCollector_Runtime+0x36C78 L8
```

输出对应 8 个方法：

```
ATL::CComObject<StandardCollectorService>::QueryInterface
ATL::CComObjectCached<StandardCollectorService>::AddRef
ATL::CComObjectCached<StandardCollectorService>::Release
StandardCollectorService::CreateSession
StandardCollectorService::GetSession
StandardCollectorService::DestroySession
StandardCollectorService::DestroySessionAsync
StandardCollectorService::AddLifetimeMonitorProcessIdForSession
```

说明：以上截图/命令摘自原文，未在本机复现。

## 变体与关联

- 用本方法逆向出的接口做提权：[[pentest-privilege-escalation-diaghub-standardcollector-dcom-addagent-system-dll-load]]（IStandardCollectorService::CreateSession + ICollectionSession::AddAgent 的 SYSTEM DLL 加载）。
- 同文 StorSvc 硬链接 DACL 写：[[pentest-privilege-escalation-storsvc-svcmovefileinheritsecurity-hardlink-inherited-ace-dacl-write]]。
- 同目录其它 Windows 逆向方法卡：[[code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll]]（WinDBG 定位调用方）、[[code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp]] 等。
- DCOM 相关的攻击面卡片：[[pentest-lateral-movement-dcom-opencontrolpanel-remote-cpl]]（DCOM 横向移动角度）。
- 边界：OVDN/WinDBG 依赖管理员与本机环境；IPID 的 PID 字段 16 位限制；符号不全时方法名可能缺失。

## 检测与防御

- 本卡是研究方法而非攻击面；防御侧用它做资产盘点：枚举 LocalServices / DCOM 注册（CLSID、AppID、Launch/Access ACL），找出能从 AppContainer/LPAC/低完整性激活的 DCOM 对象并收紧权限。
- 收紧关键 DCOM 对象的启动权限、移除 ALL APPLICATION PACKAGES / lpac Instrumentation 等授权；不需要的 COM 服务禁用。
- 对 EDR/监控：低完整性进程激活高权限 DCOM 对象（如诊断类、收集器类服务）的调用可作异常行为关注。
