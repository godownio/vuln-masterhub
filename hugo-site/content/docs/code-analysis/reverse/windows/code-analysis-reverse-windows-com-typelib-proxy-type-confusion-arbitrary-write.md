---
id: code-analysis-reverse-windows-com-typelib-proxy-type-confusion-arbitrary-write
title: COM 类型库动态代理类型混淆：替换接口类型库把指针参数变整数/FakeObject、[out] long* 变 [in] long*，跨 DCOM 在 PPL 进程内任意指针解引用与 32 位零写
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: com-typelib-proxy-type-confusion-arbitrary-write
tags:
- windows
- com
- dcom
- typelib
- type-confusion
- marshaling
- proxy-stub
- ppl
- arbitrary-write
- rpc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:34:40+08:00'
  notes: 已对照原文全文与截图核对：图04 Get-ComInterface 显示 ICorSvcBindToWorker 5c6fb596-4828-4ed5-b9dd-293dad736fb5 HasProxy=True HasTypeLib=True（PoC 已按截图改为原样 objref/Get-ComMoniker -Moniker 语句）；图05/06 类型混淆示意、FakeObject/BSTR 变体、ICorSvcPooledWorker::CanReuseProcess [out] long* 改 [in] long* 零写、MSCORSVW 命令行与 NGenWorkerEmbedding 均与原文一致；原文无受影响版本区间表述（仅研究环境 Windows 10 1803），未设 affected_versions
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-com-typelib-proxy-type-confusion-arbitrary-write/
draft: false
kb_aliases:
- COM 类型库类型混淆
- HasTypeLib 类型混淆
- 类型库动态代理类型混淆
- ICorSvcBindToWorker
- ICorSvcPooledWorker
- CanReuseProcess 零写
- DCOM 类型混淆
- 动态代理存根类型混淆
---

## 一句话结论

当跨进程/DCOM 调用的 COM 接口其 proxy/stub 由类型库在运行时动态生成（HasTypeLib=True，而非预编译 NDR）时，攻击者可替换该接口的类型库定义（如写当前用户 HKCU 下的 TypeLib 注册或借 ROT 技巧），使代理/存根按攻击者声明的类型封送参数；把「接口指针参数」改成整数或结构体（FakeObject）即可在服务端产生类型混淆（真实方法仍把值当接口指针解引用），把 `[out] long*` 改成 `[in] long*` 即可让真实方法向任意地址写 32 位 0；原文以此在 PPL 受保护进程（ms corsvw.exe）内取得任意写并最终获得代码执行。

## 原理

- **动态代理/存根**：普通 COM 接口的 proxy/stub 由 MIDL 预生成、使用预定义 NDR 字节流（HasProxy）；HasTypeLib=True 的接口则由类型库中的接口与参数定义在运行时动态生成代理与存根，类型库只是数据，可加载进 PPL 而无需满足 PPL 的 DLL 签名要求。
- **替换类型库**：接口的 TypeLib 按注册表解析。虽然系统类型库文件本身位于受保护位置，攻击者仍可把该接口的 TypeLib 注册替换为当前用户（HKCU）注册表单元下的自定义类型库，或使用此前同类问题用过的 ROT（Running Object Table）技巧，让代理/存根按攻击者的类型定义生成。
- **类型混淆为什么成立**：代理按被替换的类型库封送参数，存根按同一类型库反封送并把值传给服务端的真实方法；而真实方法已编译为按原始签名取参（例如 `IUnknown*`），COM 运行库此时没有更多类型信息，于是整数/结构体被当成接口指针使用。
  - 例：真实 `DoSomething(IUnknown* intf){ intf->AddRef(); }`；类型库改成 `DoSomething(long l)` 后，存根把解除封送的整数强转成接口指针，`intf->AddRef()` 变成对攻击者控制地址的虚表调用 → 任意指针解引用，可重定向执行（原文指出可能需 ROP/绕 CFG）。
  - 结构变体：把接口指针参数改成一个结构（如 `struct FakeObject { BSTR FakeVTable; }`）；BSTR 是可含空字节的已计数字符串，封送时在服务端重建该对象，使攻击者控制的字节数组成为 vtable，在 BSTR 中放入已知函数指针即可重定向执行。
- **任意 32 位零写**：原文用 `ICorSvcPooledWorker::CanReuseProcess([in] OptimizationScenario scenario, [in] ICorSvcLogger* pCorSvcLogger, [out] long* pCanContinue)`，其 `pCanContinue` 指向的值总被初始化为 0；把类型库里的 `[out] long*` 改成 `[in] long*` 后，攻击者传入任意地址，服务端真实方法就会把该地址写成 0。
- **取得可调用的 COM 对象**：目标 PPL 进程 ms corsvw.exe 由 NGEN 调用启动（命令行 `MSCORSVW -StartupEvent A -InterruptEvent B -NGENProcess C -Pipe D`）。其 `NGenWorkerEmbedding(hPipe)` 用 `CoInitializeEx` + `CorSvcBindToWorkerClassFactory` + `CoMarshalInterface(IID_IClassFactory, MSHCTX_LOCAL, MSHLFLAGS_NORMAL)` 将类厂封送进 IStream，然后把长度与数据写入继承管道、`SetEvent` 后进入 `MessageLoop`；调用方可从管道读出封送数据，用 objref moniker 绑定得到跨进程对象，QueryInterface 到 `ICorSvcBindToWorker`（HasProxy=True、HasTypeLib=True）。
- **边界**：接口若使用预编译代理（无 HasTypeLib）、类型库不可劫持、或服务端对参数再做校验时，本手法不成立；走直接代码执行路径还需处理 CFG/ROP 等缓解，原文最终改走 KnownDlls 数据攻击路线。

## 触发条件

- 存在跨进程/DCOM 调用的 COM 接口，其 proxy/stub 由类型库动态生成（HasTypeLib=True）。
- 攻击者可影响该接口的类型库解析（当前用户注册表 TypeLib 注册、ROT 技巧等），使代理/存根按攻击者定义的类型处理参数。
- 攻击者能获得该接口的对象引用并发起调用（例：从特权/PPL 进程通过继承管道封送的 ClassFactory 反封送得到对象）。
- 目标方法存在可利用的参数形态：接口指针/对象参数变为整数或结构（任意指针解引用、可控 vtable），或存在写输出参数（`[out] long*`）可改为输入造成任意零写。
- 若走代码执行路径，还需应对 CFG 等缓解。

## 利用步骤

1. 枚举目标接口：对目标进程暴露的 COM 对象执行 `Get-ComInterface` 检查 HasTypeLib 列（原文对象仅实现 `ICorSvcBindToWorker`，IID 5c6fb596-4828-4ed5-b9dd-293dad736fb5，HasProxy=True、HasTypeLib=True）。
2. 取得对象引用：按目标进程的管道协议（例：MSCORSVW 把封送后的 IClassFactory 写入 `-Pipe` 句柄）读出数据，按 objref moniker 绑定并 QueryInterface 得到目标接口对象。
3. 替换类型库：在 HKCU 注册自己的 TypeLib（或使用 ROT 技巧），把目标接口方法的参数类型改成混淆声明（如 `IUnknown*`→`long`/`FakeObject` 结构；`[out] long*`→`[in] long*`）。
4. 构造并发送调用：通过代理封送攻击者控制的整数/结构/地址；服务端存根反封送后把它传给真实方法。
5. 观察效果：真实方法把参数当接口指针使用（任意地址解引用/虚表调用），或向指定地址写入 0（例：CanReuseProcess 清除全局变量）。
6. 进一步利用：任意零写可配合句柄/全局变量改写，在 PPL 进程内加载未签名 DLL 并执行代码（见关联卡）。

## PoC

```powershell
# 检查接口是否走类型库动态代理（原文截图整理）
$ba = Get-Content .\objref.bin -Encoding Byte
$objref = "objref:$([System.Convert]::ToBase64String($ba))"
$factory = Get-ComMoniker -Moniker $objref -Bind
$factory = $factory.QueryInterface('<目标接口 IID>')
$obj = New-ComObject -Factory $factory
Get-ComInterface -Object $obj
# ICorSvcBindToWorker   5c6fb596-4828-4ed5-b9dd-293dad736fb5   HasProxy=True   HasTypeLib=True
```

```text
# 类型混淆示意（原文图）
改前：DoSomethingProxy(IUnknown* intf) { buffer->MarshalObject(intf); buffer->CallStub(); }
      DoSomethingStub(IMarshalBuffer* b) { IUnknown* arg = b->UnmarshalObject(); Real->DoSomething(arg); }
      DoSomething(IUnknown* intf) { intf->AddRef(); }          # 正常

改后：DoSomethingProxy(long l) { buffer->MarshalLong(l); buffer->CallStub(); }
      DoSomethingStub(IMarshalBuffer* b) { long l = b->UnmarshalLong(); Real->DoSomething((IUnknown*)l); }
      DoSomething(IUnknown* intf) { intf->AddRef(); }          # 类型混淆：l 被当接口指针解引用
```

```c
// 结构体变体：BSTR 充当 vtable
struct FakeObject { BSTR FakeVTable; };
// 传入指向 FakeObject 的指针；服务端重建对象后 vtable 指向 BSTR 中的可控字节（放入已知函数指针即可再定向执行）
```

```text
// 任意零写：ICorSvcPooledWorker::CanReuseProcess([in] OptimizationScenario, [in] ICorSvcLogger*, [out] long* pCanContinue)
// 类型库改为 [in] long* 后传入任意地址 -> 真实方法把 *(long*)addr 写成 0
```

## 变体与关联

- **关联（后续利用）**：[[code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection]]（用本卡零写改写 LdrpKnownDllDirectoryHandle 注入未签名 DLL）；[[code-analysis-reverse-windows-ppl-cached-signing-level-ntcreatesection-cve-2018-8449]]（在 PPL 内继续提级到 Windows TCB 签名级别）。
- **变体**：把 FakeObject/BSTR 虚表换成 ROP 链并处理 CFG，可直接取得代码执行；也可仅用任意写/解引用做数据攻击（改句柄、函数指针）。
- **关联（基础）**：[[code-analysis-reverse-windows-com-client-cocreateinstance-vtable-method-resolution]]（COM 接口虚表与 CLSID/IID 解析）；[[code-analysis-reverse-windows-com-activation-child-process-createprocessinternalw-capture]]（COM 激活与子进程跟踪）。
- **边界**：接口使用预编译代理（HasProxy 而无 HasTypeLib）、类型库不可劫持、目标进程/运行库附加校验、或目标方法无可用参数形态时失效。

## 检测与防御

- **检测**：HKCU 出现覆盖系统接口的 TypeLib 注册；进程加载由类型库动态生成的代理/存根或异常 TypeLib 数据；COM/RPC 调用参数与真实方法签名不符导致崩溃/异常访问（如对非规范地址 AddRef）；特权进程通过继承管道向低权限方封送类厂。
- **防御**：系统/高权限接口使用签名且预编译的 proxy/stub；避免把类型库注册的优先级让给当前用户；PPL 等高权限进程不要经继承管道向低权限方暴露 COM 类厂；最小化跨权限 COM 暴露面；监控 HKCU TypeLib 注册改动与异常 TypeLib 加载。
