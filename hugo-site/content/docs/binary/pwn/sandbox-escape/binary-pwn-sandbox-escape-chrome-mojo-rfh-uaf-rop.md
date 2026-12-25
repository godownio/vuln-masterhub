---
id: binary-pwn-sandbox-escape-chrome-mojo-rfh-uaf-rop
title: Chrome Mojo 沙箱逃逸：self-owned 服务持有 RenderFrameHost 裸指针 UAF，OOB 泄漏与堆喷伪造虚表 ROP
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: chrome-mojo-selfowned-receiver-rfh-lifetime-uaf
tags:
- chrome
- mojo
- ipc
- sandbox-escape
- uaf
- vtable-hijack
- rop
- browser
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V973
  verified_at: '2026-11-20T16:39:33+08:00'
  notes: 已对照原文全文与图05-08/10核对：MakeSelfOwnedReceiver 绑定生命周期 + RenderFrameHost* 裸指针导致 iframe 释放后 UAF、GetData 越界读按页内 0x7a0 特征泄漏 vtable 与 RFH 地址、0xc28 堆喷伪造虚表（+0x8 指向 RFH+0x10、槽 0x160 为 xchg rsp,rax;clc;pop rbp;ret、0x18 起 ROP、/bin/sh）、最终 execve 起 /bin/dash 的完整链均与原文及控制台输出一致；修正控制流一步：xchg 后 rsp=RFH+0x10，pop rbp 消耗 +0x10，ret 从 +0x18 进入 ROP。原文未标注 Chrome 受影响版本区间，未设 affected_versions。未复现（原文为某 CTF 挑战环境，MojoJS 开启）。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-chrome-mojo-rfh-uaf-rop/
draft: false
kb_aliases:
- Mojo RenderFrameHost UAF
- Chrome 浏览器进程沙箱逃逸
- self-owned receiver 生命周期漏洞
- PlaidStore Mojo 利用
- iframe 释放触发 UAF
- Mojo 虚表劫持 ROP
---

## 一句话结论

当 Chrome 浏览器进程的 Mojo 服务实现用 `MakeSelfOwnedReceiver` 与消息管道绑定、却保存了未绑定生命周期的 `RenderFrameHost*` 裸指针时，渲染进程可把管道端点转移给父 frame 并删除子 iframe 释放 RenderFrameHost，再调用服务方法触发 UAF；配合同服务越界读泄漏 Chrome 基址与对象地址、按对象大小堆喷伪造虚表，即可在浏览器进程内 ROP 执行命令，完成沙箱逃逸。

## 原理

- **接口与生命周期**：BrowserInterfaceBroker 把 renderer 请求的接口绑定到 browser 进程实现（如 InstalledAppProviderImpl、PlaidStoreImpl），实现用 `MakeSelfOwnedReceiver` 创建，实例生命周期只跟消息管道走；构造函数保存 `RenderFrameHost* render_frame_host_` 裸指针，没有 WeakPtr/WebObserver 等生命周期绑定。
- **UAF 形成**：renderer 在子 iframe 里 `Mojo.bindInterface` 得到管道，把 remote 端点经 `Mojo.bindInterface(自定义名,...,"process")` 交给父 frame 的 `MojoInterfaceInterceptor`；父 frame 用该 handle 构造接口 Ptr 后删除子 iframe，子 iframe 的 RenderFrameHost 析构，但管道仍被父 frame 持有，self-owned 实现不析构，`render_frame_host_` 变成悬空指针。
- **触发点**：父 frame 通过 remote 调用 StoreData/GetData（或 FilterInstalledApps），方法第一行访问 `render_frame_host_->IsRenderFrameLive()` / `GetProcess()`，是对悬空对象的虚函数调用。汇编为 `mov rdi,[rdi+8]; mov rax,[rdi]; call [rax+0x160]`：rdi 是服务实现，`[rdi+8]` 是悬空 RFH 指针，`[rax]` 是虚表入口，调用虚表 +0x160 槽。
- **控制流劫持**：悬空 RFH 的内存已被堆喷内容覆盖，虚表指针可控。把假虚表放在 RFH+0x10，槽 0x160 填 `xchg rsp, rax; clc; pop rbp; ret`，rax 指向 RFH+0x10；xchg 后 rsp=RFH+0x10，pop rbp 消耗 +0x10 的占位值，ret 从 +0x18 开始执行 ROP 链。
- **信息泄漏**：PlaidStore.GetData 的 `count` 未与 vector 实际长度比较，`vector(begin, begin+count)` 产生越界读。先分配大量实现（大小 0x28）与存储 vector，同一分配器（TCMalloc/partitionAlloc）使对象近似连续；OOB 数据里按页内偏移 0x7a0 的虚表地址特征找到 PlaidStoreImpl vtable，减去固定偏移得 Chrome 基址；同时读到悬空对象 +0x8 处的 RFH 地址。
- **堆喷占位**：调试确认 RenderFrameHostImpl 分配大小为 0xc28；用 StoreData 写入同样 0xc28 字节的可控 vector/ArrayBuffer，释放后的 RFH 槽位被复用，`[RFH+0]`=RFH+0x10（假虚表）、`[RFH+0x8]`=0、0x18 起依次 pop rdi/rsi/rdx/rax 与 syscall gadget，并存放 `/bin/sh` 字符串；最终 execve 在浏览器进程执行。
- **为什么是沙箱逃逸**：整个利用发生在 browser 进程（高权限侧），已越过 renderer 沙箱；拿到 shell 后可访问 flag_printer 等特权资源。

## 触发条件

- 目标 Chrome 存在同类 Mojo 服务：browser 侧实现用 self-owned receiver，且保存未绑定生命周期的上下文裸指针；
- 攻击者能在 renderer 执行 JavaScript（renderer 漏洞或测试用 MojoJS 开关）；
- 能创建/删除 iframe，并在 frame 间传递 Mojo handle；
- 有信息泄漏通道（本链用 GetData 越界读）或已知偏移；
- 目标未启用 vtable 指针校验/CFI 等后续缓解（2020 年前后版本）。

## 利用步骤

1. `Mojo.createMessagePipe()` 建管道，handle1 `bindInterface` 到目标接口（如 PlaidStore），handle0 留在 renderer。
2. 在子 iframe 中把 handle0 通过自定义接口名 `Mojo.bindInterface(..., "process")` 交给父 frame 的 `MojoInterfaceInterceptor`，父 frame 构造对应接口 Ptr。
3. 子 frame 先做 OOB：大量 `storeData` 后用 `getData(key, 0x100)` 越界读，按 0x7a0 特征找 vtable、算 code_base，并读出 render_frame_host 地址。
4. 删除子 iframe 释放 RFH；由于 remote 在父 frame，管道和 self-owned 实现仍存活。
5. 用 `storeData` 堆喷 0xc28 字节伪对象：+0x8 指向 RFH+0x10 假虚表，假虚表 0x160 槽放 `xchg rsp, rax`，0x18 起放 ROP 链与 `/bin/sh`。
6. 调用 `getData`/相关方法触发虚调用，栈切换到 RFH，execve 起 shell，完成浏览器进程命令执行。

## PoC

关键 JS 结构（按原文完整 exploit 精简）：

```javascript
// 子 frame：建管道，receiver 绑到 browser 侧 PlaidStore，remote 端点交给父 frame
var pipe = Mojo.createMessagePipe();
Mojo.bindInterface(blink.mojom.PlaidStore.name, pipe.handle1, "context", true);
Mojo.bindInterface("pwn", pipe.handle0, "process");
```

```javascript
// 父 frame：拦截器收到 handle，remote 在子 iframe 删除后仍存活
var plaid_store_ptr = new blink.mojom.PlaidStorePtr(e.handle);
removeChild(frame); // 释放子 frame 的 RenderFrameHost
```

```javascript
// OOB 泄漏：count 远大于已存储长度
let r = await ptr.getData("aaaa", 0x100);
// 在越界数据中按页内 0x7a0 找 vtable，vtable - 0x9fb67a0 = code_base
```

```javascript
// 伪造对象 + 堆喷
uaf_ta[0] = BigInt(rfh_addr) + 0x10n;            // [rfh] = fake vtable
uaf_ta[3] = BigInt(pop_rdi_ret);
uaf_ta[4] = BigInt(rfh_addr) + 0x10n + 0x160n + 8n; // "/bin/sh"
uaf_ta[(0x10 + 0x160) / 8] = BigInt(xchg_rsp_rax); // 虚表 0x160 槽
for (let i = 0; i < 100; i++) await ptr.storeData("" + i, new Uint8Array(uaf_ab));
ptr.getData("1"); // 触发 UAF 虚调用
```

## 变体与关联

- **同模式真实漏洞**：InstalledAppProviderImpl 在 FilterInstalledApps 中调用 `render_frame_host_->GetProcess()`，同样是 self-owned receiver + 裸 RFH 指针、同样通过删除 iframe 触发 UAF，说明这是可复用的缺陷模式而非单题特例。
- **前置链**：renderer 侧 V8 漏洞负责在 renderer 内执行 JS/代码（如 [[binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce]]），本卡负责 browser 进程沙箱逃逸，两者组合才是完整 Chrome 攻击链。
- **关联**：[[binary-pwn-browser-v8-sandbox-bytecode-ldar-star-stack-rop-escape]] 等 V8 sandbox 逃逸属于另一层隔离。
- 变体：泄漏可换用其它信道或固定偏移；堆喷对象大小按目标结构体调整；劫持虚表的位置不一定是 +0x160，按目标虚函数槽位调整。
- 边界：服务实现改用 WeakPtr/观察者绑定生命周期、生产环境未开启 MojoJS 且无 renderer 漏洞、Chrome 启用 CFI/vtable 校验时链断。

## 检测与防御

- 检测：浏览器进程 Mojo 实现保存裸 RenderFrameHost*/上下文指针且用 MakeSelfOwnedReceiver；renderer 侧异常大量 storeData/getData 与 iframe 快速增删；崩溃栈显示虚调用目标落在堆地址。
- 防御：对上下文对象使用 WeakPtr/WebContentsObserver 等绑定生命周期；不要用 self-owned receiver 捕获短生命周期指针；生产环境保持 MojoJS 关闭；启用 CFI/vtable 指针校验；及时修复同类生命周期缺陷并升级。
