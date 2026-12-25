---
id: code-analysis-reverse-windows-wechat-message-receive-frida-hook
title: PC 客户端消息接收函数定位与 Frida Hook：CE 内存搜索 + 硬件写入断点 + 栈回溯到入库前调用点，按结构偏移捕获明文（含撤回消息）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: client-message-receive-hwbp-stack-trace-frida-hook
tags:
- reverse
- windows
- frida
- x64dbg
- cheat-engine
- hardware-breakpoint
- stack-trace
- hook
- wechat
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:41:55+08:00'
  notes: 已对照原文与21张图片逐张核对：CE文本搜索与两次筛选、内存中wxid与xml标签特征、x64dbg硬件写入断点、栈上INSERT INTO MSG与ChatMsgStorageBase::addList与Msg2.db痕迹、入库前调用点下断、rdi指向结构+0x48为wxid指针+0x88为消息指针、调用点减模块基址得0x5D9135F、Frida按基址加偏移hook输出撤回消息，均与原文及截图一致；卡片已正确修正原文x64传参顺序RDIRSI表述错误；3.9.12.51为环境版本非受影响区间故未设affected_versions；未复跑hook
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wechat-message-receive-frida-hook/
draft: false
kb_aliases:
- CheatEngine 内存搜索定位消息
- x64dbg 硬件写入断点找函数
- 栈回溯定位入库前函数
- WeChatWin.dll Frida hook 消息
- 消息结构偏移 +0x48 +0x88
- 撤回消息明文捕获
---

## 一句话结论

对 Windows x64 客户端（原文以微信 PC 版 3.9.12.51 为例），先用 CheatEngine 按消息文本搜索进程内存、反复发送新消息筛出稳定变化的明文缓冲区，再用 x64dbg 对该地址下硬件写入断点；断点触发后沿栈回溯，在出现 `INSERT INTO MSG` / `ChatMsgStorageBase::addList` / `Msg2.db` 等入库痕迹的栈帧上方，选择「入库之前最近的函数调用指令」作为断点，确认第一个参数寄存器（原文该函数为 RDI）指向消息结构，读取固定偏移（+0x48 微信 id、+0x88 消息正文）；最后用「调用点地址 − 模块基址」得到版本相关文件偏移，在 Frida 中按 `Module.findBaseAddress(dll) + offset` 挂钩并读取 UTF-16 字符串，即可实时打印收到的每条消息，包括发送后被撤回的消息。

## 原理

- **明文在内存中短暂存在**：客户端收到新消息时，在写入数据库之前一定以明文形式存在于进程内存（含发送者 id 与 xml 标记）。用 CE 的文本扫描搜消息内容，配合多次发送不同消息观察哪些地址的内容随消息变化，可排除缓存/临时缓冲区；再依据「同时包含发送者 wxid 和 xml 标签」的特征确认目标缓冲区。
- **硬件写入断点找写入者**：在 x64dbg 对目标地址下硬件写入断点（DR 寄存器实现，按字节监视），程序改动该内存时会触发；触发处即为「写入消息」的代码路径。
- **栈回溯选入库前函数**：触发后查看调用栈，栈上会出现 `INSERT INTO MSG VALUES(...)`、`PreparedStatement`、`ChatMsgStorageBase::addList`、数据库名（如 `Msg2.db`）等符号。原文选择「数据库名栈帧之前最近的函数调用」：比最近函数（每收到消息可能触发多次）稳定，且位于入库之前（入库后原文内容可能变化，之后可直接从数据库取得）。
- **为什么在返回地址的上一句下断点**：函数返回时可能清理现场，且栈顶随返回向小地址变化；在「函数调用指令」处（返回地址的上一条）下断点，能在进入入库前函数的同时保留其完整栈帧，便于在调用瞬间取参数。
- **参数寄存器与结构偏移**：原文在该调用点观察到第一个参数来自 `RDI`，指向消息结构；`[rdi+0x48]` 是指向发送者 wxid 的指针，`[rdi+0x88]` 是指向消息正文的指针，均为 UTF-16 字符串。注意 Windows x64 的官方调用约定前四个整型参数是 RCX/RDX/R8/R9，RDI 属 callee-saved 寄存器；原文以 RDI 取参是该函数实际实现（内部自定义/非标准约定），复现时应按断点处寄存器的实际值判断，不能把「RDI 是第一参数」当通用规律。
- **ASLR 与偏移换算**：不能直接 hook 调试器里看到的绝对地址，因为每次启动模块基址不同。取「调用点运行时地址 − 模块基址（x64dbg 复制 wechatwin.dll 基址）」得到文件偏移（原文为 0x5D9135F），Frida 中 `Module.findBaseAddress("WeChatWin.dll") + 偏移` 还原运行时地址后 `Interceptor.attach`。
- **hook 读取**：`onEnter` 中 `this.context.rdi.add(0x48).readPointer().readUtf16String()` 取发送者，`+0x88` 取正文并打印。因为 hook 发生在消息接收阶段、撤回处理之前，发送方随后撤回的消息在本机控制台仍可见。
- **边界**：偏移与结构随客户端版本变化；客户端若有强反调试/完整性校验需先绕过；该手法只影响本机可见性，不改服务端数据。

## 触发条件

- 目标为 Windows x64 客户端应用，消息在落库前以明文存在于进程内存，且能拿到目标版本做动态调试。
- 可附加调试器（x64dbg）与 Frida 到目标进程（未启用强反调试，或已绕过）；CE/x64dbg/Frida 均需与目标位数一致。
- 有可用的测试账号向目标发送消息，用于反复触发并筛选地址。
- 仅限授权的客户端研究/取证，不涉及服务端越权。

## 利用步骤

1. CE 附加目标进程，`Search for text` 搜一条刚收到的消息文本；换账号多发不同内容并 `Next Scan`，只保留随内容变化且附近同时出现 wxid 与 xml 标签的地址（多个候选可等待临时缓冲回收再筛）。
2. 记录目标地址，x64dbg 附加进程，`Alt+E` 选目标模块（如 wechatwin.dll），内存窗口 `Ctrl+G` 跳到该地址，下硬件写入断点（1 字节），`F9` 继续运行。
3. 再发一条新消息触发断点；查看调用栈，找到 `INSERT INTO MSG`/`addList`/数据库名等入库痕迹，选中数据库名栈帧之前最近的函数返回地址，转到反汇编，在返回地址的上一句（函数调用指令）下普通断点，并删除原硬件断点。
4. `F9` 再触发；在断点处查看寄存器，找到指向消息结构（能看到 wxid/正文指针）的寄存器（原文为 RDI），到其内存窗口确认 `+0x48` 为 wxid、`+0x88` 为正文（均为指针，指向 UTF-16 字符串）。
5. 用 x64dbg 计算器求「调用点地址 − 模块基址」得到文件偏移；`文件 → 脱离` 后编写 Frida 脚本，以基址+偏移挂钩。
6. `onEnter` 中读取 `rdi+0x48`、`rdi+0x88` 两个指针的 UTF-16 字符串并打印；运行脚本后发消息验证，撤回的消息也应出现在输出中。
7. 记录版本与偏移；换版本必须重新定位，不能复用偏移。

## PoC

```javascript
var dllbase = Module.findBaseAddress("WeChatWin.dll");
console.log(dllbase);

// 原文版本（3.9.12.51）的调用点文件偏移，换版本需重新计算
var addr = dllbase.add(0x5D9135F);
Interceptor.attach(addr, {
    onEnter: function (args) {
        var id  = this.context.rdi.add(0x48).readPointer().readUtf16String();
        var msg = this.context.rdi.add(0x88).readPointer().readUtf16String();
        console.log(id + ": " + msg);
    }
});
```

```python
import frida, sys

def main(target_process):
    session = frida.attach(target_process)
    with open("hookmsg.js") as f:
        script = session.create_script(f.read())
    script.on("message", lambda m, d: None)
    script.load()
    sys.stdin.read()

main("WeChat.exe")
```

偏移 0x5D9135F 与结构偏移 +0x48/+0x88 均为原文测试版本值，未在本机复跑。

## 变体与关联

- hook 点变体：可 hook 函数入口（`Interceptor.attach` 函数起始）直接取参数，或保留硬件断点每次打印；入口 hook 更稳定但需处理函数被多处调用的噪声。
- 定位变体：若拿到二进制，可改走静态路线（IDA 字符串/xref 定位后按 `IDA 地址 − 首选基址` 换算），见 [[code-analysis-reverse-windows-frida-ida-address-hook-wechat-revoke]]（同为微信客户端 hook，但目标是撤回分支短路，与本卡「动态定位接收函数并读结构」互补）。
- 内存搜索/断点方法：CE 扫描与指针链见 [[code-analysis-reverse-windows-cheat-engine-unknown-float-coordinate-scan]]、[[code-analysis-reverse-windows-game-list-data-pointer-chain]]；硬件/内存断点原理见 [[code-analysis-dynamic-debugging-hardware-breakpoint-dr6-single-step-source]]、[[code-analysis-dynamic-debugging-memory-breakpoint-virtualprotectex-page-protection]]；消息类定位见 [[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]。
- 边界：版本更新导致偏移/结构失效；反调试与 Frida 检测会阻断附加；仅本地可见性，不改变服务端消息状态。

## 检测与防御

- 检测：进程中出现 frida-agent/调试器注入线程、模块代码段或 IAT 被修改、DR 寄存器被用于硬件断点；客户端在无崩溃场景下被频繁附加/断点；内存中出现 hook 框架特征字符串。
- 防御（应用侧）：加入反调试与反注入（检测调试寄存器、调试对象、模块完整性、Frida 特征）；关键数据避免在落库前长时间以明文停留于可预测结构；协议层加密并可考虑消息内存加密。客户端防护只能提高成本，无法根治本机可见性。
- 合规：客户端内存分析与 hook 仅在授权/自有环境进行，不得用于未授权监控他人设备。
