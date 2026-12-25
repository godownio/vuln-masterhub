---
id: code-analysis-dynamic-fuzzing-frida-windowserver-heap-track-random-first-dword-corruption
title: Frida 进程内堆破坏模糊测试（WindowServer 跨块破坏目标搜索）：hook malloc/realloc/free 记录分配地址/大小/调用栈，约每 10 秒随机把 1/25 活动分配的首 DWORD 改为 0x4141414F，崩溃时带被破坏分配 hexdump 与调用栈，倒推可用破坏目标（指针开头对象/HotKey）
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: frida-heap-allocation-track-random-first-dword-corruption-fuzz
tags:
- frida
- dbi
- fuzzing
- heap
- memory-corruption
- macos
- windowserver
- crash-triage
- exploitation
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:03:24+08:00'
  notes: 已对照原文与配图核对：malloc/free hook、1/25 随机首 DWORD 0x4141414F 破坏、hexdump+调用栈记录与原文代码一致；未实际运行 PoC。别名 0x4141414F 原被 YAML 转成整数 1094795599，已改为字符串
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-frida-windowserver-heap-track-random-first-dword-corruption/
draft: false
kb_aliases:
- Frida 堆破坏模糊测试
- 跨块破坏模拟
- WindowServer 堆 fuzzing
- malloc free hook 分配跟踪
- 随机首 DWORD 破坏
- '0x4141414F'
- 堆风水目标搜索
---

## 一句话结论

当漏洞的越界写原语受对齐与写入值约束（写入值基本不可控）时，为快速搜索与之兼容的「跨块破坏」目标，可在目标进程内用 Frida 做动态二进制插桩（DBI）：hook `malloc`/`realloc`/`free` 记录每个活动分配的地址、大小与调用栈；每隔随机时间（约 10 秒）遍历活动分配，跳过无调用栈、调用栈含 `dlopen`/`Metal` 等「破坏后只会得到不可用崩溃」的分配，按约 1/25 概率随机把其首 DWORD 改写为 `0x4141414F` 模拟跨块破坏，并在改写前用 `hexdump` 保存该分配内容与调用栈。目标因此以各种新方式崩溃后，从崩溃记录里的被破坏内容与调用栈倒推哪些分配是值得破坏的目标——理想情况是「首字段为指针」的对象（如 WindowServer HotKey），部分破坏其指针使其指向攻击者可控数据，得到悬空指针与约束更少的新原语。

## 原理

- **为什么需要这种 fuzzing**：原文的越界写受多项约束（写入是 24 字节对齐的；触发写路径要求越界索引周围内存满足特定条件；写入值几乎不可控——固定为「未知堆指针 + 4 字节 ConnectionID」）。靠「揉捏」WindowServer 对象内部状态去满足约束（第一种方法）费劲且收益低，作者放弃；第二种方法是用堆风水让攻击者控制的分配紧挨「感兴趣」的受害者分配，越界写只覆盖受害者分配的前 4（或 12）字节（即 ConnectionID）。要快速筛选「哪些分配的首 DWORD 被覆盖后能产生可利用行为」，需要大规模搜索破坏目标。
- **用 DBI 模拟跨块破坏**：不真等漏洞触发，而是在进程内用 Frida 插桩：先建立堆分配账本（hook `malloc`/`realloc`/`free`，记录地址、大小、调用栈），再周期性随机挑选活动分配、把首 DWORD 改成固定值 `0x4141414F`，让 WindowServer 以新颖方式崩溃；崩溃日志同时记录被破坏分配的原始内容（hexdump）与调用栈，供事后分析。
- **并发保护**：`malloc`/`free`（及 `realloc`）的 hook 回调用全局 `lock` 变量串行化（忙等 `Thread.sleep(0.0001)`），避免多线程同时进入 hook 破坏账本。
- **过滤噪声**：`callstacks[target] == undefined`（无调用栈/不在账本）、调用栈包含 `dlopen`、`Metal` 等的分配直接跳过——破坏它们只会得到无法利用的崩溃。
- **随机采样**：`if (Math.floor(Math.random() * 25) != 1) { continue; }`——约 1/25 的活动分配被选中，避免一次破坏太多导致现场无法归因。
- **崩溃归因**：脚本把 `corrupted_contents[target]`（hexdump）与 `corrupted_callstacks[target]` 连同崩溃一起记录；通过「哪些调用栈的分配被破坏后引发崩溃、崩溃时的表现」筛出候选对象。原文由此在模拟破坏 fuzzing 的崩溃里发现 WindowServer 的 HotKey 对象可作跨块破坏目标。
- **边界**：这是利用开发期的辅助手段（模拟破坏），本身不是漏洞；能否找到目标取决于进程堆布局与可触达的分配种类。

## 触发条件

- 目标进程可被 Frida 附加/注入（原文是在 WindowServer 进程内沿用上一篇文章的进程内 fuzzer，编写新的插桩脚本）。
- 漏洞原语能让越界写覆盖相邻分配的前 4/12 字节（堆风水可达）。
- 有崩溃记录/收集机制，能保存每次被破坏分配的调用栈与内容。

## 利用步骤

1. 用 Frida 注入目标进程，hook `malloc`（`Module.findExportByName(null, 'malloc')`）与 `free`（`Module.findExportByName('libSystem.B.dylib', 'free')`；`realloc` 同理），维护 `allocations`（地址→大小）与 `callstacks`（地址→调用栈），回调间用 `lock` 串行化。
2. 在 `onLeave` 里记录返回地址与大小，并用 `Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress)` 保存调用栈。
3. 按随机间隔（约 10 秒）运行 `CorruptRandomAllocations()`：遍历 `allocations`，跳过无调用栈、`dlopen`、`Metal` 等噪声分配，以 1/25 概率选中；选中后先 `hexdump` 保存原始内容与调用栈，再 `Memory.writeU32(target, 0x4141414F)`。
4. 重复运行并收集崩溃：对每次崩溃核对被破坏分配的调用栈与内容，挑出「首字段为指针、部分破坏后可指向可控数据」的对象作为候选破坏目标。
5. 按候选对象设计真实堆风水布局（把攻击者分配紧邻其前），用漏洞原语的越界写把其首 DWORD/低 32 位改为 ConnectionID，验证能否得到悬空指针/新原语。

## PoC

原文插桩脚本三段（摘录，未在本地运行）：

```javascript
// 1) 跟踪 malloc 分配：记录地址、大小、调用栈（lock 串行化）
Interceptor.attach(Module.findExportByName(null, 'malloc'),
{
    onEnter: function (args) {
        while (lock == "free" || lock == "realloc") { Thread.sleep(0.0001); }
        lock = "malloc";
        this.m_size = args[0].toInt32();
    },

    onLeave: function (retval) {
        console.log("malloc(" + this.m_size + ") -> " + hexaddr(retval));
        allocations[retval] = this.m_size;
        var callstack = "\n" + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\n") + "\n";
        callstacks[retval] = callstack;
        lock = null;
    }
});
```

```javascript
// 2) 跟踪 free：从账本删除
Interceptor.attach(Module.findExportByName('libSystem.B.dylib', 'free'),
{
    onEnter: function (args) {
        while (lock == "malloc" || lock == "realloc"){ Thread.sleep(0.0001); }
        lock = "free";
        this.m_ptr = args[0];
    },

    onLeave: function (retval) {
        console.log("free(" + hexaddr(this.m_ptr) + ")");
        delete allocations[this.m_ptr];
        lock = null;
    }
});
```

```javascript
// 3) 周期性随机破坏活动分配的首 DWORD，并在破坏前保存现场供崩溃分析
function CorruptRandomAllocations() {
    for(var address in allocations) {
        var target = ptr(address)

        // blacklist certain allocations from being corrupted (unusable crashes)
        if(callstacks[target] == undefined) { continue; }
        if(callstacks[target].includes("dlopen")) { continue; }
        if(callstacks[target].includes("Metal")) { continue; }
        // ... more

        // only corrupt some allocations
        if(Math.floor(Math.random() * 25) != 1) { continue; }

        // save the allocation contents before corruption for crash logging
        corrupted_contents[target] = hexdump(target, {
          offset: 0,
          length: allocations[address],
          header: true,
          ansi: false
        });
        corrupted_callstacks[target] = callstacks[target]

        console.log("Corrupting " + hexaddr(address))
        Memory.writeU32(target, 0x4141414F);
    }
}
```

说明：`realloc` hook、`hexaddr`、`allocations`/`callstacks`/`corrupted_contents`/`corrupted_callstacks`/`lock` 为脚本其余部分定义的辅助函数与对象；原文未贴出完整脚本与崩溃汇总数据。

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-macos-windowserver-cve-2018-4193-hotkey-fengshui-cfstring-bitflip-objc-msgsend]]——本方法在 WindowServer 上筛出的候选目标（HotKey 对象）及后续完整利用链（同一 CVE-2018-4193 系列的下篇）。
- 关联：[[binary-pwn-sandbox-escape-macos-objc-pointer-partial-overwrite-tagged-pointer-cid-low-bits-obstacle]]——同系列上篇的相伴约束：为什么破坏目标要选非 CoreFoundation 指针（ConnectionID 低位置位 → Tagged Pointer）。
- 变体：把「首 DWORD 随机破坏」换成其他偏移/长度或成对破坏，可搜索不同原语（4 字节零写、单字节写）下的目标；`malloc` hook 也可改为 `realloc` 或特定分配器入口。
- 边界：需要进程内插桩能力（Frida）与可接受的崩溃/重启成本；随机采样可能漏掉低概率分配（可调采样率与运行时长）。

## 检测与防御

- 该技术是攻击者本地分析环境中的利用开发辅助手段；从防御/检测角度：Frida 等 DBI 注入与对 `malloc`/`free` 导出函数的 hook 会留下可监控迹象（进程被附加、frida-agent 模块加载、导出函数入口被改写），EDR 可检测。
- 对系统服务：收紧可被用户态进程附加/调试的面（SIP、限制 task_for_pid/get-task-allow、加固 WindowServer 类系统服务），提高利用开发成本；及时修补越界写漏洞从根上消除前提。
