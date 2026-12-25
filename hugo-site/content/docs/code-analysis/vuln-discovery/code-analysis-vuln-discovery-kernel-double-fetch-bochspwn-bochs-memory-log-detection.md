---
id: code-analysis-vuln-discovery-kernel-double-fetch-bochspwn-bochs-memory-log-detection
title: 内核 double fetch 漏洞挖掘：Bochs 插桩记录内存访问日志（bochspwn），同一用户地址短时间两次内核读即候选，剔除 ProbeForWrite 探针并按 repeated 展开连续读
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: kernel-double-fetch-bochspwn-memory-access-log-detection
tags:
- vuln-discovery
- kernel
- double-fetch
- toctou
- bochs
- instrumentation
- dynamic-analysis
- memory-access
- windows
- linux
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:36:53+08:00'
  notes: 已对照原文与关键截图核对：图 02/03 的 Listing1/Listing2 与卡片 PoC 两模式一致；图 28 的 memory_accesses/access_structs 注释、图 29 ProbeForWrite 剔除条件与 pop_back、图 30 MEM_READ 入表与 ld.lin()+i 展开、图 31 it.second.size()>1 → HandleMultipleFetch、图 33-38 的 try/except ProbeForWrite、__SEH_prolog4、_EH3_EXCEPTION_REGISTRATION 结构、TryLevel 0/1 与 0FFFFFFFEh、handler_active 判定 try_level() != 0xFFFFFFFE 均与卡片一致；double fetch 四条定义、bochspwn 工具构成（separate/doubleread/win32_symbolize/print/no_cidll/stat/unhandled_access/count_*）与正文一致。无来源 URL/作者/文章 ID/比赛名（原文参考链接与系列前篇链接未入卡），domain 与 path 首段一致（code-analysis/vuln-discovery），affected_versions 未设正确（bochs 2.6.9/protobuf 2.5.0/4.15.0-47 均为搭建环境，非受影响版本）；dedup 自命中 1 条，related 为 Coccinelle 静态匹配、bochspwn-reloaded 未初始化泄露、double fetch 漏洞实例等不同方法/类别，判 new 成立。
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-kernel-double-fetch-bochspwn-bochs-memory-log-detection/
draft: false
kb_aliases:
- 内核 double fetch 检测
- bochspwn
- Bochs 插桩内存访问日志
- memory_accesses
- doubleread.cc
- ProbeForWrite 剔除
- unhandled access SEH TryLevel
- double read 候选
- 内核竞态取数模糊挖掘
---

## 一句话结论

double fetch（内核先读用户内存做校验/建联，再读同一地址取数据，期间用户线程可并发篡改）可造成内核缓冲区溢出、信息泄露、空指针引用乃至提权/崩溃。bochspwn 用 Bochs 插桩把全部内存访问写成日志，由 `doubleread.cc` 按「同一绝对虚拟地址在短时间内被内核态读取 >1 次且该地址在用户态可写」筛出候选：`memory_accesses[key].size() > 1` 即进入 `HandleMultipleFetch`，其中 `ProbeForWrite` 探针要剔除、`repeated>1` 的连续读按 `lin + i` 展开入表；另有 `unhandled_access.cc` 沿 SEH 链检查用户内存访问无异常处理者（可致本地 DoS）。

## 原理

- **double fetch 定义（bochspwn 论文）**：同一虚拟地址至少两次内存读取；两次读取发生在很短时间内；读取代码运行在内核态；多次读取的虚拟地址驻留内存且用户态可写。后果包括缓冲区溢出、信息泄露、空指针引用，最终内核崩溃或恶意提权。
- **两类典型模式（Windows 代码示例）**：
  1. 先校验后使用：`if (*lpInputPtr > sizeof(LocalBuffer)) return STATUS_INVALID_PARAMETER; RtlCopyMemory(LocalBuffer, lpInputPtr, *lpInputPtr);`——两次解引用 `*lpInputPtr`，中间可被改成小值通过校验、再变大值造成溢出；
  2. 分配与填充两次读：`LocalBuffer = ExAllocatePool(PagedPool, *BufferSize); if (LocalBuffer != NULL) { RtlCopyMemory(LocalBuffer, BufferPtr, *BufferSize); }`——`*BufferSize` 分配时与拷贝时各读一次，可被改成不同值。
- **检测侧数据模型（tools/doubleread.cc）**：`map<uint64_t, vector<log_data_st*>> memory_accesses`：key 是被访问的绝对虚拟地址，value 是该地址的访问描述符列表；`vector<log_data_st*> access_structs` 存放所有不重复描述符（用于正确清理内存管理）；`memory_accesses[key].size() > 1` 说明该地址被访问不止一次，成为 double fetch 候选。
- **日志记录字段**：`log_data_st.lin` 访问地址、`len` 访问长度、`repeated` 从 `lin` 起连续访问了多少个 `len` 的块，`len*repeated` 为该次访问总大小；`repeated>1` 的访问要展开加到所有对应 `memory_accesses[key]`（`lin+i` 逐块）。
- **误报剔除**：
  - 写类型访问若属于 `ProbeForWrite` 函数，从 `memory_accesses[key]` 与 `access_structs` 中删除最后一个元素（探针只是探测可写性，不算 double fetch 的第二次使用）；
  - Windows 上 `CI.dll` 会带来假阳性，分析前可先用 `no_cidll.c` 过滤。
- **unhandled access（本地 DoS）**：访问用户态内存时没有设置异常处理（try/except），例如 `ProbeForWrite(Buffer, BufferSize, BufferAlignment)` 不在 try 内可能直接崩内核；Windows x86 的 SEH 链自 `fs:[0]` 起，每个 `_EH3_EXCEPTION_REGISTRATION {Next, ExceptionHandler, ScopeTable, TryLevel}` 驻留在对应函数栈帧；try 块入口把 TryLevel 写成 0/1（启用），关闭块置 `0xFFFFFFFE`（原文写 0xFFFFFFFFE/0xFFFFFFFE 禁用）。Bochs 插桩遍历 SEH 链求 `handler_active`：只要有 `has_try_level() && try_level != 0xFFFFFFFE` 即认为有处理程序；不存在异常记录或全部 TryLevel 为 `0xFFFFFFFE` 时，此处的用户内存异常可能导致操作系统崩溃。
- **为什么有效**：用户可控指针的 double fetch 是 TOCTOU 类竞态，静态看源码难判定「两次读之间是否可被并发改写」；Bochs 全系统指令级插桩能记录每次内存访问并还原内核调用栈，用「同一地址多次读」做低成本召回，再由人工按模式确认。

## 触发条件

- 目标为 x86/x64 的 Windows 或 Linux 内核（可在 Bochs 模拟器中启动并运行目标系统/驱动；原文以 fuzz Linux 4.15 内核为例，也展示 Windows 内核代码模式）。
- 内核接口存在对用户态指针的「两次读」：校验与使用分离、按用户长度分配后再次读长度、读结构后按内部指针二次拷贝等。
- bochspwn 环境可用：交叉编译带 `--enable-instrumentation="instrument/bochspwn"` 的 bochs.exe（mingw-w64 + protobuf 2.5.0）、目标系统镜像（VirtualBox 转 RAW）、`config.txt` 中记录目标内核 `task_struct`/`module` 结构偏移与 `kernel_start/kernel_end`。
- 配合 trinity 等提升系统调用代码覆盖率的工具，日志才容易命中真实路径。

## 利用步骤

1. **搭交叉编译环境**：Ubuntu 上 `apt-get install g++-mingw-w64`；编译 protobuf 2.5.0（mingw 版 `--host=i686-w64-mingw32`，本机版供 `protoc`；默认 `/usr/local/lib` 不在 loader 路径时写 `/etc/ld.so.conf.d/libprotobuf.conf` 后 `ldconfig`）；下载 bochs 2.6.9 源码与 bochspwn 源码，把 `bochspwn/instrumentation`、`bochspwn/third_party/instrumentation` 拷到 `bochs-2.6.9/instrument/bochspwn`，附上 32 位 `dbghelp.lib`/`dbghelp.dll`。
2. **带插桩构建 bochs**：`./configure --host=i686-w64-mingw32 --enable-instrumentation="instrument/bochspwn" --enable-x86-64 --enable-e1000 --with-win32 --without-x --without-x11 --enable-cpu-level=6 --enable-pci --enable-pnic --enable-fast-function-calls --enable-fpu --enable-cdrom --disable-all-optimizations`；`protoc --cpp_out=. logging.proto` 生成 `logging.pb.cc/.h` 后 make（常见坑：`DbgHelp.h` 大小写、`__in/__out` 宏冲突批量改名 `___in/___out`、`-Wno-narrowing`、`windres` 改 `i686-w64-mingw32-windres`、链接加 `-lws2_32`）；产出 `libinstrument.a` 后回 bochs 根目录 make 得 `bochs.exe`。
3. **准备目标镜像与符号**：VirtualBox 装 Ubuntu Server（无 GUI 更流畅），升级内核并安装符号包（ddebs）；用 gdb 加载符号按脚本打印 `task_struct`（pid/tgid/comm）、`modules`/`module`（list/name/core_size/module_core）与 `maintenance info sections` 结果，写入 bochspwn 的 `config.txt`（如 `[ubuntu_server_64_4.15.0-47-generic]` 下的偏移），并核对 `task_comm_len`（`TASK_COMM_LEN`=16）与 `module_name_len`（`MODULE_NAME_LEN`）是否与源码一致；`VBoxManage internalcommands converttoraw` 把 VDI 转 RAW；从 bochs 安装目录拷 `bochsrc-sample.txt` 为 `bochsrc.txt` 并指定 raw 路径与内存（如 `memory: guest=2048, host=1024`）。
4. **运行与产出**：设 `BXSHARE`、`BOCHSPWN_CONF` 环境变量，`bochs.exe -f bochsrc.txt` 启动虚拟机；在 guest 内跑 trinity 等；结束后在 bochspwn 目录得到 `memlog.bin` 与 `modules.bin`。
5. **分析日志**：编译 tools 下工具（`g++ -o separate separate.cc logging.pb.cc common.cc -lprotobuf` 等）→ `separate` 切分日志 → `doubleread` 找同地址多读候选 → `win32_symbolize/linux_symbolize` 加符号（Windows 先 `no_cidll` 过滤 CI.dll 噪声）→ `print` 查看；`stat` 看读写统计；`unhandled_access` 找无异常处理用户内存访问（结合 SEH 链判断）；`count_callstack_depth`/`count_excp_handlers` 统计调用栈与异常处理深度辅助筛选。
6. **人工复核**：对候选按两类模式（先校验后使用、分配与填充两次读）确认「第二次读的数据被使用」且「两次读之间用户线程可改写该地址」，再到真实系统上写竞争 PoC 验证。

## PoC

```c
// 模式 1：校验与实际使用两次解引用同一用户指针（Listing 1）
PDWORD lpInputPtr = /* controlled user-mode address */;
UCHAR LocalBuffer[256];
if (*lpInputPtr > sizeof(LocalBuffer)) {
    return STATUS_INVALID_PARAMETER;
}
RtlCopyMemory(LocalBuffer, lpInputPtr, *lpInputPtr);
```

```c
// 模式 2：分配与填充各读一次 *BufferSize（Listing 2）
PDWORD BufferSize = /* controlled user-mode address */;
PUCHAR BufferPtr = /* controlled user-mode address */;
PUCHAR LocalBuffer;
LocalBuffer = ExAllocatePool(PagedPool, *BufferSize);
if (LocalBuffer != NULL) {
    RtlCopyMemory(LocalBuffer, BufferPtr, *BufferSize);
} else {
    // bail out
}
```

```text
# doubleread 候选判定伪码（原文源码要点）
if (memory_accesses[key].size() > 1)  -> HandleMultipleFetch(output_path, modules, key, list)
if (access type == MEM_WRITE && is ProbeForWrite && access_structs not empty
    && last_ld->lin == ld.lin && last_ld->pc() >= ld.pc() - 8 && ... && last_ld->repeated()==1)
        memory_accesses[ld.lin].pop_back();   // 剔除探针
if (access type == MEM_READ) {
    access_structs.push_back(new log_data_st(ld));
    if (ld.repeated() == 1) memory_accesses[ld.lin].push_back(new_ld);
    else for (i = 0; i < ld.len() * ld.repeated(); i++)
             memory_accesses[ld.lin + i].push_back(new_ld);
}
```

```text
# 关键构建/运行命令（原文流程要点）
./configure --host=i686-w64-mingw32 --enable-instrumentation="instrument/bochspwn" ...
protoc --cpp_out=. logging.proto
VBoxManage internalcommands converttoraw ubuntu18.04.2.vdi ubuntu18.04.2.raw
set BXSHARE=C:\Program Files (x86)\Bochs-2.6.9
set BOCHSPWN_CONF=D:\bochspwn\config.txt
bochs.exe -f D:\bochspwn\bochsrc.txt
```

## 变体与关联

- **同系列**：bochspwn-reloaded（用 Bochs 插桩 + shadow memory 污点追踪挖未初始化信息泄露）见 [[code-analysis-vuln-discovery-kernel-uninitialized-infoleak-bochspwn-reloaded-taint]]；本篇是 double fetch（double read）检测。
- **静态互补**：Coccinelle 对 double fetch 的静态模式匹配见 [[code-analysis-vuln-discovery-pattern-coccinelle-double-fetch-static-matching]]（三类模式 type selection / size checking / shallow copy），静态全量但误报多、只适用有源码目标；bochspwn 动态但需 Bochs 跑目标、依赖 trinity 提覆盖率。
- **漏洞实例/利用**：内核 double fetch 类卡（如 [[binary-pwn-kernel-double-fetch-user-pointer-race-flag]]、[[binary-pwn-kernel-shell-driver-double-fetch-uid-call-usermodehelper]] 等）可对照模式确认；unhandled access 对应的本地 DoS 可参考 Windows 内核空指针/SEH 相关卡。
- **变体**：工具目录里的 `stat.c`（读写计数/大小统计）、`print.cc`（日志打印）、`count_callstack_depth.cc`（调用栈深度）、`count_excp_handlers.cc`（异常处理栈深度）、`common.cc` 通用函数；Windows 上 `no_cidll.c` 过滤 CI.dll 假阳性。
- **边界**：需要能启动目标内核且插桩覆盖到相关路径；`ProbeForWrite` 剔除与 repeated 展开等启发式会有漏报/误报；64 位与新版内核结构偏移需重新用 gdb 打印并更新 config.txt；漏洞确认仍需人工与 PoC。

## 检测与防御

- **对防御方**：内核/驱动对用户指针的一次性拷贝（`copy_from_user` 到内核局部缓冲后只用内核副本，不在校验后再解引用用户地址；用 `ProbeForWrite`/`try/except` 保护用户内存访问，避免 unhandled access 崩溃）；对长度、指针等字段取一次快照；启用 SMAP/SMEP 等隔离与内核缓解。
- **对漏洞挖掘者（避免误用）**：仅对自有/授权目标搭建 Bochs + bochspwn 环境；trinity 等 fuzzer 会带来大量噪声与崩溃；分析日志时先剔除 `ProbeForWrite` 与 `CI.dll` 假阳性。
- **检测信号**：同一用户地址在短时间窗口内被内核读两次并分别用于校验与使用；分析时关注 `memory_accesses[key].size()>1` 且地址落在用户空间可写范围的记录；`unhandled_access` 输出与 SEH `TryLevel` 全 `0xFFFFFFFE` 的栈回溯。
