---
id: code-analysis-dynamic-fuzzing-afl-unicorn-context-dump-hook-bypass-inner-parser
title: afl-unicorn 仿真 fuzz 无法直接运行的内层函数：gdb dump 进程上下文 + harness hook 跳过前置校验与外部调用，把变异数据直接注入参数寄存器
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: afl-unicorn-context-dump-hook-bypass-inner-function-fuzz
tags:
- fuzzing
- afl
- unicorn
- emulation
- harness
- context-dump
- hook
- checksum-bypass
- oob-write
- parser
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1196
  verified_at: '2026-12-13T23:32:20+08:00'
  notes: 已对照原文全文与全部38张图片核对：context dump、hook 绕过 CRC、guard page、force_crash、0x40 缓冲区 dataLen 未校验 OOB 写与图片一致；工具方法论卡，原文为学习记录，未独立复现
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-afl-unicorn-context-dump-hook-bypass-inner-parser/
draft: false
kb_aliases:
- afl-unicorn 内层函数 fuzz
- unicorn_dumper_gdb 进程上下文 dump
- unicorn_loader harness
- hook 跳过 CRC 校验
- hook malloc 守卫页
- UcError 转信号 force_crash
- forkserver 先执行一条指令
---

## 一句话结论

当目标无法直接运行（硬件/固件依赖、需要真实内核），或原始输入必须先通过解调、CRC 等前置关卡才能到达深层解析逻辑时，用 afl-unicorn 的「dump 进程上下文 + Unicorn 仿真 + harness hook」方式只仿真目标函数：hook 掉前置校验与外部函数，把变异数据直接写进参数寄存器，再把 Unicorn 的内存错误映射成 SIGSEGV 等信号让 AFL 记录 crash；原文用该流程对带 FSK 解调前端的报文接收服务样例做内层 fuzz，命中报文结构体 0x40 字节缓冲区未校验 dataLen 的堆越界写。

## 原理

- **为什么需要仿真 fuzz**：覆盖率引导 fuzz 必须让目标真正执行到待测代码。若入口前有解调、CRC 校验等「语法/协议关卡」，字节级变异几乎不可能通过（与 fuzz JS 引擎卡在 parser 同理）。afl-unicorn 让 harness 用 Unicorn 只仿真目标代码段，AFL 负责变异和覆盖率反馈，从而直接以「已解调的数据包」为输入 fuzz 解析函数。
- **为什么要 dump 进程上下文**：手工把 ELF 文件读到基址只能覆盖文件中有内容的段；BSS、堆、栈等运行时才分配的区域没有映射，一执行就报 `UC_ERR_READ_UNMAPPED`，glibc 函数也不在内存里。做法是在真实进程里用 gdb（配 gef）断到目标函数入口，用 `unicorn_dumper_gdb.py` 把各内存 segment 与寄存器 dump 成 `UnicornContext_<时间戳>` 目录，harness 用 `unicorn_loader` 的 `AflUnicornEngine` 加载，栈与堆布局自动还原。
- **前置校验绕过**：在 `UC_HOOK_CODE` 中命中校验比较指令时，把 EIP 直接改成「校验通过」分支地址，随机输入即可进入解析逻辑（原文绕过 CRC16 校验）。
- **外部调用处理**：hook malloc 改用 harness 自带的简单堆（`UnicornSimpleHeap`），可在堆边界布 guard page，使越界读写立刻变成未映射访问并作为 crash 上报；hook free、printf、transmit 等外部函数时直接改 EIP 跳到返回地址并清栈。
- **crash 反馈闭环**：Unicorn 的错误不是进程信号，harness 捕获 `UcError` 后按 errno 调用 `os.kill(os.getpid(), SIGSEGV/SIGILL/SIGABRT)`（`force_crash`），AFL 才能识别为 crash。
- **forkserver 细节**：AFL unicorn 模式要求在处理用户数据前至少仿真执行一条指令以启动 fork server，且该指令之后会再次执行，必须保证无副作用，否则结果不稳定。
- **定位漏洞**：仿真 crash 没有原生栈回溯；原文用逐指令 trace + memcpy 交叉引用，发现 memcpy 调用后的下一条指令从未被 trace 到，回溯到报文结构体的 0x40 字节缓冲：接收函数只按 dataLen 拷贝，未校验上限（dataLen 为 8 位可达 0xFF），且报文首字节即 packet type，可命中注册的 handler 进入该 memcpy，构成堆越界写。

## 触发条件

- 待 fuzz 函数可定位（符号或逆向得出起止地址），输入经寄存器/内存传入且参数位置明确。
- 能在真实运行中到达该函数并 dump 上下文（gdb + gef），或能手工构造等价内存布局。
- 前置校验（CRC/魔数/解调）可通过 hook 跳过；所有外部依赖函数均可 hook 或 stub。
- 仅对自有或授权目标使用。

## 利用步骤

1. 逆向确认 fuzz 起点/终点、参数位置与输入约束（长度上限、CRC 等），判断哪些约束必须保留、哪些可用 hook 绕过。
2. gdb 加载目标，断到目标函数入口（参数已就绪处），执行 `source unicorn_dumper_gdb.py` dump 上下文（IDA 版脚本要求 IDA<7）。
3. 以 afl-unicorn harness 模板编写脚本：加载 context，注册 `UC_HOOK_CODE`，hook 校验比较地址（EIP→校验通过地址）、malloc（自实现堆）、free/printf/transmit（直接返回）。
4. 先 `emu_start(START, 0, count=1)` 执行一条指令启动 forkserver。
5. 读入 `@@` 变异文件，在仿真堆上 malloc 缓冲区并写入，按调用约定设置参数寄存器（如 EAX=缓冲区地址、DL=长度）。
6. `emu_start(START, END)` 仿真目标函数；捕获 `UcError` 时调用 `force_crash`。
7. `afl-fuzz -U -m none -i seeds -o out -- python harness.py @@` 运行；对 crash 去重，用逐指令 trace/memcpy 交叉引用定位越界写点并确认长度校验缺失。

## PoC

```python
# 最小 harness 骨架（配合 afl-unicorn 的 unicorn_loader）
uc = unicorn_loader.AflUnicornEngine(ctx_dir)
heap = unicorn_loader.UnicornSimpleHeap(uc)
uc.hook_add(UC_HOOK_CODE, hook)          # 校验绕过 / malloc / free / printf hook
uc.emu_start(START_ADDRESS, 0, 0, count=1)   # 先跑一条指令启动 forkserver
data = open(sys.argv[1], 'rb').read()
buf = heap.malloc(len(data))
uc.mem_write(buf, data)
uc.reg_write(UC_X86_REG_EAX, buf)        # 参数 1：数据指针
uc.reg_write(UC_X86_REG_DL, len(data))   # 参数 2：长度
try:
    uc.emu_start(START_ADDRESS, END_ADDRESS)
except UcError as e:
    uc.force_crash(e)                    # UcError → SIGSEGV/SIGILL/SIGABRT
```

```text
afl-fuzz -U -m none -i seeds/ -o out/ -- python harness.py @@
```

```text
结果形态：数秒内出现大量 crash；定位到报文接收函数把 dataLen 字节 memcpy 进
0x40 字节的报文结构体缓冲区，未校验长度上限，报文首字节的 type 用于选择 handler。
```

## 变体与关联

- **AFL++ unicorn 模式**：用 `place_input_callback` 把输入写入固定内存地址，配合结构化 mutator（如 protobuf）提升深层路径命中率，见 [[code-analysis-dynamic-fuzzing-titan-m-unicorn-aflpp-protobuf-task-harness]]。
- **无 dump 条件**：手工映射段并 hook 未映射访问；能直接编译调用式 harness 时优先普通插桩 fuzz，仿真只在无法运行时使用。
- **关联**：[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（AFL 插桩/QEMU 模式与面板指标）、[[code-analysis-dynamic-fuzzing-libfuzzer-cpp-harness-crash-repro]]（harness 构造与崩溃复现基础）。

## 检测与防御

- 研究侧方法：只对自有/授权目标运行；仿真 harness 可在发布前把解析函数跑一遍覆盖率 fuzz。
- 防守方可对解析入口加长度与边界校验、在 CI 中用仿真 harness 做发布前 fuzz，并在模拟器中加未映射访问/边界断言。
- 局限：hook 越多覆盖率越失真；只能发现触发 Unicorn 错误的缺陷（页内溢出、纯逻辑漏洞会漏）；逐指令 trace 遇到循环会日志爆炸，需按需 hook。
