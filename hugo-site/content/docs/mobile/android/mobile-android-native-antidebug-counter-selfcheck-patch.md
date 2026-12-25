---
id: mobile-android-native-antidebug-counter-selfcheck-patch
title: Android native 反调试执行计数自校验：各反调试例程累加全局计数，业务校验要求计数达标，patch 反调试时必须同步伪造计数
type: scenario
domain: mobile
path: mobile/android
technique: android-native-antidebug-run-counter-selfcheck-patch
tags:
- android
- native
- anti-debug
- anti-tamper
- self-check
- patch
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1244
  verified_at: '2026-12-14T11:04:58+08:00'
  notes: 已对照原文与截图核对：init 调 ptrace 反调试后 ++dword_705C、sub_38A0 创建 /proc/self/maps 扫描线程（命中 frida/xposed 即 goodbye+SIGABRT）后 ++dword_705C、bar 入口 dword_705C==2；另一层样本 init 调 sub_8D0 后 byte_400C=1、bar 要求 byte_400C==1，均与截图一致。原文未给受影响版本，versions 未设。
url: /docs/mobile/android/mobile-android-native-antidebug-counter-selfcheck-patch/
draft: false
kb_aliases:
- 反调试计数自校验
- 反调试执行标志
- patch 保留计数自增
- 反调试与业务校验耦合
- 全局计数门槛
---

# 一句话结论

加固 so 常把反调试与业务校验耦合：每个反调试例程结束时累加一个全局计数（或置标志位），业务校验函数入口先检查计数是否达到预期值（如 `dword_705C == 2`、`byte_400C == 1`），未达标就直接返回失败。这样分析者整段 nop 反调试代码时，连计数自增一起删掉，业务逻辑就不执行，表现为「patch 之后验证永远失败」。绕过要点是只 patch 检测动作本身（ptrace 调用、`/proc/self/maps` 命中分支、goodbye/raise），保留或手工伪造计数自增。

# 原理

- **耦合结构**：某练习样本的 libfoo.so 中，JNI 入口 `init()` 先调用 ptrace 反调试（`sub_3910`），随后 `strncpy` 保存密钥并 `++dword_705C`；另一个函数 `sub_38A0()` 创建扫描 `/proc/self/maps` 的检测线程 `start_routine`（命中 `frida`/`xposed` 字符串即 `goodbye()` + SIGABRT），末尾同样 `++dword_705C`；业务校验函数 `bar()` 的入口是 `if (dword_705C == 2) { ...真正校验... }`。
- **目的**：用「反调试例程是否真的运行过」作为业务校验的前置门槛，防止分析者用「整段 nop 反调试函数」的粗暴方式绕过检测。只要少跑一个反调试例程，计数不到 2，业务校验直接返回失败，表面看像 patch 无效或校验算法没逆对。
- **同源变体**：另一层样本的 `init()` 在 fork+ptrace 占坑反调试（`sub_8D0`）后设置 `byte_400C = 1`，其 `bar()` 入口要求 `byte_400C == 1`——标志位与计数是同一模式的两种写法。
- **为什么可绕过**：计数/标志只是本地可写数据，与检测动作没有密码学绑定。patch 时区分「检测动作」与「状态副作用」：检测动作可以 nop，状态副作用保留即可；即使整段已 nop，也可用 frida 在业务函数执行前写回计数（`Memory.writeInt(base + 偏移, 2)`）或 hook 业务函数修改判断。
- **边界**：若计数参与密钥派生、签名或更复杂的状态链（而不是简单门槛），伪造成本上升；本卡针对的是「计数只作前置判断」的常见实现。

# 触发条件

- so 内反调试例程与业务校验共享全局计数/标志，且业务校验函数在入口检查其值是否达到预期。
- 分析者能 patch so（Keypatch/IDA）或注入 frida；知道计数变量地址（so 基址 + 静态偏移）。
- 业务校验路径在计数达标后才执行，可用于观察 patch 是否生效。

# 利用步骤

1. 反编译 so，定位 JNI 入口（`Java_*_init`）、线程创建函数（如 `sub_38A0`）和业务校验函数（如 `bar`）。
2. 在业务校验函数入口观察对全局变量（如 `dword_705C`）的比较，记录期望值（如 2）；回溯该变量所有写入点，确认每个反调试例程末尾都有自增/置位。
3. patch 时只 nop 检测动作：ptrace 调用、`/proc/self/maps` 的 `strstr` 命中分支、`goodbye()`/`raise` 调用；保留 `++dword_705C` 指令（或在别处补一次等价自增）。
4. 若已经把整个反调试函数 nop 掉，用 frida 在业务校验前写回计数：
   ```javascript
   var base = Module.findBaseAddress("libfoo.so");
   Memory.writeInt(base.add(0x705C), 2);   // 偏移按实际样本调整
   ```
5. 重打包重签安装（或 attach 注入），用正确输入验证业务校验恢复执行，确认不再出现「验证永远失败」。

# PoC

无完整利用代码；patch 原则示意（伪代码）：

```c
// 原逻辑
init()    { sub_3910(); /* ptrace 反调试 */ strncpy(dest, key, 0x18); ++dword_705C; }
sub_38A0(){ pthread_create(&t, 0, start_routine, 0); ++dword_705C; }
bar()     { if (dword_705C != 2) return 0; /* 真正的 flag 校验 */ }

// 正确 patch：nop 掉 sub_3910 内的 ptrace 调用、start_routine 中的 strstr 命中分支与 goodbye 调用，
// 但保留 init 与 sub_38A0 末尾的两处 ++dword_705C
```

frida 补计数（整段已 nop 时的兜底）：

```javascript
var base = Module.findBaseAddress("libfoo.so");
Memory.writeInt(base.add(0x705C), 2);   // 使业务校验入口条件成立
```

# 变体与关联

- 变体：标志位而非计数（`byte_400C = 1`），patch 时保留置位指令或写回 1。
- 变体：计数递增散布在多个反调试子函数中，需逐一保留；期望值等于反调试例程数量。
- 关联：ptrace 占坑反调试的识别与 spawn 绕过见 [[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]；`/proc/self/maps` 扫描 frida/xposed 的检测与线程绕过见 [[mobile-android-native-frida-antidebug-thread-bypass]]、[[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]。
- 边界：计数只是本地状态，frida/内存写即可伪造；若计数参与密钥派生或远程校验，需要更强的绕过思路。

# 检测与防御

- 防御：不要把反调试结果做成简单本地门槛；让反调试结论参与密钥派生/请求签名，或上报服务端做风控交叉验证，使伪造计数无法得到正确结果。
- 分析侧：在业务校验函数入口先看全局变量比较，再回溯所有写入点；patch 时保留状态副作用，避免「nop 得越干净越跑不通」。
- 检测（防守/取证）：应用在异常环境下表现为校验失败而非崩溃，可能是计数门槛被触发；结合 so 完整性校验与签名校验提高篡改成本。
