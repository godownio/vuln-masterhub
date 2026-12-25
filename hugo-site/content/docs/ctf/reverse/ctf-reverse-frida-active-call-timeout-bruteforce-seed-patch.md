---
id: ctf-reverse-frida-active-call-timeout-bruteforce-seed-patch
title: Frida 主动调用破解卡死校验型逆向题：逐进程超时爆破合法下标 + 主动调用内部 qpow/mod 求种子 + patch 哈希输入取 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: frida-active-call-timeout-bruteforce-patch
tags:
- ctf
- reverse
- frida
- dynamic-analysis
- bruteforce
- patch
- linux
- elf
- murmurhash3
- anti-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:15:03+08:00'
  notes: 已对照原文与10张图核对：2703 输入/0-5005 范围、BST 去重置0与升序取出、chiperList 5005*30 按 30*下标取偏移、primeList 长度 5005、a^b 经 aQpow/aMod 累乘 v25、MurmurHash3_x64_128(congratulations) 输出 flag；Frida 逐进程 spawn+10s 定时 kill 爆破、独立调用 qpow/mod 复算种子、哈希前 patch v25 并跳过输入循环，均与原文一致。PoC 脚本按原文精简重写，未执行；原文 flag 未写入卡内。dedup 候选为通用 Frida Hook/VM 插桩/str_eq patch 等，非同一链；4 个关联卡均存在；无 CVE/版本。
url: /docs/ctf/reverse/ctf-reverse-frida-active-call-timeout-bruteforce-seed-patch/
draft: false
kb_aliases:
- unstoppable 题解
- 卡死校验爆破
- 进程级超时爆破
- Frida 主动调用 initop
- qpow 种子 patch
- MurmurHash3 种子 patch
- 图灵机式校验绕过
---

## 一句话结论

当逆向题对非法输入采用“长时间卡死/图灵机式”校验、正常整程序跑一遍成本极高时，可把校验拆成“主动调用 + 进程级超时”的枚举：用 Frida 在每个新进程里直接 `NativeFunction` 调用内部解析/虚拟机函数，传入一个候选下标，10 秒不返回就杀进程判为非法；批量爆破出全部合法下标对应的值后，再用 Frida 主动调用程序自身的 qpow/mod 函数累乘出哈希种子，最后在哈希校验前 patch 种子并跳过原始输入循环，直接读出 flag。

## 原理

- **程序结构**：主函数接收 2703 个输入、范围限制在 0~5004；输入被插入一棵二叉搜索树（重复值先置 0 再插入），第二段循环按先序（升序）取出；`chiperlist` 共 5005×30 条数据，按 `30*下标` 取偏移初始化指针数组。
- **两次查表 + 幂累乘**：每个输入作为合法下标，在长度 5005 的质数表里查出底数 a，再经内部函数算出指数 b，调用程序自实现的 `qpow(a, b)` 快速幂与 `mod` 取模并把结果累乘到 `v25`；最后对 `v25` 作种子，用混淆/平坦化后的 MurmurHash3_x64_128 对固定串（congratulations）求值，输出即 flag 主体。
- **卡死即校验**：内部函数 `sub_…9890` 对非法下标会陷入长时间计算/卡死（“图灵机式”），只有合法下标能快速返回；直接反复运行整个程序会被卡死拖垮，但把“解析/虚拟机函数”单独 active-call 出来，正确输入会立即返回、错误输入挂起，于是形成“返回与否”的判定 oracle。
- **为什么用进程级超时而不是同进程重试**：主动调用是阻塞式的，错误输入会把进程卡住；必须在每个候选下标上启动新进程（`device.spawn`），用定时器（如 10 秒）强杀超时进程判为非法，成功返回的进程则收集结果。合法性判定与爆破彻底解耦，可把 5005 个候选切分并行处理。
- **为什么用主动调用 qpow/mod**：题目实现的快速幂/取模可能抄错或有特殊行为，自己重实现容易对不上；用 `NativeFunction` 直接调用二进制自己的 `qpow`/`mod`，保证与出题人语义一致，再按顺序累乘得到种子。
- **patch 收尾**：种子算好后，在哈希调用前断点把 `v25` 改成种子，同时跳过前面的输入循环（否则又会卡死），让程序直接用计算出的种子跑 MurmurHash 输出 flag；这就绕过了“必须提供 2703 个合法输入跑完全程”的耗时瓶颈。
- **前提**：`b` 的获取在每次执行中相互独立（原文以 1,3,5 / 3,5 等组合验证），因此可以逐下标独立爆破；合法下标数量已知为 2703（与输入个数一致），爆破完毕即可确定全部 b 值。

## 触发条件

- 二进制对非法输入执行超长计算/卡死，正常整跑一遍不可行（CTF 逆向题或带反自动化的样本）。
- 能从静态分析或调试中获得内部函数地址与调用约定（解析函数、VM/求值函数、qpow、mod、哈希入口）。
- 分析环境可运行 Frida（桌面 frida 与目标架构匹配），可 `spawn/attach/kill` 目标进程。
- 候选空间可枚举（如 0~5004 共 5005 个下标），且合法数量与期望输入个数已知，允许数小时级爆破（可切片并行）。

## 利用步骤

1. 静态分析主函数：确认输入个数（2703）、取值范围（0~5004）、BST 去重与升序取出逻辑，定位 chiperlist（5005×30）与质数表（长度 5005）。
2. 定位内部解析/初始化函数、VM/求值函数、qpow、mod 与哈希入口的地址；通过动调确认“合法下标快速返回、非法下标卡死”的行为。
3. 用 Frida 写爆破脚本：对每个候选下标 i 执行 `spawn`→`attach`→`create_script`：脚本里 `NativeFunction` 调用 `initop(opBuf, oplist + 30*i)` 后调用 VM 函数，`send` 返回值；Python 端定时器 10 秒后 `kill(pid)`，成功回调收集 `(返回值, i)`。
4. 把 5005 个候选切成多片并行跑（原文提示约需大半天，且每轮必须新起进程、主动杀进程防止 CPU 爆掉）。
5. 用第二段 Frida 脚本，按爆破得到的 b 列表与质数表 a 值，循环调用程序自身 qpow/mod 累乘，得到种子 `v25`。
6. 在哈希函数入口下断，跳过输入循环，直接把 `v25` patch 为计算出的种子，继续执行，读取输出的 flag。
7. 记录函数偏移、合法下标集合与种子，作为同类题目的复用脚本模板。

## PoC

进程级超时爆破骨架（按原文脚本整理）：

```python
from frida import *
import threading, time

device = get_local_device()
res = []

def kill(pid):
    device.kill(pid)

for i in range(2501, 5005):          # 可切片并行
    pid = device.spawn(["./unstoppable"])
    session = device.attach(pid)
    js_code = f"""
    var baseOffset = 0x555555554000;
    var initop = new NativeFunction(
        Module.getBaseAddress("unstoppable").sub(baseOffset).add(0x5555555596A0),
        'int64', ['pointer', 'pointer']);
    var opBuf = Memory.alloc(0x1000);
    var oplist = Module.getBaseAddress("unstoppable").sub(baseOffset).add(0x55555556D110);
    initop(opBuf, oplist.add(30 * {i}));
    var vm = new NativeFunction(Module.getBaseAddress("unstoppable").add(0x5890), 'int64', ['pointer']);
    send(vm(opBuf));
    """
    script = session.create_script(js_code)
    script.on('message', lambda message, data: res.append((message['payload'], i)))
    timer = threading.Timer(10, kill, args=[pid])   # 10 秒不返回判为卡死/非法
    timer.start()
    device.resume(pid)
    script.load()
    time.sleep(10.1)
    timer.cancel()
    session.detach()
```

主动调用 qpow/mod 累乘种子（按原文脚本整理）：

```javascript
var baseOffset = 0x555555554000;
var ModPtr  = Module.getBaseAddress("unstoppable").sub(baseOffset).add(0x555555559160);
var QpowPtr = Module.getBaseAddress("unstoppable").sub(baseOffset).add(0x5555555591A0);
var qpow = new NativeFunction(QpowPtr, 'uint64', ['pointer', 'uint64', 'uint64']);
var mod  = new NativeFunction(ModPtr,  'uint64', ['pointer', 'uint64', 'uint64']);

var seed = uint64(1), junk = Memory.alloc(0x10);
for (var i = 0; i < blist.length; i++) {
    var b = uint64(blist[i][0]);            // 爆破得到的 b
    var a = uint64(primelist[blist[i][1]]); // 质数表查出的 a
    seed = mod(junk, seed, qpow(junk, a, b));
}
send(seed);
```

说明：以上按原文脚本重写为最小示意，未执行；最后在哈希入口把 `v25` patch 为种子并跳过输入循环即可输出 flag。

## 变体与关联

- 变体：卡死校验可换成超长循环、指数级递归、VM 解释器的死循环分支；判定 oracle 可换成内存写入/异常/输出差异。
- 变体：若合法输入之间不独立，可先用少量输入组合验证独立性，再退回 DFS/约束求解；若可一次性构造全部合法输入，则直接跑一次程序即可，无需逐进程爆破。
- 关联：`[[mobile-android-frida-result-getter-callcount-dfs-char-bruteforce]]`（Frida 逐字符 DFS 爆破校验，思路同为“把校验变成主动调用 oracle”，平台/输入域不同）；`[[tools-frida-rpc-active-call-native-sign-function-bypass-reverse]]` 与 `[[tools-frida-active-call-static-native-jni-key-iv-des]]`（主动调用内部加密函数绕过逆向复现，本卡把主动调用用于“爆破+求值”而非请求签名）；`[[ctf-reverse-python-str-eq-monkey-patch-comparison-log]]`（同为反校验/打补丁类逆向手法）。
- 边界：依赖函数地址与调用约定稳定；Frida 版本/架构不匹配会导致脚本失败；每轮新进程+超时的爆破耗时极长且资源占用高；原文未给出完整合法 b 列表与质数表内容（只给脚本框架），脚本细节需按具体样本调整偏移。

## 检测与防御

- 检测（分析侧）：目标进程被 Frida 注入（`frida` 相关模块/线程、`gum` 符号）；大量同二进制短生命周期进程反复 `spawn/kill`；固定 10 秒左右的进程存活时间模式。
- 防御（题目/程序侧）：不要用“非法输入必然卡死”作为唯一防线；校验应可快速失败并返回明确错误，避免给攻击者“返回与否”的稳定 oracle；增加每次尝试的状态依赖、速率限制与多信号耦合。
- 防御（主机侧）：EDR 监控 Frida/ptrace 注入与异常进程创建频率；对逆向分析环境做检测（进程名、模块、调试端口）。
- 响应：发现批量爆破行为时限制进程创建速率、封禁分析主机；对关键校验逻辑做完整性校验，防止运行时 patch 种子/跳过循环。
