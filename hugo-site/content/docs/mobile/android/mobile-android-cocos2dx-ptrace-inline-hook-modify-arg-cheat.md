---
id: mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat
title: Cocos2d-x 手游 Native 外挂：IDA 定位出牌逻辑后 ptrace 注入 + ARM Inline Hook 改函数参数寄存器生成任意牌面
type: scenario
domain: mobile
path: mobile/android
technique: ptrace-inject-arm-inline-hook-modify-arg-register
tags:
- android
- mobile
- game-cheat
- cocos2dx
- ptrace
- process-injection
- inline-hook
- arm
- thumb
- ida
- reverse
- register
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T20:53:11+08:00'
  notes: 已对照原文全文与全部13张图核对：IDA 静态定位 Playground/PlaygroundController 与 addBoxAtIndex->addBoxAtIndexWithLevel 步骤、attach 后改 r2=0xB 直接出 2048 牌、hook 点 0x7587ECE4（偏移 0xa1ce4）改 pt_regs r2/r3 后经 ADCS/ADDS 固定指数 3（牌面 8）、ptrace 注入入口代码均与原文一致。原文无受影响版本表述（非 CVE/组件类），未设 affected_versions；卡片无 sources 字段，路径 mobile/android 合法。dedup 仅自身重复、其余候选均 new；dup-scan.json 无涉及本篇 pair。原文已端到端打通（动态断点改 r2 出 2048 牌并注入后固定出 8）。
url: /docs/mobile/android/mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat/
draft: false
kb_aliases:
- 手游 2048 破解
- Cocos2d-x 游戏外挂
- ptrace 注入 inline hook 手游
- ARM Inline Hook 改函数参数
- addBoxAtIndexWithLevel hook
- libcocos2dcpp.so 逆向定位
- 手游本地逻辑修改
---

## 一句话结论

Cocos2d-x 开发的 Android 手游逻辑全在未 strip 符号的 `libcocos2dcpp.so` 中：IDA 用文案字符串交叉引用 + 函数名语义即可定位 `Playground::addBoxAtIndex -> Playground::addBoxAtIndexWithLevel(int,int,bool)`，attach 动态断点验证出 r1 是落点、r2 是牌面点数的 2 的幂指数；再用 `ptrace` 注入一个自定义 SO，对调用前计算指数的指令做 ARM/Thumb Inline Hook，在桩函数里改 `pt_regs` 的 r2，即可每步生成任意点数（如 2048）的牌。

## 原理

- **逻辑在 Native 层**：APK 只有 `lib/armeabi/libcocos2dcpp.so`，说明游戏由 Cocos2d-x（C++）开发，Java 层只有 UI 壳。该 SO 未隐藏符号，导出的 C++ 修饰名可直接读语义。
- **静态定位控制类**：IDA 中 Shift+F12 搜 "Game Over" 等文案字符串 → 交叉引用落到 `PlaygroundController::createAlerts/gameOver`；对 `PlaygroundController::wonTheGame` 反查 xref 得到调用者 `Playground::checkPlaygroundForEvents`；再看 `Playground` 基类的方法名（move/score/checkPlaygroundForEvents/gameOver 等），可确认游戏逻辑由基类 `Playground` 及其派生类 `PlaygroundController` 控制。搜 `random` 找到 `Playground::addBoxRandom -> Playground::addBoxAtIndex -> Playground::addBoxAtIndexWithLevel`。
- **动态验证参数语义**：用 `aapt dump badging` 取包名（如 `com.estoty.game2048`），IDA attach 游戏进程。ARM 成员函数调用约定 `r0 = this`、`r1-r3 = 实参`。在 `Playground::addBoxAtIndexWithLevel(int,int,bool)` 下断点，屏幕滑动一次即命中一次（每次出牌）：`r1` 为生成位置（0-15），`r2` 为点数的 2 的幂指数（把 r2 改成 `0xB` 立刻出现 2048 的牌），`r3` 并非"是否生成"开关。反编译 `addBoxAtIndex` 可见 `v4 = arc4random() % 7u; return addBoxAtIndexWithLevel(this, pos, (v4 - 1 <= 0) + 1, 1);`，正常指数只有 1/2（牌面 2/4）。
- **外挂成立原因**：胜负与数值完全由客户端 Native 层本地判定。`ptrace` 注入 SO 后，用 Inline Hook 把函数入口/调用前指令替换为跳向桩函数的跳转：桩函数先保存寄存器，跳入替换函数修改 `pt_regs->uregs[2]`（指数），还原寄存器后执行被覆盖的原指令，再跳回原流程。原文 hook 点选在 `addBoxAtIndex` 内、`BL addBoxAtIndexWithLevel` 之前计算指数的一段指令上（模块基址 + `0xa1ce4`，避开覆盖半条 BL 指令），紧接 `ADCS R2,R3; ADDS R2,#1`：把 r2=1、r3=0 改入后 `ADCS` 得 R2=2（带进位），再 `ADDS #1` 变 3，最终每次生成的牌面都是 8（指数 3）；改成对应指数即 2048。
- **ARM/Thumb Inline Hook 要点**：
  - Thumb-2 由 4 字节与 2 字节 Thumb 指令混用；若被 hook 的 4 字节 Thumb 指令修改 PC，其地址必须 4 字节对齐否则崩溃。地址不对齐时先用一条 NOP（`BF00`）填充使其对齐，此时需保存的原指令变为 10 字节。
  - 执行完保存的原指令后，跳回地址要 +1 变奇数以保持 Thumb 模式，否则会切回 ARM 指令集导致出错。
  - ARM/Thumb 切换由分支目标地址奇偶决定：跳奇数地址进 Thumb（真实指令地址 = 奇数 - 1），跳偶数地址切回 ARM。
  - 删除断点时不能再用 `InitThumbHookInfo` 重新初始化 hook 点信息，否则会用改写后的指令覆盖已保存的原指令。

## 触发条件

- 目标为本地判定的 Android Native 游戏/应用（胜负、数值由客户端 .so 计算），或服务端校验缺失/可绕过。
- 设备可 root 并 ptrace 目标进程（注入器需 attach 游戏进程、远程 dlopen SO）。
- 注入器、注入 SO 与目标进程 ABI 一致（原文 armeabi-v7a / ARMv7；x86 环境直接退出）。
- 关键逻辑 .so 可被定位（未完全 strip 或可通过字符串交叉引用/方法名语义找到），并能算出 hook 点相对模块基址的偏移（原文 `0xa1ce4`）。

## 利用步骤

1. 解包 APK 确认逻辑所在 .so（`aapt dump badging <apk> | findstr package` 取包名），确认其为 Cocos2d-x/原生 C++。
2. IDA 加载 `libcocos2dcpp.so`：Shift+F12 搜游戏文案字符串 → xref 进 `PlaygroundController`；由 `wonTheGame` 反查 `Playground::checkPlaygroundForEvents`，再列 `Playground` 方法看 `addBoxRandom/addBoxAtIndex/addBoxAtIndexWithLevel` 等出牌逻辑。
3. IDA attach 目标进程，在 `addBoxAtIndexWithLevel` 下断点，滑动一次触发命中，观察并改动 r1/r2/r3 验证语义（r2 改 `0xB` → 生成 2048 牌）。
4. 编写 hook SO：替换函数（在回调中改 `pt_regs->uregs[2]/[3]`）、原指令执行函数（执行保存的原指令后跳回）、桩函数（保存寄存器 → 跳替换函数 → 还原寄存器 → 跳原指令函数）；`hook 地址 = GetModuleBaseAddr(-1, "libcocos2dcpp.so") + 0xa1ce4`，调用 `InlineHook`。
5. 编写 ptrace 注入器：按进程名找 pid（`com.estoty.game2048`），`inject_remote_process(pid, "/data/libIHook.so", "ModifyIBored", NULL, 0)` 把 SO 注入并调用入口函数。
6. 运行注入器成功后，游戏内每次出牌指数都被固定改写（原文固定出 8，指数改成 `0xB` 即 2048），直接过关。

## PoC

```c
// 替换函数：hook 点后紧跟 ADCS R2,R3; ADDS R2,#1，
// 故最终指数 = r2 + r3 + carry + 1。原文 r2=1,r3=0 -> 指数 3（牌面 8）
void EvilHookStubFunctionForIBored(pt_regs *regs)
{
    LOGI("In Evil Hook Stub.");
    regs->uregs[2] = 0x1;
    regs->uregs[3] = 0x0;
}

// hook 入口：模块基址 + 偏移 = hook 点
void ModifyIBored()
{
    void *base = GetModuleBaseAddr(-1, "libcocos2dcpp.so");
    if (base == 0) { LOGI("get module base error."); return; }
    uint32_t hookAddr = (uint32_t)base + 0xa1ce4; // addBoxAtIndex 内计算指数处
    InlineHook((void *)hookAddr, EvilHookStubFunctionForIBored);
}
```

```c
// 注入器入口（仅支持 ARM，x86 环境直接退出）
int main(int argc, char *argv[])
{
    char so[]   = "/data/libIHook.so";
    char func[] = "ModifyIBored";
    pid_t pid = FindPidByProcessName("com.estoty.game2048");
    if (pid == -1) { printf("Get Pid Failed"); return -1; }
    int ret = inject_remote_process(pid, so, func, NULL, 0);
    printf(ret == 0 ? "Inject Success\n" : "Inject Failed\n");
    return 0;
}
```

## 变体与关联

- **方案 2（导入表 hook）**：hook 导入表函数 `arc4random`，取调用者信息，若来自 `addBoxAtIndex` 就返回 0——使 `(v4 - 1 <= 0) + 1` 恒为 1（指数 1），只能固定出牌面 2；改动返回值即可控制指数范围。
- **方案 3（静态/动态 patch）**：改 `Box::setCurrentLevel(int)`（`_ZN3Box15setCurrentLevelEi`）的参数，直接设置牌面点数。
- **方案 4**：异常 hook + 导入表 hook 结合，思路同方案 2。
- 同类：Frida 对同名 Native 函数做参数 Hook 更便捷；内存修改器直接改数值；UE4 SDK dump/vtable 定位类外挂；ARM64（arm64-v8a）下用 x0-x7 寄存器，inline hook 还需处理 PC 相对指令重定位。

## 检测与防御

- 服务端权威判定：胜负、数值、排行榜由服务端计算校验，不信任客户端上报。
- 反调试/反注入：检测 `TracerPid`、`ptrace(PTRACE_TRACEME)` 自占用、`/proc/self/maps` 中异常加载的 SO 与模块列表、签名与包名校验。
- 完整性校验：对 .so 代码段做 CRC/签名校验，检测 inline hook 对函数开头指令的改写；防动态 patch 与内存写入（如代码段只读、运行时校验）。
- 符号 strip + 混淆/加壳，增加字符串与导出名定位难度；结合 root/环境检测降低注入器可用性。
