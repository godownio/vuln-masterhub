---
id: mobile-android-unity-il2cpp-gg-offset-calculator-cmp-opcode-patch
title: Unity IL2CPP 运行时汇编 patch 绕过数值校验：dump.cs 取函数 RVA + GG 偏移量计算器把 CMP 立即数改为 0（内存生效、退出即恢复）
type: scenario
domain: mobile
path: mobile/android
technique: unity-il2cpp-runtime-opcode-patch-gg-offset-calculator
tags:
- android
- unity
- il2cpp
- game-hacking
- memory-patch
- arm64
- opcode
- reverse
- ctf
- root
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1031
  verified_at: '2026-12-10T07:48:20+08:00'
  notes: 已对照原文与图片核对：img13 dump.cs CollectCoin RVA 0x4652E4/VA 0x71CE2C12E4、img21 IDA CMP W0,#0x3E8+B.LT 对应 result>=1000、img17/18 GG 偏移量计算器 74D2DD0000+4652E4=74D32352E4、img25 ~A8 CMP W0,#0 回填、img26 游戏内显示 sec2023_c4afe8；操作码 710FA01F 与 ARM64 SUBS 立即数编码复算一致；CTF/游戏样本无版本区间，affected_versions 不设；无 sources/URL/文章ID
url: /docs/mobile/android/mobile-android-unity-il2cpp-gg-offset-calculator-cmp-opcode-patch/
draft: false
kb_aliases:
- GG修改器改汇编
- GameGuardian 偏移量计算器
- Unity IL2CPP 内存 patch
- CMP 立即数修改
- CollectCoin 绕过
- 运行时操作码编辑
---

## 一句话结论

对已在进程内解密的 Unity IL2CPP 游戏，先用 Il2CppDumper（或 frida-il2cppDumper）从 `libil2cpp.so` 得到 `dump.cs` 中目标方法的 RVA，再用 GameGuardian 的偏移量计算器按「模块基址 + RVA」定位到对应 ARM64 比较指令（本例 `CMP W0, #0x3E8`，对应源码 `result >= 1000`），把操作码直接改成 `CMP W0, #0`，即可让客户端数值校验恒通过并触发成功分支（本例直接输出 flag）；patch 只改进程内存，退出游戏即恢复。

## 原理

- **IL2CPP 符号与 RVA**：Unity 把 C# 编译为 C++ 后打进 `lib/<abi>/libil2cpp.so`，方法元数据在 `global-metadata.dat`。Il2CppDumper 解析两者输出 `dump.cs`，其中每个方法上方注释给出 `// RVA: 0x4652E4 VA: ...`，RVA 是相对 `libil2cpp.so` 模块基址的偏移，随游戏版本变化。
- **为什么不能直接用静态文件偏移**：Android 进程开启 ASLR，`libil2cpp.so` 每次运行加载基址不同（本例截图两次运行基址分别为 `0x74D2DD0000` 与 `0x77CC60C000` 量级），必须先在目标进程内取得模块基址，再加 RVA 得到实际地址。
- **源码判断与指令的对应**：`dump.cs` 中 `CollectCoin` 的伪 C# 为 `result = TssSdtInt__op_Implicit(a1[18]); if (result >= 1000) { ... }`，IDA 中对应 `CMP W0, #0x3E8` 后接 `B.LT`（小于则跳过 if 体）。金币数非负，把比较立即数改成 `0` 后 `result >= 0` 恒真，必然落入原成功分支，执行拼接 `deviceUniqueIdentifier` 等后续逻辑并显示 flag。这是「改控制流判断条件」而非「改数据值」，不受数值副本多、加密类型（如 `CryptInt`/`TssSdtInt`）无法直接搜索的影响。
- **GG 偏移量计算器**：GameGuardian 运行时枚举进程内模块（`libil2cpp.so` 以 `r-xp` 的 `Xa` 段列出），长按模块 → 偏移量计算器，输入基址与 RVA（HEX），即得 `基址 + RVA` 的实际地址并支持直接跳转。
- **GG 操作码级编辑**：值的显示格式中勾选「A8: ARM (x64) 操作码」后，内存视图按 ARM64 指令反汇编显示；长按可复制操作码（本例 `0x710FA01F` 即 `CMP W0, #0x3E8`）。更改数据类型为 `D: Dword` 后，值输入框支持以 `~A8 CMP W0, #0` 形式的汇编文本回填，GG 负责汇编为机器码写入内存——效果等同在进程内对该指令 NOP/改立即数。
- **瞬时性**：patch 仅修改目标进程内存页，不落盘、不改 APK；进程退出后还原，因此对静态签名/完整性校验无影响，但重启后需重新 patch。

## 触发条件

- 目标为 Unity IL2CPP 的 Android 游戏/CTF 题，关键判定（门槛、解锁、flag 下发）在客户端本地完成；若结果由服务端权威判定，patch 只能改变表现。
- 能取得 `libil2cpp.so` 与 `global-metadata.dat`；so 加密时需先在运行时从内存 dump 解密后的模块（见步骤 1）。
- 测试设备可运行 GameGuardian（root 授权，或 GG 的虚拟空间环境），目标进程未做强反调试/内存完整性校验，或强度可接受。
- 已知目标方法 RVA（与游戏版本绑定），并能从 `dump.cs` 伪代码或 IDA 对照确认对应指令。

## 利用步骤

1. **获取可用 so**：解包 APK 取 `lib/arm64-v8a/libil2cpp.so` 与 `assets/bin/Data/Managed/Metadata/global-metadata.dat`，用 Il2CppDumper 生成 `dump.cs`。若 so 被加密导致 Il2CppDumper 报错，先用 Frida hook 在运行时把解密后的模块落盘（`Memory.protect` 改为 `rwx` 后 `readByteArray` 写文件；访问越界时按报错地址减基址得到的偏移，对剩余区间补一次 `protect`），再用 dump 出的 so 重建 dump.cs。
2. **或直接用 frida-il2cppDumper**：把 `_agent.js` 中 `exports.pkg_name` 替换为目标包名；`fr -l 0.0.0.0:1234` 改名改端口绕过 frida 检测，`adb forward tcp:1234 tcp:1234`，`frida -H 127.0.0.1:1234 -l _agent.js -f <包名>`，工具在 `/data/data/<pkg>/dump.cs` 输出伪 C#。
3. **定位方法与 RVA**：在 `dump.cs` 搜索关键方法（本例 `MouseController$$CollectCoin`），记录注释中的 RVA（`0x4652E4`），并用 `~1000` 判断、flag 拼接等伪代码确认这是目标校验。
4. **取得模块基址**：GG 附加游戏进程，打开内存/模块列表，找到 `libil2cpp.so`（`Xa` 段，如 `74D3086000-74D3BDA000`），长按 → **偏移量计算器**；地址填该模块基址（本例 `74D2DD0000`），偏移量填 RVA `4652E4`，勾选 HEX，得到实际地址（`74D32352E4`）。
5. **跳转并显示汇编**：把计算结果填入地址栏跳转；在值格式菜单勾选「A8: ARM (x64) 操作码」，内存视图即按指令显示，找到 `CMP W0, #0x3E8`（长按可复制操作码核对 `710FA01F`）。
6. **改指令**：长按该地址 → 更改类型 → 选 `D: Dword`；在值输入框输入 `~A8 CMP W0, #0`（以汇编文本覆盖原操作码），确定完成内存 patch。
7. **触发校验**：回游戏执行触发动作（本例随便吃一个金币调用 `CollectCoin`），`result >= 0` 恒真，客户端走原成功分支，屏幕直接显示 flag（本例 `sec2023_c4afe8`）。退出游戏后 patch 自动还原。

## PoC

运行时 dump 解密 so 的最小 Frida 脚本（访问越界时按报错地址补 protect）：

```javascript
function dumpSo(name) {
  Java.perform(() => {
    const app = Java.use("android.app.ActivityThread").currentApplication();
    const dir = app.getApplicationContext().getFilesDir().getPath();
    const m = Process.getModuleByName(name);
    Memory.protect(ptr(m.base), m.size, 'rwx');
    // 若报 access violation：Memory.protect(ptr(m.base.add(offset)), m.size - offset, 'rwx')
    const f = new File(dir + "/" + m.name + "_" + m.base + ".so", "wb");
    f.write(ptr(m.base).readByteArray(m.size));
    f.flush(); f.close();
  });
}
```

`dump.cs`（示例样本，RVA 随版本变化）：

```csharp
// RVA: 0x4652E4  VA: 0x71CE2C12E4
private void CollectCoin(Collider2D coinCollider) { }

result = TssSdtInt__op_Implicit(a1[18]);
if (result >= 1000) {
    deviceUniqueIdentifier = UnityEngine_SystemInfo_get_deviceUniqueIdentifier();
    // 拼接 deviceUniqueIdentifier 后返回 flag
}
```

GG 内存编辑（地址 = `libil2cpp.so` 模块基址 + RVA，另一进程实例中基址为 `0x77CC60C000`，同样落在同一指令上，印证 ASLR 下「基址 + RVA」的定位方式）：

```text
修改前: 77CCA713CC  710FA01F  CMP W0, #0x3E8   ; 对应 result >= 1000
修改后: 77CCA713CC             CMP W0, #0       ; GG 以值 "~A8 CMP W0, #0" 回填
```

## 变体与关联

- **不依赖 GG 的等价手法**：用 Frida `Interceptor` 在同一 `基址+RVA` 处改立即数/NOP 分支，或把 `libil2cpp.so` 静态 patch 后重打包；Frida-Gadget 注入并重定向方法调用的完整改包流程见 [[mobile-android-unity-il2cpp-frida-gadget-infinite-revival]]。
- **直接改数值的替代路线**：若无需符号分析，可对金币数做内存搜索（首次搜索当前值 → 游戏内使数值变化后再次搜索收敛 → 批量改写/冻结）；数值有多个副本或被 `CryptInt`/`TssSdtInt` 等加密封装时不可靠，改判断指令更稳。
- **操作码格式变体**：ARM64 用 `A8: ARM (x64) 操作码`，32 位 so 用 Thumb 操作码；同一思路可改任意比较/分支指令（如 `B.LT` → `B`、`NOP`）。
- **关联卡片**：[[mobile-android-local-save-currency-smali-patch-repack]]（静态改本地存档/重打包）、[[mobile-android-ue4-aimbot-differential-hwbp-neutralize]]（Frida NOP patch 动态瘫痪逻辑）、[[mobile-android-encrypted-so-runtime-dlopen-extraction]]（加密 so 运行时提取）。
- **边界**：RVA 与指令随版本变化；GG 需 root 或虚拟空间；patch 仅内存生效、重启恢复；线上游戏使用属作弊并可能触发反作弊封禁，仅限授权测试/CTF。

## 检测与防御

- **完整性校验**：启动及运行期对 `libil2cpp.so` 可执行段做哈希/CRC 校验，或双映射比对文件与内存内容；监控代码段被改为可写（`mprotect` rwx）、指令页写入。
- **工具检测**：检测 GameGuardian 包名/悬浮窗/进程、`/proc/<pid>/maps` 中的异常映射、Frida 特征（端口、线程、字符串）；提高反调试与反注入强度。
- **行为检测**：服务端权威判定关键结果（flag/奖励/门槛），客户端只做展示；对异常解锁事件、货币与进度突变做风控。
- **加固**：so 加密、metadata 加密、控制流混淆、关键判断下沉到 native/服务端，提高定位与 patch 成本。
