---
id: mobile-android-ue4-sdk-dump-vtable-locate-cheat
title: UE4 手游外挂静态定位：ue4dumper dump SDK/Actor，字符串锚点定 GWorld/GUObject，虚表偏移比对锁定作弊 Actor 与作弊偏移
type: scenario
domain: mobile
path: mobile/android
technique: ue4-android-dump-sdk-vtable-cheat-locate
tags:
- android
- ue4
- frida
- reverse-engineering
- game-hacking
- sdk-dump
- vtable
- gworld
- persistentlevel
- cheat-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:43:42+08:00'
  notes: 已对照原文与图08/09/10/11/12/13/14/15/16/17核对：GWorld=*(libUE4_base+0xAFAC398)、PersistentLevel=*(GWorld+0x30)、Actors=*(PersistentLevel+0x98)、数量 +0xA0、CurrActor=*(Actors+8*idx)、*obj-KeyArray[19]==0xA63BE28 命中 FirstPersonCharacter_C、SDK 字段 RecoilAccumulationRate 0x538、CharacterMovementComponent 0x288、MaxAcceleration 0x1A0、MaxWalkSpeed 0x18C、作弊写 0x4E6E6B28(=float 1e9) 均与截图一致；字符串解密模板 data[i+0x1A]^data[i%0x1A] 复算得 "libUE4.so"。无 sources/URL，路径 mobile/android 合法，affected_versions 与版本绑定为比赛包无需。dedup 无同链。未验证点：ue4dumper 命令含原文笔误（“-- package”空格）卡片已按正常写法归一。
url: /docs/mobile/android/mobile-android-ue4-sdk-dump-vtable-locate-cheat/
draft: false
kb_aliases:
- UE4 外挂分析
- ue4dumper 三件套
- GWorld 偏移定位
- 虚表偏移比对
- PersistentLevel 遍历 Actors
- UE4 SDK dump
---

## 一句话结论

分析 UE4 手游外挂 so 时，先用 frida-ue4dumper 取得 GName 偏移并 dump 出 SDK 与 Actor 列表（GWorld/GUObject 偏移可用内存锚点字符串定位），再把外挂里的指针链逐段对上：`GWorld = *(base+0xAFAC398)` → `PersistentLevel = *(GWorld+0x30)` → `Actors = *(PersistentLevel+0x98)`/数量 `+0xA0`，遍历后以「actor 首地址的 vtable 指针减 libUE4 基址」与已知偏移（如 FirstPersonCharacter_C 的 0xA63BE28）比对即可锁定作弊目标 Actor，SDK 再给出被篡改字段的偏移（后坐力系数 0x538、MaxAcceleration 0x1A0）。

## 原理

- **UE4 对象全局可达**：运行时 `GWorld`（UWorld*）→ `PersistentLevel`（ULevel*，UWorld+0x30）→ `Actors` 数组（ULevel+0x98）与数量（ULevel+0xA0）。遍历数组得到每个 UObject 指针。
- **虚表即类标识**：UE4 UObject 首 8 字节为 vtable 指针。同一版本 `libUE4.so` 内每个 UClass 的 vtable 地址相对基址固定，`*(actor) - libUE4_base` 等于已知常量即可判定对象类型，无需解析名字。本例外挂用 `0xA63BE28` 命中 `FirstPersonCharacter_C`（玩家角色）。
- **偏移从哪来**：frida-ue4dumper 先给出 GName（本机 0xADF07C0）；GWorld/GUObject 可用内存锚点字符串定位——`SeamlessTravel FlushLevelStreaming` 定位到世界管理相关代码，`Max UObject count is invalid. It must be a number that is greater than 0.` 定位 GUObjectArray。随后 `ue4dumper64 --sdku` 导出 SDK（每个类的字段偏移），`--actors` 导出实例列表，`--ptrdec --newue+` 适配新版本 UE。
- **字符串解密模板**：外挂字符串解密函数固定为「前 n 字节密钥 + 其后密文，按 `plain[i] = cipher[i+n] ^ key[i % n]`」，长度常量写在 `if` 比较里；按此模板（或特征匹配 `^`、`%`、`if == n`）批量解密，可还原外挂用的 `/proc/self/maps`、`libUE4.so`、`-`、`r` 等字符串，印证它在做同样的基址与结构解析。
- **作弊字段写入**：外挂在 init_array 起的线程里按 SDK 偏移写内存——`RecoilAccumulationRate`（MyProjectCharacter+0x538，枪口抖动系数）写 0、`CharacterMovementComponent`（+0x288）→ `MaxAcceleration`（+0x1A0）与 `MaxWalkSpeed`（+0x18C）写 float 1e9（0x4E6E6B28）实现加速/无后坐。

## 触发条件

- 拿到待分析的外挂 so（脱壳后）与目标游戏同版本的 `libUE4.so`（或已 dump 并修复的副本）。
- 能运行 frida-server（root 设备/模拟器）执行 ue4dumper，或已具备同版本 SDK 与 Actor 列表。
- 目标为 UE4 引擎游戏；结构偏移与引擎版本强绑定，跨版本需重新 dump。

## 利用步骤

1. frida-ue4dumper 取 `base`、`GName` 偏移；按锚点字符串定位 `GWorld`/`GUObject` 偏移（本例 0xAFAC398 / 0xAE34A98）。
2. dump 三件套：`ue4dumper64 --package <pkg> --ptrdec --sdku --gname ... --guobj ... --newue+` 得 SDK；`--actors --gworld ...` 得 Actor 列表；PADumper dump 并修复 `libUE4.so` 供 IDA 使用。
3. IDA 打开外挂 so：`.init_array` → 构造函数 → `pthread_create` 的线程函数即主逻辑（先用 D810 等去 CFF 混淆）。
4. 按模板解密字符串，确认外挂解析 `/proc/self/maps`、寻找 `libUE4.so` 基址。
5. 对照反编译：`GWorld = *(libUE4_base + 0xAFAC398)`；`PersistentLevel = *(GWorld + 0x30)`；`Actors = *(PersistentLevel + 0x98)`，`count = *(PersistentLevel + 0xA0)`；循环 `CurrActor = *(Actors + 8*idx)`。
6. 虚表比对：`*(QWORD*)CurrActor - libUE4_base == 0xA63BE28` 命中目标 Actor；随后按 SDK 偏移定位 `0x538`（RecoilAccumulationRate）、`0x288`→`0x1A0`（MaxAcceleration）等作弊写入点。

## PoC

```javascript
// 虚表偏移比对锁定作弊目标 Actor（文中 my_hack 节选）
function my_hack(){
    getlibue4();
    var actorsAddr = getActorsAddr();
    var base = Module.getBaseAddress("libUE4.so");
    for (var key in actorsAddr) {
        if (actorsAddr[key].readPointer() - base == 0xA63BE28) {
            console.log("[+] Successful Get target Actor : ", key); // FirstPersonCharacter_C
            var player_addr = actorsAddr[key];
            var RecoilAccumulationRate = player_addr.add(0x538);
            var CharacterMovementComponent = player_addr.add(0x288).readPointer();
            var MaxAcceleration = CharacterMovementComponent.add(0x1A0);
            // 外挂原逻辑：MaxAcceleration 写 1e9、RecoilAccumulationRate 写 0
        }
    }
}
```

```python
# 字符串解密模板：前 0x1A 字节为密钥、其后为密文，长度 9
data = [0xA5, 0x05, 0x5E, /* ... */ 0x42]
for i in range(0x9):
    print(chr(data[i + 0x1A] ^ data[i % 0x1A]), end='')   # -> "libUE4.so"
```

## 变体与关联

- 同一套 SDK/偏移信息对攻击方同样可用：自瞄、透视、改移速/后坐力都依赖这些结构（本卡是分析/防守向）。
- [[mobile-android-ue4-aimbot-differential-hwbp-neutralize]]：同一外挂的动态阶段——差分坐标锁定自瞄目标、硬件断点回溯并瘫痪自瞄/弹道。
- [[code-analysis-reverse-linux-elf-dt-needed-dependency-autoload]]：该外挂 so 的装载方式（DT_NEEDED 依赖注入）。
- [[mobile-android-unity-il2cpp-frida-gadget-infinite-revival]]：另一引擎（Unity IL2CPP）的改包免死思路。
- [[code-analysis-reverse-windows-game-health-pointer-chain]] 等 Windows 游戏指针链定位卡：多级指针找字段的思路可对照。

## 检测与防御

- **反作弊运行时**：扫描进程内非官方 so；监测对 GWorld/PersistentLevel/Actors 关键结构的异常读取频率与对角色属性字段的写入；检测 Frida/ue4dumper/PADumper 特征。
- **完整性**：校验 libUE4.so 依赖列表与哈希（防 DT_NEEDED 注入并置的外挂 so）。
- **服务端权威**：对移速、后坐力、命中结果做服务端校验，内存改写产生的不一致可被识别。
- **版本对抗**：定期更换/随机化关键结构偏移会增加外挂维护成本，但不能替代上述检测。
