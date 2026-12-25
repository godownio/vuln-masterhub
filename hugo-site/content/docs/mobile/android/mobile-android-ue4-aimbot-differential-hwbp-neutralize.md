---
id: mobile-android-ue4-aimbot-differential-hwbp-neutralize
title: UE4 自瞄/弹道外挂动态定位与瘫痪：差分坐标枚举锁定自瞄目标 + 硬件断点回溯 FRotator 写入点 + Frida NOP patch 与 MuzzleRotation 覆写
type: scenario
domain: mobile
path: mobile/android
technique: ue4-aimbot-differential-coordinate-hwbp-frida-neutralize
tags:
- android
- ue4
- frida
- stackplz
- hardware-breakpoint
- aimbot
- game-hacking
- reverse-engineering
- neutralization
- projectile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:43:44+08:00'
  notes: '已对照原文与图18/19/20/21核对：差分坐标枚举 EditorCube8、PlayerController+0x288 ControlRotation FRotator、stackplz --brk <addr>:w --brk-len 4 --stack、回溯 #00 0x8b387c0 写 FRotator/#01 0x670f3f8 射击交互、NOP 字节 1F 20 03 D5、ChangeCorner 弹道随机化(-30°~30°)、sub_8D2ED80 生成子弹（第3/4参数位置与朝向）、hook 0x670F6B8 时 x2/x3、x3 覆写为相机 Rotation 均与原文一致；ESP 未打通部分按原文自述不写入，处理正确。无 sources/URL，路径 mobile/android 合法。confidence medium 恰当：NOP patch 与 MuzzleRotation 覆写仅有脚本与思路，原文未见修复后效果验证；另 0x670f3f8 为回溯返回地址，按此地址 NOP 的精确命中依赖实际指令布局，属未验证点。dedup 无同链。'
url: /docs/mobile/android/mobile-android-ue4-aimbot-differential-hwbp-neutralize/
draft: false
kb_aliases:
- 自瞄定位
- 硬件断点回溯
- stackplz 断点
- 差分坐标枚举
- FRotator 写入
- MuzzleRotation 覆写
- 外挂功能瘫痪
---

## 一句话结论

当 UE4 手游外挂只暴露「准星锁箱子、弹道被改写」等行为时：先对所有候选 Actor 做差分坐标枚举（移动目标物体后坐标随之变化的那个即自瞄目标），再对玩家视角 FRotator（PlayerController+0x288）下硬件写断点并用 stackplz 打印调用栈，回溯到写视角与生成子弹的函数，最后用 Frida 把自瞄写坐标的调用 NOP 掉、在 spawn 调用处把 MuzzleRotation 覆写成相机 Rotation，即可在不改包的前提下瘫痪自瞄与弹道篡改。

## 原理

- **自瞄本质是写视角**：每帧把 `ControlRotation`（FRotator，Pitch/Yaw/Roll 各 4 字节）改写成指向目标的方向。对 `PlayerController+0x288` 的 12 字节 FRotator 下硬件写断点（`--brk <addr>:w --brk-len 4`），命中时由 stackplz 打印 libUE4.so 内调用栈，栈中紧邻写入的帧即自瞄计算路径：本例外挂的 `0x670f3f8` 是射击交互处理函数，其调用的 `0x8b387c0` 完成对 FRotator 的坐标写回；把该处调用 patch 成 ARM64 NOP（字节 `1F 20 03 D5`）后外挂仍计算但不写视角，自瞄失效。
- **差分坐标枚举找目标**：外挂锁定的对象属于某一类 Actor（本例 14 个 `EditorCube`）。dump 每个候选的 `RootComponent+0x11C`（FVector）坐标两次，期间移动目标物体/角色，两次间坐标发生预期变化的唯一对象就是自瞄目标（EditorCube8），据此可继续追它的对象引用。
- **弹道由 spawn 参数决定**：UE4 射击经 `World->SpawnActor(ProjectileClass, MuzzleLocation, MuzzleRotation)`，发射方向取 `MuzzleRotation.Vector()`。对 spawn 包装函数（本例 `sub_8D2ED80`，调用点 0x670F6B8）hook，第三、四参数（ARM64 x2/x3）正是 Location/Rotation；把 x3 覆写为相机 `ControlRotation` 即强制子弹沿准星发射，抵消外挂的弹道改写；再 patch 掉弹道随机化函数（ChangeCorner，±30°）调用（0x670F644）去除散布操纵。
- **硬件断点优于盲搜**：stackplz 基于 perf 对指定地址下写断点，无需预先知道自瞄函数地址，命中即给回溯，适合「先有数据地址、再找代码」的逆序定位。

## 触发条件

- 能 attach 目标进程（root 设备/模拟器 + frida-server 与 stackplz）。
- 已通过 SDK dump / Actor 列表获得候选对象命名与关键偏移（阈值随 UE4 版本变化）：PlayerController+0x288（ControlRotation）、Actor+0x130（RootComponent）→+0x11C（Location）。
- 外挂行为可观测且可复现（准星锁定固定物体、弹道偏离准星）。

## 利用步骤

1. 枚举候选 Actor（`EditorCube*`），dump `RootComponent+0x11C` 的 FVector 坐标；移动目标物体后再 dump，比对两次输出锁定唯一变化对象（EditorCube8）为自瞄目标。
2. `PlayerController+0x288` 读出 Pitch/Yaw/Roll 与 ControlRotation 地址；stackplz 对该地址下写断点：`./stackplz --brk <addr>:w --brk-len 4 --stack -o pitch.log`。
3. 读 backtrace：命中帧里 `0x8b387c0` 向 FRotator 写坐标，`0x670f3f8` 为其上层射击交互函数（调用点）。
4. Frida patch 关闭自瞄：将 `0x670f3f8`（以及子弹随机化调用 `0x670F644`）覆写为 NOP。
5. 修正弹道：hook spawn 调用点 `0x670F6B8`，在 onEnter 中读 `this.context.x2/x3`，把 x3（MuzzleRotation）三轴覆写为相机 ControlRotation。
6. 验证：准星不再锁定箱子；开枪弹道沿准星直线。

## PoC

```javascript
function patch_addr(Addr){
    Memory.protect(Addr, 4, 'rwx');
    Memory.patchCode(Addr, 4, function (code) {
        code.writeByteArray([0x1F, 0x20, 0x03, 0xD5]); // ARM64 NOP
    });
}
function changeVector(addr, x, y, z) {
    Memory.writeFloat(addr, x); Memory.writeFloat(addr.add(4), y); Memory.writeFloat(addr.add(8), z);
}

function my_hack(){
    // ... 前置：getlibue4()/getActorsAddr() 定位角色与 PlayerController ...
    patch_addr(base.add(0x670f3f8));   // 去自瞄视角写回
    patch_addr(base.add(0x670F644));   // 去弹道随机化调用
    Interceptor.attach(base.add(0x670F6B8), {
        onEnter: function(args) {
            var cr = ControlRotation;    // PlayerController+0x288
            var pitch = cr.add(0x0).readFloat(), yaw = cr.add(0x4).readFloat(), roll = cr.add(0x8).readFloat();
            changeVector(this.context.x3, pitch, yaw, roll); // x3 = MuzzleRotation
        }
    });
}
```

```text
# stackplz 硬件写断点回溯（节选）
./stackplz --brk 0x758eb0f5c8:w --brk-len 4 --stack -o pitch.log
  #00 pc 0x8b387c0  libUE4.so   <- FRotator 写入
  #01 pc 0x670f3f8  libUE4.so   <- 射击交互处理函数（patch 点）
```

## 变体与关联

- **软件 hook 变体**：直接 `Interceptor.replace` 写坐标函数使其返回 0（文中注释掉的替代方案）。
- **定位变体**：Frida Stalker 或 perf 追踪多个候选写地址；也可以从 spawn 函数向上回溯找调用者。
- [[mobile-android-ue4-sdk-dump-vtable-locate-cheat]]：前置的 SDK/Actor dump 与虚表偏移定位。
- [[code-analysis-reverse-windows-opengl-view-matrix-camera-move]]：Windows 端改视角矩阵的同类思路；[[code-analysis-reverse-windows-absolute-jump-inline-hook-detour]]：inline hook/NOP patch 对照。
- 文中 ESP 部分（改材质 bDisableDepthTest / 渲染顺序）未打通（改值后透视仍在），不在本卡范围内。

## 检测与防御

- **反作弊监控**：对 ControlRotation、MuzzleRotation 等关键字段设内存保护/硬件断点蜜罐，捕获非常规 so 的写入；检测 Frida/stackplz/perf 附加特征。
- **一致性校验**：服务端校验射击方向、命中位置与视角是否一致；视角突变但无合法输入事件的射击可判定异常。
- **完整性**：进程模块列表比对官方 so 哈希（配合 DT_NEEDED 注入检测）。
- **版本对抗**：偏移随版本变化，可提高外挂维护成本；检测思路（数据地址→硬件断点→回溯→patch/覆写）不依赖具体偏移。
