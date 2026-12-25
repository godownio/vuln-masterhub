---
id: mobile-android-backdoor-real-user-gate-call-duration-install-time-days
title: Android 后门激活门控：通话记录累计时长与已安装应用 firstInstallTime 去重天数分别同 C2 下发阈值比较，任一达标才置位 pf_ky_ulk_tms 激活后门
type: scenario
domain: mobile
path: mobile/android
technique: android-backdoor-real-user-gate-call-duration-firstinstalltime
tags:
- android
- malware
- anti-sandbox
- anti-analysis
- sandbox-evasion
- call-log
- package-manager
- gating
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T10:53:37+08:00'
  notes: 已对照原文核对：_getcallduration 累计时长 < _calltimethreshold*60 判定、firstInstallTime 经 this.c() 去重后 size() < _threshold 判定、v0_1==0 时置 pf_ky_ulk_tms=true 并打 reached call time,active! 与原文代码片段一致；原文文字称'总天数'与代码 size() 的差异已注明；原文未给阈值数值与 this.c() 实现，卡内已说明。未实际复现。
url: /docs/mobile/android/mobile-android-backdoor-real-user-gate-call-duration-install-time-days/
draft: false
kb_aliases:
- 通话时长门控激活后门
- firstInstallTime 安装日期阈值
- reached call time,active!
- pf_ky_ulk_tms
- Android 真实用户检测
- calltimethreshold
---

## 一句话结论

预装在低价 Android 手机里的木马后门在启用前先用两个“真实用户”判据做门控（文章原文：以下检查之一通过即激活）：① 把 CallLog 里所有通话时长求和，与 C2 下发的阈值（`_calltimethreshold * 60`）比较；② 遍历包管理器里所有已安装应用的 `firstInstallTime`，经 `this.c()` 转换后去重计数，与 C2 下发的阈值 `_threshold` 比较。任一判据达标（代码中 `v0_1 == 0`）才把 SharedPreferences 的 `pf_ky_ulk_tms` 置 true 并打印 `reached call time,active!` 激活后门；新机/测试设备/沙箱因通话记录为空、安装日期集中而通不过。

## 原理

- **目的**：文章明确说这是为了“确保设备由真实用户（而不是测试设备或沙箱）使用”——真实用户的手机有长期累积的通话记录和横跨多天的应用安装历史，而新刷的沙箱/模拟器镜像这两项都贫乏。
- **判据 1：通话记录累计时长**
  - `totalcallduration = a._getcallduration(this.a);` 累加通话记录中的所有呼叫持续时间；
  - `v0_1 = _totalcallduration < this._calltimethreshold * (((long)com.android.support.a._60)) ? 1 : 0;`（`com.android.support.a._60` 是常量 60，阈值 = `_calltimethreshold × 60`）；
  - `if (v0_1 == 0)`（即总时长 ≥ 阈值）→ `_logger.b("reached call time,active!"); f._edit_shared_pref(this.a, "pf_ky_ulk_tms", true); return;`。
- **判据 2：应用安装日期多样性**
  - `while(v5.hasNext()) { v6 = this.c(v5.next().firstInstallTime); if (v4_1.contains(Long.valueOf(v6))) continue; v4_1.add(Long.valueOf(v6)); }` —— 遍历包管理器给出的各应用 `firstInstallTime`，经 `this.c()` 转换后放入集合去重；
  - `v0_1 = (((long)v4_1.size())) < this._threshold ? 1 : 0;` —— 去重后的安装日期条数不足阈值则不通过；
  - `if (v0_1 == 0)`（条数 ≥ 阈值）→ 同样记 `reached call time,active!`、`pf_ky_ulk_tms = true` 并返回。
  - 注：文章文字写“计算应用程序已安装的总天数”，给出的代码实际比较的是 `firstInstallTime` 去重集合的 `size()`。
- **阈值来自 C2**：文章称判据比较的数值是从 C2 服务器收到的可配置值（判据 1 的 `_calltimethreshold`、判据 2 的 `_threshold`），运营者可调整门槛。
- **激活标志**：通过后写入 SharedPreferences `pf_ky_ulk_tms = true`，后续逻辑据此认定“真实用户”放行后门功能；文章中的旧固件样本把该逻辑放在伪装成 `com.android.support` 的模块里。
- **为什么是“或”**：文章说“只会在以下检查之一通过时启动后门功能”，代码两段都是“`v0_1 == 0` 即激活”，任一满足即可。

## 触发条件

- 木马运行在 Android 设备上，能读取通话记录（READ_CALL_LOG）并枚举已安装应用（PackageManager）；文章样本 SoundRecorder 位于 `/system/priv-app`，以系统权限运行。
- C2 已下发阈值（`_calltimethreshold`、`_threshold`）。
- 判据 1 或判据 2 任一达标即激活（OR）。

## 利用步骤

1. 累加 CallLog 通话时长：`_getcallduration(ctx)`。
2. 比较 `totalcallduration < _calltimethreshold * 60`；不满足（≥ 阈值）→ 置 `pf_ky_ulk_tms=true` 激活。
3. 否则枚举已安装应用的 `firstInstallTime`，经 `this.c()` 转换去重后计数，比较 `size < _threshold`；不满足（≥ 阈值）→ 同样激活。
4. 激活后后续代码读取 `pf_ky_ulk_tms` 决定是否走真实用户路径。

## PoC

```java
// 按原文反编译片段整理（伪代码）
long totalcallduration = a._getcallduration(ctx);
_logger.b("call Tms = " + totalcallduration);
int v0_1 = totalcallduration < this._calltimethreshold * 60L ? 1 : 0; // com.android.support.a._60 = 60
if (v0_1 == 0) {                                  // 累计通话时长 >= 阈值
    _logger.b("reached call time,active!");
    f._edit_shared_pref(ctx, "pf_ky_ulk_tms", true);
    return;
}

// 判据 2：firstInstallTime 转换后去重计数
HashSet<Long> v4_1 = new HashSet<>();
while (v5.hasNext()) {
    long v6 = this.c(v5.next().firstInstallTime);
    if (v4_1.contains(Long.valueOf(v6))) continue;
    v4_1.add(Long.valueOf(v6));
}
v0_1 = ((long) v4_1.size()) < this._threshold ? 1 : 0;
if (v0_1 == 0) {                                  // 安装日期种类数 >= 阈值
    _logger.b("reached call time,active!");
    f._edit_shared_pref(ctx, "pf_ky_ulk_tms", true);
    return;
}
```

说明：`this.c()` 的转换细节（通常是把毫秒时间戳折算为“天”）与两个阈值的具体数值原文未给出。

## 变体与关联

- 关联：`[[code-analysis-reverse-anti-debug-installed-app-presence-gate]]`（Windows 侧同类“用受害者画像当沙箱判据”的思路：检查某软件是否安装）。
- 关联：`[[mobile-android-frida-hook-isrooted-issimulator-bypass]]`、`[[mobile-android-anti-detection-root-emulator-proxy]]`（Android 反模拟器/反 Root 检测与绕过；本卡是“使用历史”画像判据，不依赖模拟器痕迹）。
- 变体：同类真实用户判据还可换成电池/传感器历史、使用统计、照片数量、SIM/运营商历史等；阈值由 C2 下发便于按目标群体调整。
- 边界：真实用户若通话很少、装应用极少（新机、老人机）也会被误判不激活；分析方可在镜像里预置通话记录与多样化安装时间或 hook 判据返回。

## 检测与防御

- 检测：样本读取 `content://call_log/calls` 并累加 duration、枚举 PackageManager 读取 `firstInstallTime`、写入 SharedPreferences `pf_ky_ulk_tms`；日志/字符串 `call Tms =`、`reached call time,active!`、`_calltimethreshold` 可作静态特征；`com.android.support` 包名下出现读通话记录/枚举包的行为也可疑。
- 防御：沙箱/分析环境预置通话记录与多日期安装历史（或 hook 返回值）以进入恶意分支；权限最小化（READ_CALL_LOG 仅通话类应用需要）；监控“读通话记录 + 枚举安装包 + 写激活标志”的组合行为。
