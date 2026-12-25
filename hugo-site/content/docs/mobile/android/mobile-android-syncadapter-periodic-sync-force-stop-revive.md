---
id: mobile-android-syncadapter-periodic-sync-force-stop-revive
title: Android SyncAdapter 拉活：exported SyncService 绑定 android.content.SyncAdapter + ContentResolver.addPeriodicSync，C2 下发 sync 间隔（如 180s）让被强停的应用 3 分钟内重启
type: scenario
domain: mobile
path: mobile/android
technique: android-syncadapter-periodic-sync-revive-after-force-stop
tags:
- android
- malware
- persistence
- syncadapter
- addperiodicsync
- force-stop
- revive
- boot-completed
- adware
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:54:02+08:00'
  notes: 已对照原文 content.md 核对：Manifest 中 exported SyncService + android.content.SyncAdapter intent-filter + @xml/manager_syncadapter、ContentResolver.addPeriodicSync 代码、C2 下发 sync 字段(如 180 秒)更新周期、强停后约 3 分钟自行恢复、BOOT_COMPLETED 自启，均与原文一致；原文只在自身测试环境确认强停恢复，未给 Android 版本，confidence=medium 合理；无版本信息未设；dedup 0 related new。
url: /docs/mobile/android/mobile-android-syncadapter-periodic-sync-force-stop-revive/
draft: false
kb_aliases:
- SyncAdapter 保活
- addPeriodicSync 拉活
- 强停后 3 分钟自启
- sync:180 参数
- SyncService exported
- manager_syncadapter 周期同步
- ContentResolver 周期同步 恶意
---

## 一句话结论

恶意应用在 `AndroidManifest.xml` 里声明一个 `exported="true"` 的 `SyncService`，挂 `android.content.SyncAdapter` 的 intent-filter 和 `@xml/manager_syncadapter` 元数据，启动后用 `ContentResolver.addPeriodicSync(account, authority, extras, frequency)` 注册周期同步，间隔由 C2 的 `sync` 字段下发（原文测试值 180 秒）——用户从系统设置强制停止应用后，约 3 分钟仍会被 SyncManager 的周期同步唤醒恢复运行；配合 `BOOT_COMPLETED` 广播覆盖重启场景。

## 原理

- **SyncAdapter 由系统调度**：Android 的 SyncManager 按账号+authority 管理同步任务；应用只要声明了带 `android.content.SyncAdapter` intent-filter 的 Service（并提供 syncadapter 描述 XML 的 meta-data），并调用 `ContentResolver.addPeriodicSync(...)` 注册周期同步，系统就按 `frequency` 秒周期拉起同步，应用进程会被随之唤醒。
- **原文 Manifest 片段**：
  ```xml
  <service android:exported="true" android:name="com.octopus.managersdk.sync_adapter.SyncService">
    <intent-filter>
      <action android:name="android.content.SyncAdapter" />
    </intent-filter>
    <meta-data android:name="android.content.SyncAdapter" android:resource="@xml/manager_syncadapter" />
  </service>
  ```
- **注册周期同步**：
  ```java
  long v4 = SyncUtils.prefs.getSyncPeriodicFrequency();
  Log.d("SyncUtils", "init frequency: " + String.valueOf(v4));
  v2_1.putBoolean("syncIdentifier:" + SyncUtils.mAccountName, true);
  ContentResolver.addPeriodicSync(v1_2, SyncUtils.mContentAuthority, v2_1, v4);
  ```
- **间隔由 C2 控制**：登录响应里若带 `sync` 字段（原文示例 `"sync":180`），应用把它写入 preferences 并更新周期：
  ```java
  if (v11_1.has("sync")) {
      v0_1 = v11_1.optLong("sync");
      if (this.preferences.getSyncPeriodicFrequency() != v0_1) {
          this.preferences.setSyncPeriodFrequency(v0_1);
          Utils.updateSyncFrequency(this.context, v0_1);
      }
  }
  ```
- **效果**：原文测试——用户强制停止后约 3 分钟应用自行恢复运行；`BOOT_COMPLETED` 广播则负责设备重启后的自启。应用同时按 C2 指定周期（每 10 分钟）刷新 sdk 模块。
- **为什么能“抗强停”**：强停通常只杀进程/禁止部分广播，但已注册的周期同步由系统服务托管，到点仍会调度 SyncService 拉起进程（该行为依赖 Android 版本/厂商对 force-stop 与 SyncManager 的处理，原文为其测试环境结果）。

## 触发条件

- 应用安装并至少启动一次完成 addPeriodicSync 注册；或经 BOOT_COMPLETED 自启。
- 设备上存在可用账号与同步框架（Android 系统默认具备）。
- `SyncService` 正确声明 `android.content.SyncAdapter` action 与 `@xml/manager_syncadapter` 元数据。
- C2 可达并能下发 `sync` 时长（原文 180 秒）；Android 版本/ROM 未阻止被强停应用的周期同步唤醒。

## 利用步骤

1. 在 Manifest 声明 `exported="true"` 的 SyncService，intent-filter 加 `android.content.SyncAdapter`，meta-data 指向 syncadapter 描述 XML。
2. 首次启动时构造账号对象（`SyncUtils.mAccountName`、`SyncUtils.mContentAuthority`），读取/初始化周期并 `ContentResolver.addPeriodicSync(account, authority, extras, frequency)`。
3. 每次拉取 C2 配置时读取 `sync` 字段，经 `updateSyncFrequency(context, value)` 更新周期（如 180 秒）。
4. 效果验证：从系统设置强制停止应用，等待 >= 3 分钟后检查进程/服务是否被 SyncManager 拉起（原文观测为自动恢复）。
5. 与其他入口配合：BOOT_COMPLETED 接收器负责重启后启动；周期同步负责运行期反复拉活。

## PoC

```xml
<service android:exported="true" android:name="com.octopus.managersdk.sync_adapter.SyncService">
  <intent-filter>
    <action android:name="android.content.SyncAdapter" />
  </intent-filter>
  <meta-data android:name="android.content.SyncAdapter" android:resource="@xml/manager_syncadapter" />
</service>
```

```java
long v4 = SyncUtils.prefs.getSyncPeriodicFrequency();
Log.d("SyncUtils", "init frequency: " + String.valueOf(v4));
v2_1.putBoolean("syncIdentifier:" + SyncUtils.mAccountName, true);
ContentResolver.addPeriodicSync(v1_2, SyncUtils.mContentAuthority, v2_1, v4);
```

```java
if (v11_1.has("sync")) {
    v0_1 = v11_1.optLong("sync");   // 例如 180 秒
    if (this.preferences.getSyncPeriodicFrequency() != v0_1) {
        this.preferences.setSyncPeriodFrequency(v0_1);
        Utils.updateSyncFrequency(this.context, v0_1);
    }
}
```

## 变体与关联

- 同篇 C2 模块化下发见 [[mobile-android-c2-sdk-module-dexclassloader-reflection-invoke]]；广告欺诈见 [[mobile-android-clickfraud-fake-ios-ua-zero-size-window-ad-click]]。
- 其他 Android 持久化/自启手法可互参：[[mobile-android-bandwidth-monetizer-sdk-residential-proxy]]、[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]（BOOT_COMPLETED + 设备管理器抗卸载）、[[mobile-android-device-admin-lockscreen-overlay-call-unlock]]（priority 最高的 BOOT_COMPLETED 接收器）。
- 边界：不同 Android 版本/厂商 ROM 对 force-stop 后周期同步的调度差异较大（Doze、省电策略、同步账号开关都会影响），原文只在自身测试环境确认 3 分钟恢复；`addPeriodicSync` 需要已存在的账号与 authority，注册失败则无拉活效果。

## 检测与防御

- 静态：查 Manifest 中 `android.content.SyncAdapter` intent-filter 的 Service（尤其 `exported="true"`）、`@xml/manager_syncadapter`、`ContentResolver.addPeriodicSync`、`SyncUtils` 等特征；关注包名 `com.octopus.managersdk.sync_adapter.SyncService`。
- 动态/设备侧：`adb shell dumpsys sync` / `dumpsys content` 查看异常周期同步（短间隔 180 秒、未知 authority/account）；强制停止后进程复活的监控日志。
- 防御：MDM 禁用不必要账号同步/后台 runner；Android 后台限制与省电策略；卸载可疑应用；阻断 IOC 域名（`sdk.mobbt.com`、`act.mobbt.com`、`ads.mobbt.com`）。
