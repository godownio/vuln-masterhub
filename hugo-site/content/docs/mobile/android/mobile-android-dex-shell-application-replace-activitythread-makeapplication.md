---
id: mobile-android-dex-shell-application-replace-activitythread-makeapplication
title: DEX 壳拉起原始 Application：反射替换 ActivityThread/LoadedApk 的 mApplication、mInitialApplication、className 与 mProviderMap 后 makeApplication/onCreate
type: scenario
domain: mobile
path: mobile/android
technique: dex-shell-application-field-swap-makeapplication
tags:
- android
- dex
- packer
- shell
- classloader
- reflection
- activitythread
- loadedapk
- makeapplication
- unpacking
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:40:00+08:00'
  notes: 已对照原文及图01/02/03/05核对：DexClassLoader 替换 mClassLoader 后反射拉起原始 Application 全流程与原文代码一致；04.html 为网页壳无正文；dedup 相关卡均 related 非同链；path mobile/android、domain=mobile；无赛事名；无 sources 字段。
url: /docs/mobile/android/mobile-android-dex-shell-application-replace-activitythread-makeapplication/
draft: false
kb_aliases:
- 壳 Application 拉起原始 Application
- mBoundApplication mApplication 替换
- mInitialApplication 替换
- mProviderMap mContext 替换
- DexClassLoader 原始 Application onCreate
- 第一代壳 Application 替换
- ApkProtect 原理
---

## 一句话结论

只把 `LoadedApk.mClassLoader` 换成 `DexClassLoader`，原始 dex 的 Application 仍不会被系统实例化、生命周期也不启动；第一代 DEX 壳在换完类加载器后，还要反射把 `LoadedApk.mApplication` 置空、把 `mInitialApplication` 从 `mAllApplications` 移除、把 `LoadedApk.mApplicationInfo.className` 与 `ActivityThread.mBoundApplication.appInfo.className` 都改成原始 Application 类名，再调 `LoadedApk.makeApplication(false, null)` 让系统用新加载器实例化原始 Application，并回填 `mInitialApplication`、把 `mProviderMap` 里各 ContentProvider 的 `mContext` 指向新 Application，最后手动 `onCreate()`，原始 dex 的应用流程才真正跑起来。

## 原理

- **Application 是系统按 `mApplicationInfo.className` 实例化的**：`ActivityThread.handleBindApplication → LoadedApk.makeApplication` 用 LoadedApk 持有的 `mApplicationInfo.className` 和 `mClassLoader` 加载类并 new 出 Application。只替换 `mClassLoader` 时，className 还是壳的 Application（且 `LoadedApk.mApplication` 已被壳占据），系统不会再为原始 dex 建 Application——所以业务 dex 里的 Application 的 `onCreate` 永远不执行。
- **所以壳要做一串反射替换**（按调用顺序）：
  1. `ActivityThread.mBoundApplication` 是 `AppBindData`：`.info` 是 `LoadedApk`，`.appInfo` 是 `ApplicationInfo`；
  2. `LoadedApk.mApplication = null`（清空已创建的壳 Application，`makeApplication` 看到为 null 才会重新创建）；
  3. 把 `ActivityThread.mInitialApplication`（壳 Application 引用）从 `mAllApplications` 列表 `remove` 掉（避免旧壳实例残留）；
  4. 把 `LoadedApk.mApplicationInfo.className` 与 `AppBindData.appInfo.className` 都改成原始 Application 类名（如 `com.xxx.GearApplication`）；
  5. 调 `LoadedApk.makeApplication(false, null)`——内部用新的 `DexClassLoader` 加载原始 Application 类并实例化，返回对象；再 `ActivityThread.mInitialApplication = makeApplication`；
  6. 遍历 `ActivityThread.mProviderMap`：每个 `ProviderClientRecord.mLocalProvider`（ContentProvider）的 `android.content.ContentProvider.mContext` 字段替换为新的 Application（ContentProvider 早于 Application.onCreate 初始化，其 context 还指着壳）；
  7. `makeApplication.onCreate()` 手动触发原始 Application 的 `onCreate`（正常绑定流程已经过去，系统不会替它调用）。
- **为什么能被系统接受**：`mInitialApplication` 是 ActivityThread 全局的"当前应用 Application"引用，启动 Activity、Instrumentation 取 `getApplication()` 都从它拿；替换之后所有组件生命周期都看到原始 Application，多个 context 指向同一个实例，业务逻辑与正常启动无异。
- **逆向外延**：这些反射字段名是 DEX 壳的强特征（`currentActivityThread`、`mBoundApplication`、`makeApplication`、`mInitialApplication`、`mProviderMap`），也是动态调试点；字符串常量里的原始 Application 类名还直接泄露原始 dex 包名。

## 触发条件

- 目标是第一代 DEX 加固壳：Manifest 的 `android:name` 指向壳 Application（`extends Application`），原始 dex 通过 `DexClassLoader` 加载（assets 加密 / APK 追加 / 落地等变体）。
- 壳代码除替换 `LoadedApk.mClassLoader` 外，还做了上述 `mBoundApplication`/`mInitialApplication`/`mProviderMap`/`makeApplication` 系列反射（否则就只是最简的类加载器替换壳）。
- 逆向分析/脱壳视角：测试设备可 root / 可 Frida，能在关键方法上下 hook 或 dump。

## 利用步骤（脱壳定位）

1. jadx 打开壳 Application，检索字符串 `currentActivityThread`、`mBoundApplication`、`mInitialApplication`、`mProviderMap`、`makeApplication`、`DexClassLoader`、`RefInvoke`，确认壳走的是这套 Application 替换流程；记录代码里写死的原始 Application 类名字符串（如 `com.xxx.GearApplication`），这是原始 dex 的线索。
2. 选脱壳点：hook `DexClassLoader` 构造（构造前 dex 字节流即明文）/ 替换 `mClassLoader` 的时刻 dump 原始 dex；或 hook `LoadedApk.makeApplication` / 原始 Application 的构造与 `onCreate`，在实例化原始 Application 后从它所属的 ClassLoader 取 dex；
3. 拿到的 dex 用 jadx 反编译继续分析，原始 Application 类名可用于确认 dump 是否完整；
4. 若壳对解密后 dex 有校验/加密，优先在内存中取（内存 dump 或在 `defineClass`/`loadClass` 处抓）。

## PoC

```java
// 壳 Application 内的关键反射步骤（示意，方法名依各自 RefInvoke 工具类）
Object activityThread = RefInvoke.invokeStaticMethod("android.app.ActivityThread", "currentActivityThread", new Class[]{}, new Object[]{});
String pkg = this.getPackageName();
Map<?,?> mPackages = (Map<?,?>) RefInvoke.getField(activityThread, "android.app.ActivityThread", "mPackages");
WeakReference<?> wr = (WeakReference<?>) mPackages.get(pkg);

// 1) DexClassLoader 加载原始 dex，父加载器取原 LoadedApk.mClassLoader
DexClassLoader loader = new DexClassLoader(dexPaths, app.getCacheDir().getAbsolutePath(),
        nativeLib.getAbsolutePath(),
        (ClassLoader) RefInvoke.getField(wr.get(), "android.app.LoadedApk", "mClassLoader"));
RefInvoke.setField(wr.get(), "android.app.LoadedApk", "mClassLoader", loader);

// 2) 让系统用原始 Application 类名重新 makeApplication
String appName = "com.xxx.GearApplication";
Object mBoundApplication = RefInvoke.getField(activityThread, "android.app.ActivityThread", "mBoundApplication");
Object loadedApkInfo = RefInvoke.getField(mBoundApplication, "android.app.ActivityThread$AppBindData", "info");
RefInvoke.setField(loadedApkInfo, "android.app.LoadedApk", "mApplication", null);
Object mInitApplication = RefInvoke.getField(activityThread, "android.app.ActivityThread", "mInitialApplication");
((List<?>) RefInvoke.getField(activityThread, "android.app.ActivityThread", "mAllApplications")).remove(mInitApplication);
((ApplicationInfo) RefInvoke.getField(loadedApkInfo, "android.app.LoadedApk", "mApplicationInfo")).className = appName;
((ApplicationInfo) RefInvoke.getField(mBoundApplication, "android.app.ActivityThread$AppBindData", "appInfo")).className = appName;

Application makeApplication = (Application) RefInvoke.invokeMethod(loadedApkInfo, "android.app.LoadedApk",
        "makeApplication", new Class[]{boolean.class, Instrumentation.class}, new Object[]{false, null});
RefInvoke.setField(activityThread, "android.app.ActivityThread", "mInitialApplication", makeApplication);

// 3) 各 ContentProvider 的 context 指向新 Application
Map<?,?> mProviderMap = (Map<?,?>) RefInvoke.getField(activityThread, "android.app.ActivityThread", "mProviderMap");
for (Map.Entry<?, ?> entry : mProviderMap.entrySet()) {
    Object rec = entry.getValue();
    Object localProvider = RefInvoke.getField(rec, "android.app.ActivityThread$ProviderClientRecord", "mLocalProvider");
    RefInvoke.setField(localProvider, "android.content.ContentProvider", "mContext", makeApplication);
}
// 4) 触发原始 Application.onCreate
makeApplication.onCreate();
```

## 变体与关联

- 与「第一代 DEX 加固：attachBaseContext 解密 assets dex 并反射替换 mClassLoader」是同一代壳的两个阶段：那张卡讲"解密 dex + 换 mClassLoader"，本卡讲"换完之后如何把原始 Application 拉起"；两者常在同一壳里串联出现。
- 与「第一代 DEX 落地壳变体：加密 APK 附加 classes.dex 尾部」的差异在 dex 存放形态；本卡打法对其同样适用。
- 后续更高级壳把解密/加载平移到 native、attachBaseContext 前或自定义 ClassLoader 链，本套字段替换的思路仍是第一代壳的通用收尾。

## 检测与防御

- 静态检测 DEX 壳：扫描 `mBoundApplication`、`mInitialApplication`、`mProviderMap`、`makeApplication`、`currentActivityThread` 等反射字符串与 `DexClassLoader` 组合——是壳/加固的特征；配合 Application 类名替换字符串可定位。
- 动态检测/对抗：hook/dump 上述调用即可脱壳（壳难以完全隐藏这些系统字段交互，除非改用 native 层或 ART 内部 hook）；壳侧可在这些反射点做完整性校验与反调试。
- 加固建议：只换 mClassLoader 的壳不完整（原始 Application 不执行）；需要完整实现上述替换，但仍属第一代壳，静态可识别、内存可 dump。
