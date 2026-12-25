---
id: mobile-android-xposed-multidex-application-attach-classloader
title: Xposed hook MultiDex 分包类报类找不到：hook android.app.Application.attach(Context)，afterHookedMethod 里用 context.getClassLoader() 取已注入分包 dex 的 ClassLoader 再注册 hook
type: scenario
domain: mobile
path: mobile/android
technique: xposed-multidex-application-attach-classloader
tags:
- android
- xposed
- hook
- multidex
- classloader
- attachbasecontext
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1543
  verified_at: '2026-12-22T17:09:31+08:00'
  notes: 已对照原文与6张截图核对：MultiDex加载时序图、Application.attach内部先调attachBaseContext的源码、afterHookedMethod取context.getClassLoader()并loadClass/hookAllMethods的示例均与原文截图一致；PoC包名/类名为占位、未本机执行；与tools-frida-application-attach-classloader-hardened-app-hook同hook点但框架(Xposed/Frida)、触发场景(MultiDex分包/加固壳替换ClassLoader)与流程不同，dedup边界成立，保留。
url: /docs/mobile/android/mobile-android-xposed-multidex-application-attach-classloader/
draft: false
kb_aliases:
- Xposed hook 分包类
- MultiDex hook 类找不到
- Application.attach hook
- attachBaseContext 时机
- hook 分包 dex
- Xposed 完整 ClassLoader
---

## 一句话结论

Xposed 模块在 `handleLoadPackage()` 里直接 hook MultiDex 分包（`classes2.dex` 等）中的类会报「类无法找到」——此时 `handleLoadPackage` 执行太早，ClassLoader 里只有主 dex；改为 hook 框架方法 `android.app.Application.attach(Context)`，在其 `afterHookedMethod` 中（`attach` 内部已调用 `attachBaseContext`，`MultiDex.install` 已把分包注入 ClassLoader）用 `context.getClassLoader()` 拿到完整 ClassLoader，再 `loadClass` 目标类并注册真正的 hook；同一原因也适用于在 `attachBaseContext` 里加载真实 dex 的加固壳。

## 原理

- **MultiDex 的加载时序**：`MultiDexApplication.attachBaseContext()`（或 `onCreate()`）→ `MultiDex.install(this)` → `installSecondaryDexes()` → `V19/V14/V4.install()` → `expandFieldArray()` → `makeDexElements()` → `DexPathList.makeDexElements()` → `loadDexFile()`。即先检测系统是否支持 multidex、从 APK 解压出分包，再通过反射把分包 dex 注入当前 ClassLoader；分包比主包晚很多才加载。
- **为什么 handleLoadPackage 里找不到类**：Xposed 为了让模块及时载入执行，会尽早调用 `handleLoadPackage()`；此时 `loadPackageParam.classLoader` 里只有默认主 dex 的类，分包 dex 尚未注入，`findClass`/`findAndHookMethod` 目标类必然报找不到。
- **为什么选 Application.attach**：要拿到完整 Context，hook 点必须放在 MultiDex 加载完成之后。可选时机有 `MultiDex.install()` 之后、`MultiDexApplication.attachBaseContext()` 之后；但 `attachBaseContext` 有概率被应用重写（不稳定），而 `Application.attach(Context)` 是框架方法，内部先调用 `attachBaseContext(context)` 再取 `mPackageInfo`（原文给出的框架源码：`/* package */ final void attach(Context context) { attachBaseContext(context); mLoadedApk = ContextImpl.getImpl(context).mPackageInfo; }`），hook 它并在 `afterHookedMethod` 里取 `context.getClassLoader()` 即可稳定拿到已注入分包 dex 的 ClassLoader。
- **加固壳同理**：原文指出加壳后 App 无法正常 hook 也可能出于同一原因（壳在 `attachBaseContext` 中加载真实 dex/替换 ClassLoader）；原文截图中的某加固壳 Application 类同样重写了 `attachBaseContext`（其中做 so 拷贝等初始化），说明直接 hook 被重写的 `attachBaseContext` 的 after 时机也可行。前提是能脱壳看到代码且壳未做 hook 对抗，有对抗时脱壳后回打包更稳妥。
- **拿到 ClassLoader 之后**：用 `classLoader.loadClass("包.类")` 加载分包里的类，再用 `XposedBridge.hookAllMethods(目标类, "方法名", ...)`（按方法名 hook 全部重载，适合签名未知/多重重载）或 `findAndHookMethod` 注册 hook；`beforeHookedMethod`/`afterHookedMethod` 中读 `param.args`、改参数或返回值。

## 触发条件

- 目标 App 使用 MultiDex（APK 内有多个 dex，或 Manifest 使用 `MultiDexApplication`、自定义 Application 在 `attachBaseContext` 中调 `MultiDex.install`），要 hook 的类/方法位于分包 dex。
- 使用 Xposed（或兼容框架）模块；设备已 root，模块在管理器中启用并重启后对目标包生效。
- 目标未做 Xposed/hook 检测，或检测可绕过。
- 若目标是加固壳：壳在 `attachBaseContext` 中加载真实 dex，且未对 hook 做对抗。

## 利用步骤

1. 静态确认目标 APK 有多个 dex，目标类位于 `classes2.dex` 及之后（jadx 可分别打开各 dex，或按多 dex 合并方式反编译）。
2. 在模块 `handleLoadPackage` 中不直接 hook 目标类，先注册 `XposedHelpers.findAndHookMethod("android.app.Application", lpp.classLoader, "attach", Context.class, new XC_MethodHook(){...})`。
3. 在 `afterHookedMethod` 中取 `Context context = (Context) param.args[0];`，再 `context.getClassLoader()` 得到完整 ClassLoader。
4. 用该 ClassLoader `loadClass` 目标类（包 try/catch `ClassNotFoundException`），再 `XposedBridge.hookAllMethods(targetClass, "方法名", ...)` 或 `findAndHookMethod` 注册实际 hook，在回调中打印 `param.args` 或改写参数/返回值。
5. 安装模块、启用、重启设备，启动目标 App 触发业务，确认日志出现目标方法调用。
6. 变体：也可在 `MultiDex.install` 或 `attachBaseContext` 的 `afterHookedMethod` 里取 ClassLoader；对加固 App 直接 hook 壳重写的 `attachBaseContext` 的 after 时机。

## PoC

按原文示例代码整理（包名/类名/插件类名为占位，原文以截图给出，本库未在本机执行）：

```java
public class HookMain implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        if (!lpp.packageName.equals("com.example.app")) return;

        XposedHelpers.findAndHookMethod("android.app.Application", lpp.classLoader,
            "attach", Context.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    Context context = (Context) param.args[0];
                    hookAfterMultidex(context.getClassLoader());   // 此时分包 dex 已注入
                }
            });
    }

    private void hookAfterMultidex(ClassLoader classLoader) {
        Class<?> target = null;
        try {
            target = classLoader.loadClass("com.example.app.dex2.PluginHostApi");
        } catch (ClassNotFoundException e) {
            e.printStackTrace();
        }
        if (target == null) return;
        XposedBridge.hookAllMethods(target, "callMethod", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                Log.d(TAG, "callMethod p1 = " + param.args[0] + " | p2 = " + param.args[1]);
                try {
                    JSONObject jsonObject = (JSONObject) param.args[2];
                    Log.d(TAG, "callMethod p3 = " + jsonObject.toString()
                            + " | p4 = " + param.args[3].getClass().toString());
                } catch (Exception e) {
                    e.printStackTrace();
                }
            }
        });
    }
}
```

原文示例 hook 的是某插件框架的 `PluginHostApi.callMethod`（参数含 `JSONObject`），在 `beforeHookedMethod` 里打印各参数以观察插件调用；原文还提到 `findAndHookMethod` 的第一个参数是 `"android.app.Application"`、classLoader 传 `loadPackageParam.classLoader`、参数类型传 `Context.class`。

## 变体与关联

- 时机变体：`MultiDex.install()` / `MultiDexApplication.attachBaseContext()` 的 after hook 同样能取到完整 ClassLoader；`Application.attach()` 更稳（`attachBaseContext` 可能被应用重写）。
- 加固壳变体：壳重写 `attachBaseContext` 完成 dex 加载/ClassLoader 替换，同一思路可在壳的 `attachBaseContext` 之后或 `Application.attach` 之后 hook；壳实现见 [[mobile-android-first-gen-dex-packer-attachbasecontext-classloader]]。
- Frida 侧等价手法：[[tools-frida-application-attach-classloader-hardened-app-hook]]（同为 hook `Application.attach(Context)`，但框架是 Frida spawn 注入、场景是加固壳替换 ClassLoader，且取到 loader 后赋给 `Java.classFactory.loader`）。
- Xposed 参数类型与 classLoader 用法：[[mobile-android-xposed-findandhookmethod-complex-param-types-findclass]]。
- 静态侧：分析多 dex 需合并全部 dex 反编译，见 [[mobile-android-multidex-merge-dex-static-analysis]]。
- 边界：仅对 Java 层方法有效；native（JNI）方法与壳的反 hook 对抗不在原文范围。

## 检测与防御

- 检测：Xposed/LSPosed 框架特征（XposedBridge 类、模块 `xposed_init` 元数据、模块包）；对 `Application.attach` 等框架方法的 hook 痕迹与异常调用栈；关键方法被动态改写。
- 防御：关键校验放服务端；反 Xposed/反 hook 检测；加壳并在 native 层加载关键类；混淆包名/类名提高定位成本。
- 测试侧：仅在授权设备与授权应用上使用；模块安装后需在管理器中启用并重启设备。
