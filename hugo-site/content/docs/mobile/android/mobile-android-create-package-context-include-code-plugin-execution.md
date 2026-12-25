---
id: mobile-android-create-package-context-include-code-plugin-execution
title: createPackageContext(CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY) 加载同前缀包代码：恶意插件应用以宿主 UID 在宿主进程内执行任意代码
type: scenario
domain: mobile
path: mobile/android
technique: android-create-package-context-plugin-code-execution
tags:
- android
- plugin
- ipc
- code-execution
- context
- dex
- mobile
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1096
  verified_at: '2026-12-12T23:05:19+08:00'
  notes: 已通读全文并核对图54/55/56：ArbitraryCodeExecution extends Application在onCreate调用invokePlugins与invokeUpdate，getInstalledPackages(0)后startsWith(BuildConfig.APPLICATION_ID)判断并createPackageContext(pkg,3)即INCLUDE_CODE|IGNORE_SECURITY、loadClass(...Loader).getMethod(loadPlugin).invoke，whoami日志显示u0_a141；invokeUpdate用DexClassLoader加载VersionCheck.getLatestVersion，与卡片一致；无比赛名无来源字段；原文未给受影响版本不设versions；未复跑。
url: /docs/mobile/android/mobile-android-create-package-context-include-code-plugin-execution/
draft: false
kb_aliases:
- createPackageContext 代码执行
- CONTEXT_INCLUDE_CODE
- 插件化加载第三方代码
- 宿主进程执行插件代码
- getInstalledPackages 前缀匹配
- DexClassLoader 外部 APK 加载
---

## 一句话结论

应用在 `Application.onCreate` 中遍历 `getInstalledPackages(0)`，对包名满足某个前缀匹配的应用调用 `createPackageContext(pkg, Context.CONTEXT_IGNORE_SECURITY | Context.CONTEXT_INCLUDE_CODE)` 并反射执行约定类的方法时，攻击者只要安装一个包名符合前缀的应用，就能让其中的静态方法在宿主进程内以宿主 UID 执行——插件代码获得宿主的全部权限与私有数据访问能力（示例中 `whoami` 输出宿主 UID `u0_a141`）。

## 原理

- **`createPackageContext` 的加载语义**：`CONTEXT_INCLUDE_CODE` 让调用方把目标包 APK 内的代码加载进自己的进程；`CONTEXT_IGNORE_SECURITY` 跳过对该包的安全检查。两者组合后，宿主进程的 ClassLoader 能加载并执行第三方包中的类——Google 官方文档明确将其列为高风险用法。
- **为什么插件代码是“宿主身份”**：代码在宿主进程的地址空间、以宿主 UID 运行，权限检查（文件系统、ContentProvider、网络、存储）全部按宿主 UID 判定；插件因此可读取宿主私有目录、使用宿主已申请的运行时权限，甚至调用宿主内部类。
- **前缀匹配是薄弱约束**：示例用 `packageName.startsWith(BuildConfig.APPLICATION_ID)` 判断“插件包”，攻击者把包名设为 `<宿主包名>.plugin` 之类的同前缀即通过；这不是签名或白名单校验。
- **反射执行入口**：`packageContext.getClassLoader().loadClass("infosecadventures.allsafe.plugin.Loader").getMethod("loadPlugin").invoke(null, new Object[0])` 直接调用攻击者包中约定的静态方法，无需用户交互。
- **同类外部加载**：`invokeUpdate()` 还用 `DexClassLoader` 从外部 APK（如 `Download/allsafe_updater.apk`）加载 `VersionCheck.getLatestVersion` 并反射调用，属于“从可写外部存储加载代码”的变体；外部 APK 可被替换即等价于代码执行。
- **缓存注意**：`createPackageContext().getClassLoader()` 可能缓存已加载的包代码，安装/更新攻击包后需要卸载重装或重启宿主进程才能生效。

## 触发条件

- 宿主在启动路径（如 `Application.onCreate`/主 Activity）加载其它包的代码，且入口可被自动触发。
- 插件包判定条件可被攻击者满足（包名前缀、列表、通配等），且没有签名校验。
- `getInstalledPackages`/`queryIntentActivities` 能看见攻击包（Android 11+ 包可见性；宿主通常已声明 `QUERY_ALL_PACKAGES` 或 `<queries>`）。
- 外部 APK 加载变体还要求目标路径可写（如公共 Downloads）且应用有对应存储权限。

## 利用步骤

1. 反编译宿主，定位 `createPackageContext`、`loadClass`、`getMethod(...).invoke` 或 `DexClassLoader` 调用，确认包名判定条件与要加载的类/方法名。
2. 构造攻击 APK：包名满足条件（如 `<宿主包名>.plugin`），在指定类（如 `...plugin.Loader`）中实现同名静态方法，方法体执行任意操作（读取宿主文件、执行命令、外发数据）。
3. 安装攻击 APK，启动/重启宿主应用触发 `onCreate` 的加载逻辑。
4. 验证执行身份：`Runtime.exec("whoami")` 或读取宿主私有文件；`ps` 显示宿主进程 UID 与攻击代码执行结果一致。
5. 若加载有缓存，卸载重装攻击包或强制停止宿主后重试。
6. 外部 APK 变体：把恶意 APK 放到宿主约定的外部路径（如 Downloads），诱导宿主加载并反射调用入口。

## PoC

```java
// 攻击应用：包名需满足宿主的前缀/白名单判断
package infosecadventures.allsafe.plugin;

public class Loader {
    public static void loadPlugin() {
        try {
            java.util.Scanner s = new java.util.Scanner(
                    Runtime.getRuntime().exec("whoami").getInputStream());
            android.util.Log.d("Exec", s.useDelimiter("\\A").next());
        } catch (Exception e) {
            android.util.Log.d("Exception", e.toString());
        }
    }
}
```

```java
// 宿主侧漏洞代码形态（示例）
for (PackageInfo pi : getPackageManager().getInstalledPackages(0)) {
    if (pi.packageName.startsWith(BuildConfig.APPLICATION_ID)) {
        Context ctx = createPackageContext(pi.packageName,
                Context.CONTEXT_IGNORE_SECURITY | Context.CONTEXT_INCLUDE_CODE);
        ctx.getClassLoader().loadClass(pi.packageName + ".Loader")
           .getMethod("loadPlugin").invoke(null, new Object[0]);
    }
}
```

## 变体与关联

- **DexClassLoader 外部 APK**：`new DexClassLoader(externalApk, cacheDir, null, getClassLoader())` 加载可写目录中的 dex，随后反射调用；攻击者替换该 APK 即获代码执行。
- **插件化框架边界**：正规插件框架要求插件与宿主同签名并校验；仅包名前缀/路径校验不构成信任边界。
- **关联**：WebView JSBridge 反射调用执行命令见 [[mobile-android-webview-addjavascriptinterface-reflection-runtime-exec]]；外部 DEX 加载/加固见 [[mobile-android-first-gen-dex-packer-attachbasecontext-classloader]]。
- **边界**：宿主只加载内置 assets 中的代码、或加载前校验插件签名且签名不可伪造时，本链不成立。

## 检测与防御

- **检测**：静态扫描 `createPackageContext` 参数含 `CONTEXT_INCLUDE_CODE`、`DexClassLoader` 指向外部存储/下载目录、对 `getInstalledPackages` 结果反射 `invoke`；运行时监测宿主进程加载非自身 APK 的 dex/类（ClassLoader 日志、`/proc/self/maps` 中出现其它 APK）。
- **防御**：不要加载其它应用的代码；必须插件化时校验插件签名与宿主一致、使用独立进程与最小权限、只从只读内置目录加载；对外部 APK 更新包做签名校验后再加载。
