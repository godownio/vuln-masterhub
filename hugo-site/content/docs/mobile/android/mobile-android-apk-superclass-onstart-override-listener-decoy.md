---
id: mobile-android-apk-superclass-onstart-override-listener-decoy
title: APK 登录校验诱饵：子类 MainActivity.onCreate 的点击监听器被父类 AppCompiatActivity.onStart 重新 setOnClickListener 覆盖，真实校验藏在拼错类名的父类里
type: scenario
domain: mobile
path: mobile/android
technique: apk-superclass-onstart-override-listener-decoy
tags:
- mobile
- android
- apk
- reverse
- activity-lifecycle
- decoy
- jeb
- smali
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1341
  verified_at: '2026-12-17T02:23:31+08:00'
  notes: 已对照原文全文与 31 张图片核对：MainActivity 继承拼错的 AppCompiatActivity、 onCreate 监听器被父类 onStart 重新 setOnClickListener 覆盖、MyHandler case 0 诱饵分支、按 error 字符串搜 AppCompiatActivity$1.smali 与 JEB 字节码搜索定位均与原文及图 01-07 一致
url: /docs/mobile/android/mobile-android-apk-superclass-onstart-override-listener-decoy/
draft: false
kb_aliases:
- 父类 onStart 覆盖监听器
- 诱饵 Activity
- AppCompiatActivity
- 登录逻辑藏在父类
- onCreate 监听器被覆盖
- Activity 生命周期 监听器覆盖
---

## 一句话结论

有一类 crackme 的「诱饵」不靠同名方法，而靠 Activity 生命周期：launcher Activity（`MainActivity extends AppCompiatActivity`）在 `onCreate` 里给登录按钮 `setOnClickListener` 的是一段走不通/对不上号的假校验（如"逆序用户名即可"、还带 Toast `flag(...)` 的分支），但父类 `AppCompiatActivity`（类名拼得极像 `AppCompatActivity`，容易看漏）在自己的 `onStart` 里对同一个按钮**再次** `setOnClickListener` —— `onStart` 在 `onCreate` 之后执行，后设置的监听器覆盖前者，真正跑的是父类监听器里的 `native eq(mPassword)` 校验；顺着"看不到 error 提示"的矛盾，双击父类或全局搜 `error` 字符串就能定位。

## 原理

- **Android 生命周期**：`onCreate → onStart → onResume`。`setOnClickListener` 是覆盖式赋值，同一个按钮在 `onCreate` 和 `onStart` 里各设一次监听器时，后设的（父类 `onStart` 里的）生效。
- **诱饵侧（子类 MainActivity.onCreate）**：取 `name`/`password` 输入后调 `MainActivity.this.login(mName, mPassword, handler)`，配套 `MyHandler.handleMessage` 里有个 `case 0` 做 `for (v3 = 0; v3 < len/2; ++v3) append(charAt(v3))` 再 Toast `flag(...)` —— 逻辑看着像「用户名逆序」即可，但按它输入提示的是 `error`，而 `MainActivity` 里根本没有 `error` 字样，说明真正执行的监听器不在这个类。
- **真实侧（父类 AppCompiatActivity.onStart）**：`onStart` 里 `this.login.setOnClickListener(...)` → `if (!isEmpty(mName)) { ... else { login.setEnabled(false); if (eq(mPassword)) { 密码补齐 24 字节 → dec(...) → Toast flag(...) } else Toast "error" } } else Toast "用户名或密码为空"`；`protected native boolean eq(String)` 与 `static { System.loadLibrary("oo000oo"); }` 也在父类。
- **类名伪装**：父类叫 `AppCompiatActivity`（把 AppCompatActivity 拼错一个字母的观感），在 `MainActivity extends AppCompiatActivity` 的 Java 视图里容易当成系统类直接忽略；在 JEB 里双击该类名可跳到父类定义看到真实逻辑。
- **定位线索**：① 按诱饵逻辑输入却报 `error`（`MainActivity` 里找不到 `error`）；② `apktool d` 后全局搜 smali 里的字符串 `error` → 命中 `AppCompiatActivity$1.smali`；JEB 里 `Ctrl+F` 搜 `error`（Bytecode 搜索）同样能直接命中 `AppCompiatActivity$1`。
- **为什么成立**：`onStart` 位于子类 `onCreate` 之后必然重新绑定监听器，旧的 OnClickListener 被替换后再也不会被调用；反编译工具按类逐个展示时，不跨类看生命周期就只会看到诱饵。

## 触发条件

- 目标 APK 可反编译（JEB/jadx/apktool），登录逻辑在 Activity 的点击监听器里。
- Manifest 的 launcher Activity 继承了一个自定义父类 Activity，且子类 `onCreate`、父类 `onStart` 里对同一控件多次 `setOnClickListener`（或类似生命周期回调重新设监听/覆盖行为）。
- 能从"输入与提示对不上/找不到报错字符串"等矛盾怀疑入口 Activity 是诱饵。

## 利用步骤

1. JEB/jadx 打开 APK，看 launcher Activity 的 `onCreate` 与按钮监听器；若其逻辑里没有实际看到的报错文案（如 `error`），怀疑有别的代码路径。
2. 看类声明 `MainActivity extends AppCompiatActivity`：JEB 里双击 `AppCompiatActivity`（或 jadx 里点父类）看它的定义——注意类名是否只是酷似 `AppCompatActivity`。
3. 读父类 `onStart` 里的点击监听器：确认真实校验（如 `native eq(mPassword)`、`dec(...)`、`Toast "error"`）。
4. 交叉验证：`apktool d` 后在 smali 全局搜 `error` 字符串，命中父类的内部类（如 `AppCompiatActivity$1.smali`）；JEB 里同样可用 `Ctrl+F` 的字节码搜索。
5. 之后按父类真实逻辑（native 校验/解密）继续逆向。

## PoC

无 PoC（静态反编译定位即可；属于「读代码找真入口」的场景）。

## 变体与关联

- 同类「反编译视图陷阱/诱饵」：[[mobile-android-jadx-smali-homoglyph-method-name-decoy]]（同形字符方法名 + 诱饵方法）、[[mobile-android-jni-registernatives-static-real-function-locate]]（静态 JNI 符号指向假函数）。
- 父类里真正的 native 校验：[[mobile-android-apk-native-modified-rc4-custom-base64-eq-reverse]]
- 变体：诱饵也可放在子类重写的 `onResume`/`onNewIntent`、或通过 `View.post`/Handler 延迟设置监听器；排查原则一致——对照实际表现，找所有对同一控件 set 监听器的位置。

## 检测与防御

- 逆向侧：不要只看 Manifest 声明的 Activity 类本身；核对继承链和生命周期回调里的 `setOnClickListener`，以「实际报错字符串」全局搜索反推真正的代码位置。
- 防护侧：客户端校验本身可被逆向，诱饵只能提高时间成本；关键逻辑放服务端或 native 并加混淆。
- 检测：同一按钮在子类 `onCreate` 与父类 `onStart` 被设置两次监听器、父类名与 `AppCompatActivity` 形似，是 crackme 诱饵的典型特征。
