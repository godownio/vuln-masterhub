---
id: mobile-android-smali-jni-return-display-textview
title: Android 本地 equals 校验的 smali 改写：把 JNI 校验函数返回值直接 setText 到界面 TextView，让 App 自己显示正确 key
type: scenario
domain: mobile
path: mobile/android
technique: smali-patch-jni-return-display-textview
tags:
- android
- smali
- jni
- repack
- apk
- textview
- equals
- reverse
- local-check
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1516
  verified_at: '2026-12-22T08:15:59+08:00'
  notes: 已对照原文文字核对：equals(stringFromJNI()) 校验点、loadLibrary hello-libs、hello-libs.so 未混淆明文、另一种思路即 smali 改写把 stringFromJNI 返回值赋给 mFlagResultView 并重装运行，均与原文一致；7 张外链截图未落本地未查看，卡内 smali 片段已注明为按文字复原的示意见；修订示意见：实例方法用 invoke-virtual {p0}，静态方法用 invoke-static {}。未本机复现
url: /docs/mobile/android/mobile-android-smali-jni-return-display-textview/
draft: false
kb_aliases:
- smali 改写显示 JNI 返回值
- stringFromJNI 返回值写入 TextView
- 本地 equals 校验 smali 插桩
- 客户端校验显示正确 key
- 重打包 smali 打印校验目标值
- 不改算法直接显示 native 返回值
---

## 一句话结论

当 APK 在 Java 层把用户输入与本地 native 方法的返回值做 `equals` 比较（典型形态：`this.mFlagEntryView.getText().toString().equals(stringFromJNI())`）时，正确值其实是 App 在运行时自己算出并返回 Java 层的；在 smali 中把 `stringFromJNI()` 的返回值直接 `setText` 到界面上的结果控件，重打包安装后点击校验按钮，App 会自己把正确 key 显示出来，无需逆向 `.so` 里的运算/加密算法。

## 原理

- **本地校验的两端都在本地**：`equals(stringFromJNI())` 这类写法不是"验证输入对不对"，而是"把正确答案算出来再和输入比对"。比对的一端是用户输入，另一端就是答案本身；只要让程序把这个返回值显示出来，就等价于拿到了正确 key。
- **返回值必然经过 Java 层**：`stringFromJNI()` 是 Java 声明的 `native` 方法，由 `System.loadLibrary("<lib>")` 加载的 `.so` 实现；无论 `.so` 内部做了多少运算/加密，结果都要以 `jstring` 返回给 Java 调用方，因而可以在 smali 层面截获。
- **smali 可直接改、APK 可重打包**：dex 反编译得到的 smali 是文本中间表示，在 `onClick` 处理函数里插入"调用 `stringFromJNI()` → 取返回值 → 赋给显示控件"的几条指令，再用 apktool 回编译、签名、安装即可运行；原文做法就是直接获取 `stringFromJNI` 返回值赋值给 `mFlagResultView` 后重新安装运行。
- **绕开算法逆向**：原文先走的是静态路线（解包 APK 取 `lib/.../libhello-libs.so`，该 `.so` 未混淆、key 明文写在 `.so` 里，直接可读）；随后指出当 `.so` 中是经过运算加密才返回、静态看不到明文时，上述 smali 改写才是通用解法——它不关心算法本身，只利用"结果必然回传 Java 层"这一事实。
- **为什么选择显示而不是改判断**：改 `if` 条件只能让校验"通过"，拿不到正确值；把 native 返回值写进本来用于展示结果的 TextView，则直接把正确答案显示在屏幕上。

## 触发条件

- 校验完全在客户端完成，且比对目标（正确值）由 Java 层可调用的方法（native 的 `stringFromJNI()` 或等价方法）返回后再 `equals`。
- 界面存在可承载结果显示的控件（原文为 `mFlagResultView`），或允许改用 Toast/Log 输出。
- APK 未加壳、未做强反调试/防重打包，或能先绕过签名校验后重打包安装（有 root 环境时也可直接替换 dex/so）。
- 未加固的 `.so` 可被 `System.loadLibrary` 正常加载（重打包后库名/包名不变或同步修改）。

## 利用步骤

1. 用 Android Killer / jadx / apktool 反编译 APK，在界面提示文案（如 "Wrong"/"correct"）或按钮回调里定位校验点，原文命中 `onClickTest`：
   `this.mFlagEntryView.getText().toString().equals(stringFromJNI())`。
2. 追溯 `stringFromJNI()` 的来源：同类中 `native` 声明 + `System.loadLibrary("hello-libs")`，对应 `lib/<abi>/libhello-libs.so`。
3. 先走静态捷径：解压 APK 取出 `.so` 用 IDA 等打开；原文该 `.so` 无混淆，key 明文直接可得。
4. 若 `.so` 是运算后才返回、静态看不到明文：在 smali 里定位 `onClickTest` 所在方法与 `mFlagResultView` 字段，在调用 `stringFromJNI()` 处插入"取返回值 → `setText` 到 `mFlagResultView`"的指令（示意如下，寄存器与类名以实际 smali 为准）：
   ```
   # 保留原调用 stringFromJNI() 的 invoke 形式：实例方法用 invoke-virtual {p0}，静态方法用 invoke-static {}
   invoke-virtual {p0}, Lcom/example/app/MainActivity;->stringFromJNI()Ljava/lang/String;
   move-result-object v0
   iget-object v1, p0, Lcom/example/app/MainActivity;->mFlagResultView:Landroid/widget/TextView;
   invoke-virtual {v1, v0}, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V
   ```
5. apktool 回编译、重新签名（如 apksigner / jarsigner）、安装运行，点击 TEST 按钮，结果控件直接显示正确 key。
6. 若无现成结果控件，可把 `v0` 传给 `Toast.makeText(...).show()` 或 `Log.i(...)` 输出。

## PoC

原文仅以截图展示改写后的 smali（文字中未给出完整代码），上面步骤 4 的 smali 片段为按原文描述复原的最小示意，非原文逐字给出。

## 变体与关联

- **不改包直接动态取**：Frida 脚本 hook `onClickTest`、或直接 `Java.use(...).stringFromJNI()` 调用并打印返回值，效果相同且无需重打包。
- **无控件时**：`Toast`/`Log`/写文件输出 native 返回值。
- **对称性作弊**：若比较前对输入做了变换，可改为对"变换后的输入"与 native 返回值同时落盘再离线对照；或直接 hook 比较函数读取两端。
- **纯静态路线**：`.so` 未混淆/字符串未加密时，直接从 `.so` 字符串表读目标常量（本原文的第一种做法）。
- 关联：JNI 层 `strcmp` 目标串逆运算类卡片（`.so` 内算法可逆时反向求解），本手法与算法难度无关，是"结果回传"型绕过。

## 检测与防御

- 不把正确值（或其可逆形式）下发/可由纯本地逻辑还原：校验放到服务端，客户端只提交、不比较。
- 防重打包：签名校验、dex/so 完整性自校验、加固壳；检测二次签名与非常规安装来源。
- 防调试/防 Hook：反调试、调用栈检测、对敏感 native 返回值避免长期停留在 Java 字符串上。
- 认知层面：任何"本地 equals 校验 + 本地可算出答案"的设计，都只能提高逆向门槛，不能作为安全边界。
