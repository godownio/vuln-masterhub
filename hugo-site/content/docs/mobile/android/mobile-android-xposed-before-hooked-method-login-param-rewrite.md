---
id: mobile-android-xposed-before-hooked-method-login-param-rewrite
title: Xposed 模块 hook 客户端登录校验方法：beforeHookedMethod 把入参改写为正确凭据，任意输入均可登录
type: scenario
domain: mobile
path: mobile/android
technique: xposed-before-hooked-method-param-rewrite-login-bypass
tags:
- android
- xposed
- hook
- login-bypass
- client-side-check
- app-pentest
- mobile
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1528
  verified_at: '2026-12-22T12:14:20+08:00'
  notes: 已对照原文核对：Xposed 替换 app_process、加载 XposedBridge、beforeHookedMethod 改写登录入参等机制与原文一致；PoC 为按正文文字重建并已如实注明，类名/方法名为占位；外链图未下载，未执行代码；affected_versions 原文未给出
url: /docs/mobile/android/mobile-android-xposed-before-hooked-method-login-param-rewrite/
draft: false
kb_aliases:
- Xposed 登录绕过
- findAndHookMethod 改参
- beforeHookedMethod 篡改参数
- Xposed 登录校验 hook
- 客户端本地登录校验绕过
- hook 登录校验方法
- Xposed 模块 hook 登录
---

## 一句话结论

Android 应用的登录校验（用户名/密码比较）若在客户端 Java 层完成，可用 Xposed 模块 hook 该登录校验方法，在 `beforeHookedMethod` 回调中把传入的用户名/密码参数改写为已知正确值（或在 `afterHookedMethod` 中把返回值改为 true），原校验逻辑照常执行但入参已被替换，于是在 App 里输入任意账号密码都能通过本地登录校验——不必反编译 smali 重打包，也不需要在服务端获得任何权限。

## 原理

- **Xposed 的注入面**：Xposed 替换 `/system/bin/app_process`，使 zygote 启动时加载 `XposedBridge.jar`；Android 应用进程由 zygote fork 出来并共享 Java 运行时库，因此 XposedBridge 被加载进每个应用进程，其私有 native 方法 `hookMethodNative` 借助 Java 反射覆写目标方法，在原方法执行前后插入自定义代码（原文称 Xposed 在开机时完成对所有 Hook Function 的劫持）。
- **hook 登录校验为什么能绕过**：登录页把用户名、密码作为参数传给本地校验方法（如 `checkLogin(user, pass)`）做比较；`XC_MethodHook.beforeHookedMethod` 在方法体执行前触发，`MethodHookParam.args` 可直接改写。改写后校验方法拿到的已是攻击者指定的"正确账号/密码"，比较通过，业务层随即按"登录成功"走本地流程。
- **相比重打包**：重打包需要反编译、改 smali、回编译、重签名，容易被签名校验拦截；Xposed 模块只改方法的入参/返回值，原 APK 不动，安装模块并在管理器中勾选目标应用即可生效。
- **同源用法**：同一个 hook 能力也常用于直接拿客户端加密密钥、salt——hook 加解密函数的输入输出即可，不必还原密钥算法（原文所述）。
- **边界**：这类绕过只影响客户端本地判断；若登录态最终依赖服务端签发的 token，服务端鉴权不受影响。它适用于绕过本地门禁/UI 拦截、验证"客户端信任本地校验"的问题，或在授权测试中快速进入需登录的界面。

## 触发条件

- 应用的登录校验逻辑在客户端 Java/Kotlin 层（`equals` 比较、本地方法返回 boolean 等），且登录结果只控制本地界面/功能入口。
- 测试设备已 root 并安装 Xposed（或兼容的 LSPosed 等框架），目标应用未检测 Xposed 或检测可绕过。
- 已知登录校验方法的类名、方法名与参数类型（反编译或 hook 打印调用栈可得）。
- 仅用于授权测试；服务端独立鉴权时，绕过范围限于客户端。

## 利用步骤

1. 反编译 APK（jadx/apktool），搜索登录按钮文案、`login`、`checkLogin` 等定位登录校验方法及其参数类型；也可先写一个只打印调用栈的 hook 脚本，点击登录时观察实际进入的方法。
2. 新建 Xposed 模块工程：AndroidManifest 加入 `xposedmodule` 元数据（`xposedmodule=true`、`xposeddescription`、`xposedminversion`，原文为 API 82），并声明 `IXposedHookLoadPackage` 实现类。
3. 实现 `handleLoadPackage`：按包名过滤目标应用，取得 `lpp.classLoader`。
4. 用 `XposedHelpers.findAndHookMethod(类名, classLoader, 方法名, 参数类型..., XC_MethodHook)` 注册 hook；在 `beforeHookedMethod` 中打印 `param.args`，并把用户名/密码参数改写为正确凭据（原文做法：先把用户输入打印出来，再把参数改成正确的登录用户名和密码）。
5. 或者在 `afterHookedMethod` 中 `param.setResult(true)` 直接强制校验通过（适用于返回 boolean 的校验方法）。
6. 安装模块、在 Xposed 管理器中启用并重启设备，打开目标应用输入任意账号密码，确认登录成功。
7. 若参数类型是数组、Map、ArrayList 等引用类型，先用 `XposedHelpers.findClass("java.util.ArrayList", classLoader)` 取得对应 `Class` 对象，再作为参数类型传给 `findAndHookMethod`（原文提示的复杂参数处理方式）。

## PoC

最小化 Xposed 模块骨架（类名/方法名/包名为占位，原文实际代码以截图给出、未能本地查看）：

```java
public class LoginHook implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        if (!lpp.packageName.equals("com.example.logintest")) return;   // 原文仅 hook 登录测试包

        XposedHelpers.findAndHookMethod(
            "com.example.logintest.LoginActivity", lpp.classLoader,
            "checkLogin", String.class, String.class,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    // 原文：劫持用户输入并打印
                    XposedBridge.log("user=" + param.args[0] + " pass=" + param.args[1]);
                    // 将入参改写为正确账号密码 → 任意输入都能登录成功
                    param.args[0] = "correct_user";
                    param.args[1] = "correct_pass";
                }
            });
    }
}
```

AndroidManifest 中的模块声明（原文 API 版本 82）：

```xml
<meta-data android:name="xposedmodule" android:value="true" />
<meta-data android:name="xposeddescription" android:value="hook test" />
<meta-data android:name="xposedminversion" android:value="82" />
```

复杂参数类型（数组/Map/ArrayList 等）的写法：

```java
Class<?> listCls = XposedHelpers.findClass("java.util.ArrayList", lpp.classLoader);
XposedHelpers.findAndHookMethod("com.example.app.Target", lpp.classLoader,
    "fun1", String[].class, listCls, new XC_MethodHook() { /* ... */ });
```

说明：原文以截图给出登录示例代码与 hook 代码，本库未能读取这些远程图片，PoC 按正文描述重建，类名/方法名为占位；未实际运行。

## 变体与关联

- 变体：`afterHookedMethod` 中 `param.setResult(true)`（或替换返回值对象）直接让校验通过，无需知道正确凭据。
- 变体：hook 登录成功后的回调/登录态写入点，或 hook 读取登录标志的 `SharedPreferences` 方法；静态等价做法是 smali 反转 `if-nez/if-eqz` 后重打包，见 [[mobile-android-smali-isuserlogin-flag-branch-invert-bypass]]。
- 变体：Frida 等价实现：`Java.use(类).checkLogin.overload("java.lang.String","java.lang.String").implementation = function(u, p){ return this.checkLogin("correct_user", "correct_pass"); }`。
- 关联：Xposed 直接 hook 加解密/签名函数拿明文与密钥、并复用 App 自身加解密做改包，见 [[mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext]]；hook 函数输入输出、不还原算法拿私钥/salt 属同一思路。
- 关联：Frida hook 本地密码校验提取明文口令见 [[mobile-android-frida-hook-local-password-check-plaintext]]（同一"客户端明文/校验在进程内"前提，目的不同）。
- 边界：仅绕过客户端本地校验；服务端独立鉴权时不会带来服务端权限。

## 检测与防御

- 防御：登录正确性必须由服务端校验并签发会话凭证，客户端本地判断只做交互提示，不作为授权依据。
- 防御：关键业务接口做服务端会话/token 校验；对客户端校验逻辑做加固、混淆、反调试与 Xposed/Frida 检测（检测 XposedBridge 相关类、异常调用栈、包签名变化），提高 hook 成本。
- 检测：设备存在 root/Xposed 框架特征；应用进程内加载 XposedBridge；本地显示已登录但无服务端 token 或登录请求异常。
- 测试侧：仅在授权设备与授权应用上使用，不安装到真实用户设备。
