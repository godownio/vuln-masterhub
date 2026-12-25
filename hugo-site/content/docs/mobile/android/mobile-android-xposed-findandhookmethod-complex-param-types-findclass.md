---
id: mobile-android-xposed-findandhookmethod-complex-param-types-findclass
title: Xposed findAndHookMethod 复杂参数类型给定：反射打印参数描述符，用 XposedHelpers.findClass 在目标 classLoader 下加载 Class 对象传参，数组用 [[Ljava.lang.String; 描述符
type: scenario
domain: mobile
path: mobile/android
technique: xposed-findandhookmethod-complex-param-types-findclass
tags:
- android
- xposed
- hook
- param-types
- classloader
- reflection
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T13:58:51+08:00'
  notes: 已对照原文核对：findAndHookMethod 复杂参数（数组描述符字符串 + XposedHelpers.findClass 加载引用类型 Class 对象）与原文一致，作者 handle/包名前缀已匿名化，未入卡
url: /docs/mobile/android/mobile-android-xposed-findandhookmethod-complex-param-types-findclass/
draft: false
kb_aliases:
- Xposed 复杂参数
- findAndHookMethod 参数类型
- XposedHelpers.findClass
- 数组参数 hook
- Map ArrayList 参数 hook
- 反射打印方法参数描述符
- Xposed 插件开发步骤
---

## 一句话结论

用 Xposed 的 `findAndHookMethod` hook Android Java 方法时，若目标方法参数为数组、`Map`、`ArrayList`、自定义类等复杂类型，直接照反射得到的 JVM 描述符传 `"Ljava/util/ArrayList;"`、`"Ljava/util/Map;"`、`"L.../ArgClass;"` 这类字符串会报找不到类；正确做法是先反射打印目标方法的参数描述符，再用 `XposedHelpers.findClass(类名, 目标 classLoader)` 把每个引用类型加载成 `Class` 对象传入，数组参数用 `"[[Ljava.lang.String;"` 描述符字符串；需要阻止原方法执行时在 `beforeHookedMethod` 里 `param.setResult(null)`。

## 原理

- **参数类型的两种表示**：反射打印出的方法描述符里，`String[][]` 写作 `[[Ljava/lang/String;`，`Map` 写作 `Ljava/util/Map;`，`ArrayList` 写作 `Ljava/util/ArrayList;`，自定义类 `ArgClass` 写作 `L.../ArgClass;`（原文示例整串为 `([[Ljava/lang/String;Ljava/util/Map;Ljava/util/Map;Ljava/util/Map;Ljava/util/ArrayList;Ljava/util/ArrayList;L.../ArgClass;)`）。
- **为什么直接传描述符字符串失败**：原文按描述符把 `"Ljava/util/ArrayList;"`、`"Ljava/util/Map;"`、`"L.../ArgClass;"` 直接传给 `findAndHookMethod` 时出现「各种类找不到」。这些是 JVM 类型描述符而非可加载的类名，`findAndHookMethod` 对引用类型需要的是 `Class` 对象；原文的解法是用 `XposedHelpers.findClass("java.util.ArrayList", loadPackageParam.classLoader)` 之类的方式把每个引用类型加载成 `Class` 对象再传入。数组参数在原文示例里直接用字符串 `"[[Ljava.lang.String;"`（点号形式）即可。
- **为什么必须用目标 classLoader**：目标类由目标 App 的 ClassLoader 加载，hook 模块自身看不到它们；`findClass(类名, loadPackageParam.classLoader)` 用目标进程的 classLoader 才能解析到目标类（原文所有 findClass 调用都传 `loadPackageParam.classLoader`）。
- **描述符怎么来**：不必手写——原文在目标 App 内用反射打印目标方法的参数类型列表（示例方法 `ShowDeclaredMethods` 输出上述描述符串），再按输出逐个转换：`String[][]` → `"[[Ljava.lang.String;"`，`Map`（不论是否带泛型）→ 一个 `Map` 的 Class，`ArrayList`（不论是否带泛型）→ 一个 `ArrayList` 的 Class，自定义类 → `findClass` 出它的 Class。
- **hook 回调**：`XC_MethodHook.beforeHookedMethod` 在目标方法执行前调用、`afterHookedMethod` 在执行后调用；原文 PS：在 `beforeHookedMethod` 中 `setResult(null)` 可让被 hook 方法不再继续执行。
- **插件生效前提（原文两个坑）**：`XposedBridgeApi-54.jar` 要以 provided 方式导入且不能放 `libs` 目录（否则装上了也不运行）；`AndroidManifest.xml` 的 `xposedminversion` 必须与 jar 内 `assets/version` 的版本号一致（否则模块不能运行）；入口类全名写入 `assets/xposed_init`，安装后在 Xposed 管理器中启用并重启设备才生效。

## 触发条件

- 目标 App 的 Java 方法参数包含数组（如 `String[][]`）、`Map`、`ArrayList`、自定义类等引用类型，用 `XposedHelpers.findAndHookMethod` 注册 hook。
- 设备已 root 并安装 Xposed（或兼容框架），模块在管理器中启用并重启后对目标包生效。
- 能确定目标方法所在类全路径、方法名与参数类型列表（反编译或反射打印）。
- 目标未检测 Xposed 或检测可绕过。

## 利用步骤

1. 拿到目标方法参数列表：原文在 App 内用反射打印目标方法的签名，得到 `([[Ljava/lang/String;Ljava/util/Map;Ljava/util/Map;Ljava/util/Map;Ljava/util/ArrayList;Ljava/util/ArrayList;L.../ArgClass;)` 这样的描述符串。
2. 新建 Xposed 模块工程：`XposedBridgeApi-54.jar` 以 provided 方式导入（不要放 `libs`）；`AndroidManifest.xml` 加 `xposedmodule=true`、`xposeddescription`、`xposedminversion`（与 jar 内 `assets/version` 一致，原文为 30）；`assets/xposed_init` 写入入口类全名。
3. 实现 `IXposedHookLoadPackage.handleLoadPackage`，先判断 `loadPackageParam.packageName` 是否为目标包。
4. 用 `XposedHelpers.findClass("java.util.ArrayList", loadPackageParam.classLoader)` 等方式，为每个引用类型参数加载 `Class` 对象（`Map`、`ArrayList`、自定义类同理）。
5. 调 `XposedHelpers.findAndHookMethod(类全路径, loadPackageParam.classLoader, 方法名, 参数1类型, 参数2类型, ..., XC_MethodHook)`：数组用描述符字符串（`"[[Ljava.lang.String;"`），引用类型传 `Class` 对象，顺序与目标方法参数一致。
6. 在 `beforeHookedMethod`/`afterHookedMethod` 里打印日志或改参；需要让原方法不执行时在 `beforeHookedMethod` 里 `param.setResult(null)`。
7. 安装模块、在 Xposed 管理器中勾选启用、重启设备后运行目标 App 验证 hook 生效。

## PoC

按原文示例代码整理（包名/类名改为占位；原文以截图给出运行效果，本库未在本机执行）：

```java
public class XposedMain implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        if (!lpp.packageName.equals("com.example.hooktarget")) return;

        final Class<?> ArgClass  = XposedHelpers.findClass("com.example.hooktarget.ArgClass", lpp.classLoader);
        final Class<?> ArrayList = XposedHelpers.findClass("java.util.ArrayList", lpp.classLoader);
        final Class<?> Map       = XposedHelpers.findClass("java.util.Map", lpp.classLoader);

        XposedHelpers.findAndHookMethod(
            "com.example.hooktarget.MyClass", lpp.classLoader, "fun1",
            "[[Ljava.lang.String;",              // String[][]：数组用描述符字符串
            Map, Map, Map,                       // 引用类型用 findClass 得到的 Class 对象
            ArrayList, ArrayList,
            ArgClass,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    // 原文 PS：param.setResult(null); 让被 hook 方法不再继续执行
                }
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                }
            });
    }
}
```

模块声明与入口文件：

```xml
<meta-data android:name="xposedmodule" android:value="true"/>
<meta-data android:name="xposeddescription" android:value="hook demo"/>
<meta-data android:name="xposedminversion" android:value="30"/>
```

```text
# assets/xposed_init
com.example.hookmodule.XposedMain
```

错误写法（引用类型直接传描述符字符串，会 class not found）：

```java
XposedHelpers.findAndHookMethod(cls, lpp.classLoader, "fun1",
    "[[Ljava/lang/String;", "Ljava/util/Map;", "Ljava/util/ArrayList;",
    "Lcom/example/hooktarget/ArgClass;", new XC_MethodHook() {});
```

目标方法原型（原文演示）：`public static boolean fun1(String[][] strAry, Map mp1, Map<String,String> mp2, Map<Integer, String> mp3, ArrayList<String> al1, ArrayList<Integer> al2, ArgClass ac)`。

## 变体与关联

- 同一 hook 能力的具体利用场景：[[mobile-android-xposed-before-hooked-method-login-param-rewrite]]（`beforeHookedMethod` 改写登录入参绕过本地登录校验，该卡也提到复杂参数用 findClass 的做法）、[[mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext]]（Xposed RPC 复用 App 加密与签名）。
- Frida 等价物：Frida 用 `.overload("java.lang.String", ...)` 按类型精确匹配重载；动态加载 dex 的 classloader 问题见 [[tools-frida-enumerate-classloaders-dexclassloader-hook]]。
- 变体：多维数组按 `[[...` 描述符递增维度；基本类型直接用 `int.class`/`String.class` 等；泛型（`Map<String,String>`、`ArrayList<Integer>`）不影响运行时类型，按擦除后的 `Map`/`ArrayList` 给一个 Class 即可（原文示例三个 Map、两个 ArrayList 参数传的是同一个 Class 对象）。
- 边界：仅对 Java 层方法有效；native（JNI）方法与反 Xposed 检测不在原文范围。

## 检测与防御

- 检测：设备存在 Xposed/LSPosed 框架特征（XposedBridge 类、模块 `xposed_init` 元数据、模块包）；目标进程加载非自身来源的 dex；关键方法入参/返回值与客户端预期不符。
- 防御：关键校验放服务端；对 Xposed/Frida 做检测（XposedBridge 类探测、异常调用栈、包签名/完整性校验），加壳、混淆与反调试提高 hook 成本。
- 测试侧：仅在授权设备与授权应用上使用；模块安装后需在管理器中启用并重启设备。
