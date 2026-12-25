---
id: mobile-android-frida-jni-string-hook-crash-newstringutf-invalid-utf8-unidbg-bypass
title: Frida hook/主动调用 JNI String 方法必闪退：native NewStringUTF 收到非法 UTF-8 字节触发 abort，hook 入参定位并改用 unidbg/objection 直调取返回值
type: scenario
domain: mobile
path: mobile/android
technique: frida-jni-string-newstringutf-invalid-utf8-hook-crash-unidbg-bypass
tags:
- android
- reverse
- frida
- jni
- newstringutf
- utf-8
- unidbg
- objection
- native
- hook
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1097
  verified_at: '2026-12-12T23:16:23+08:00'
  notes: 已对照原文与19张截图核对；修正两处与图10不符的表述：objection watch后同截图frida附加native导出挂Interceptor主动调用getkey成功打印Key A8UdWaeq，非未展示返回值；其余NewStringUTF非法UTF8崩溃链/unidbg绕过/RC4+异或常量均一致；--force与既有Frida取key卡互补理由成立
url: /docs/mobile/android/mobile-android-frida-jni-string-hook-crash-newstringutf-invalid-utf8-unidbg-bypass/
draft: false
kb_aliases:
- Frida hook getkey 闪退
- NewStringUTF 非法 UTF-8
- JNI 字符串方法 hook 崩溃
- unidbg 取 JNI 方法字符串返回值
- objection 主动调用 native 方法
---

## 一句话结论

Android 应用把密钥/IV 之类二进制数据在 native 层用 `NewStringUTF` 直接转成 Java 字符串时，若字节序列不是合法（Modified）UTF-8，Frida 用 `Java.use` 包装并主动调用该 JNI 方法会让进程在 JNI 层 abort 闪退；先 hook `NewStringUTF` 读 `args[1]` 确认非法字节，再改用 unidbg 的 `callStaticJniMethodObject` 直接拿到返回值，或改用 objection 附加触发/观察该调用以避开闪退。

## 原理

- **native 字符串来自 NewStringUTF**：JNI 里把 C 字符串交给 Java 的常用方式是 `env->NewStringUTF(ptr)`。JNI 规范要求入参是 Modified UTF-8；ART 在 CheckJNI 下遇到非法字节序列（孤立续字节如 `0xbb`、非法前导字节如 `0xf7` 等）会直接 abort，进程闪退。
- **为什么只有某个方法崩**：目标把 IV 与密钥分别放在 `getiv()`、`getkey()` 两个 JNI 方法里。IV 是正常 ASCII，hook/调用没问题；`getkey()` 内部对密钥材料做处理后用 `NewStringUTF` 返回，字节恰好非法 UTF-8，于是只要执行到它（Frida 包装调用、主动调用都算）就闪退。
- **定位手段**：闪退不是 Frida 本身的问题，而是目标 native 代码在 JNI 边界上崩溃。在 `libart` 中枚举含 `NewStringUTF` 的符号并 `Interceptor.attach`，读取 `args[1].readCString()` 打下入参字节，即可看到 `33 5c bb 3d f7 58 7e f5` 这类非法序列，与 logcat 中 JNI 报错对应。
- **绕过思路**：不要依赖目标进程的 JNI 环境去转字符串。unidbg 用 Unicorn 模拟 ARM 并在自实现的 DalvikVM/JNI 环境里执行 so，`callStaticJniMethodObject` 直接调用静态注册的 JNI 方法，返回值在模拟环境中构造，不受目标真机 CheckJNI abort 影响，作者用它在输出中直接看到 `NewStringUTF("A8UdWaeq") was called` 并拿到返回值；objection 在该机型（Android 10 真机）上 `watch class_method` 触发 `getkey()` 调用时也未闪退，可作为观察/触发手段（其 watch 输出不含返回值；同一截图随后用 frida 附加、对 `libSecret_entrance.so` 的 `Java_com_example_re11113_jni_getkey` 导出挂 `Interceptor` 后主动调用 `getkey()`，成功打印 `Key: A8UdWaeq`，与 unidbg 结果一致）。
- **为什么成立（JNI 语义）**：崩溃发生在 native 方法返回 jstring 的一刻，早于 Java 层逻辑；因此靠 hook Java 层实现、改返回值、加 try/catch 都拦不住，必须绕开该 JNI 调用路径或换执行环境。

## 触发条件

- 目标 APK 的校验逻辑在 native `.so`，关键材料（密钥/IV/种子）由静态注册的 JNI 方法返回 String，且 native 内部以 `NewStringUTF` 直接转换非 UTF-8 字节。
- Frida 可附加/注入；对正常 ASCII 返回的方法 hook 正常，仅目标方法一调用就闪退。
- logcat 可见 JNI 非法 UTF-8/abort 相关输出；或 hook `NewStringUTF` 后能观察到非法字节。
- unidbg 路线要求方法可由 JNI 签名直接调用、so 依赖可解析（AndroidResolver 提供系统库）。

## 利用步骤

1. jadx 定位校验入口与 native 声明（如 `legal()` 内调用 `inspect`，`inspect` 调 `jni.getkey/getiv` 后做 DES 比对）。
2. 先用 Frida 分别 hook `getiv`、`getkey`：确认 `getiv` 正常、`getkey` 闪退；查看 logcat 中的非法 UTF-8 报错。
3. 枚举模块符号找到 `NewStringUTF`（一般在 `libart.so`），`Interceptor.attach` 后打印 `args[1].readCString()`，确认非法字节序列，排除反调试/anti-hook 误判。
4. 绕过一（推荐）：unidbg 加载 APK 与目标 so，`resolveClass("com/example/.../jni")` 后用 `callStaticJniMethodObject(emulator, "getkey()Ljava/lang/String;")` 与 `getiv()` 直接取回 key/IV。
5. 绕过二：objection attach 目标进程，`android hooking watch class_method com.example.xxx.jni.getkey` 触发并观察该 JNI 调用；作者 Android 10 真机上未闪退（watch 输出只显示 `Called com.example.xxx.jni.getkey()`，本身不给返回值）。随后在同一环境下用 frida 附加、对 native 导出 `Java_com_example_re11113_jni_getkey` 挂空 `Interceptor.attach` 再主动调用 `getkey()`，成功打印 `IV: Wf3DLups`、`Key: A8UdWaeq`，与 unidbg 及静态复算结果一致。
6. 若两条动态路线都不可用，退回静态分析：IDA 反编译 `getkey`，识别 S 盒初始化/KSA/取流（RC4 形态，密钥为硬编码字符串）与随后对结果前 8 字节按常量异或，可离线复算返回值；配合 `getiv` 的固定字符串完成后续解密。

## PoC

定位 NewStringUTF 非法入参（Frida）：

```javascript
function hook_newStringUTF() {
    Java.perform(function () {
        var addr = null;
        Process.enumerateModules().forEach(function (m) {
            if (addr) return;
            try {
                m.enumerateSymbols().forEach(function (s) {
                    if (!addr && s.name.indexOf("NewStringUTF") >= 0) {
                        addr = s.address;
                        console.log("found " + s.name + " in " + m.name + " @ " + addr);
                    }
                });
            } catch (e) {}
        });
        if (addr) {
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    console.log("NewStringUTF arg: " + args[1].readCString());
                }
            });
        }
    });
}
setImmediate(hook_newStringUTF);
```

unidbg 直调 JNI 静态方法（节选）：

```java
AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().build();
emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
VM vm = emulator.createDalvikVM(new File("target.apk"));
DalvikModule dm = vm.loadLibrary(new File("libSecret_entrance.so"), true);
dm.callJNI_OnLoad(emulator);
DvmClass c = vm.resolveClass("com/example/re11113/jni");
System.out.println(c.callStaticJniMethodObject(emulator, "getkey()Ljava/lang/String;").getValue());
System.out.println(c.callStaticJniMethodObject(emulator, "getiv()Ljava/lang/String;").getValue());
```

## 变体与关联

- 同一现象也可能由反调试/anti-hook 主动杀进程造成；区别点是崩溃点是否落在 `NewStringUTF`/JNI 边界，以及 logcat 是否给出非法 UTF-8 字节。先 hook `NewStringUTF` 再下结论。
- unidbg 黑盒调用本身是独立通用手法，见 `mobile-android-unidbg-jni-static-method-blackbox-call`（resolveClass + callJniMethod 系列）；本卡补充的是「真机/进程内 Frida 路线被 JNI 非法 UTF-8 阻断后，如何定位并切换到模拟执行」这一分支。
- 同一类「Java.use 直调 JNI getkey/getiv 取 DES 密钥」的成功路径见 `tools-frida-active-call-static-native-jni-key-iv-des`；本卡记录的是该路径在部分真机/CheckJNI 环境下必然闪退的失败分支与替代方案，两者互补。
- 若 native 侧返回的是 `byte[]` 而非 String，不会触发该 abort；优先考虑 hook 返回 byte[] 的 JNI 函数或直接读内存。
- 静态侧：`getkey` 常见形态是 RC4（256 字节 S 盒初始化、置换、取流）后再与前若干字节异或；识别出算法后可按常量密钥离线复算，不必与 JNI 崩溃问题纠缠。

## 检测与防御

- 应用侧防御：密钥材料不要以「非法 UTF-8 字节 + NewStringUTF」形式越过 JNI 边界；核心密钥与校验放服务端，客户端 native 只做不可逆变换；开启 CheckJNI 的调试包虽会崩溃暴露问题，但更应避免把敏感材料交给 Java 字符串。
- 检测（防护/取证视角）：监控 JNI `NewStringUTF` 非法 UTF-8 导致的 abort 日志、异常 frida-server/objection 附加行为、unidbg 特征（模拟内存布局、进程名、`/proc/self/maps` 异常）。
- 加固：反调试/反模拟可提高成本，但不能阻止离线仿真与静态还原；关键逻辑应结合服务端验证与完整性校验。
