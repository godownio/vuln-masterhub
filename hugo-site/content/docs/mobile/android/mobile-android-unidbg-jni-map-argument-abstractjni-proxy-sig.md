---
id: mobile-android-unidbg-jni-map-argument-abstractjni-proxy-sig
title: Unidbg 黑盒复现 App 请求 sig：Frida 定位 native getSigValue 入口与 int 参数来源，AbstractJni 代理 java.util.TreeMap 迭代补环境
type: scenario
domain: mobile
path: mobile/android
technique: unidbg-jni-map-argument-abstractjni-proxy
tags:
- android
- unidbg
- jni
- frida
- native
- emulation
- signature
- reverse-engineering
- treemap
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1075
  verified_at: '2026-12-11T19:49:26+08:00'
  notes: 已对照原文与23张图片核对；修正native返回值64位为66位hex（原文实测66字符）。jadx/Frida定位链、DefaultKeyWrap charCode求和、unidbg AbstractJni TreeMap代理均与原文一致；未在设备或unidbg复跑
url: /docs/mobile/android/mobile-android-unidbg-jni-map-argument-abstractjni-proxy-sig/
draft: false
kb_aliases:
- native 签名参数 unidbg 补环境
- JNI Map 参数代理
- java.util.TreeMap JNI 回调
- sigKey 字符码求和
- callObjectMethodV entrySet
---

## 一句话结论

当 App 的请求签名参数 sig 由 native 静态注册 JNI 方法（参数为 `Context`、`java.util.Map` 和一个 int）生成、算法不透明时，可以先用 Frida hook 该 native 方法确认入口与实际参数，并在 jadx 中回溯 int 参数的计算（本例为对固定串前 8 个字符的 charCode 求和，无随机数/时间戳，可视为固定值），再用 unidbg 加载 APK 与 so 直接调用该 JNI 方法；由于 native 侧会通过 JNI 回调遍历传入的 Map，必须在 AbstractJni 子类中覆写 `callObjectMethodV`/`callIntMethodV`/`callBooleanMethodV`，用 `ProxyDvmObject` 代理 `TreeMap.entrySet/iterator/next/getKey/getValue/size/hasNext`，即可黑盒输出与服务端一致的 sig。

## 原理

- **为什么搜 "sig" 搜不到**：签名参数由 Java 层组装参数 Map 后交给 native 库计算，Java 代码里只有方法名不含 sig 的 `Confusion.getSigValue(Context, Map, int)` native 声明；直接搜字符串或通用加解密 hook 都定位不到，需要从"其他请求参数在哪里生成"反向找到同一条请求组装链，再跟进到 native 声明。
- **Java 层的参数推导链**：业务代码 `m24962j(str, map)` 先调用 `m24960h(str, map)` 得到 int，把它以 `sigKey` 键放进 TreeMap，再与业务参数合并后调用 `Confusion` 单例的 `m23859a(Context, Map, i2)`，最终进入 native `getSigValue`。`m24960h` 的分支是：`userId > 0 && !TextUtils.isEmpty(str)` 时走 `DefaultKeyWrap.m24917b(str)`，否则走 `DefaultKeyWrap.m24916a(map.get("installId"))`。
- **int 参数的可复现性**：`DefaultKeyWrap` 内部类 `a` 的构造函数对传入串取前至多 8 个字符做 charCode 累加（空串时为常量 3），结果缓存在 `f29708b`，`m24919b()` 直接返回。累加不涉及随机数、时间戳或设备 API，因此同一个输入串永远得到同一个 int；实测 `a()` 的入参是一个 Base64 串，解码后形如 `用户ID:32位哈希`，该串本身在某账号下稳定，故 i2 可作为固定值复用（重装后的不同取值来自另一条 installId 分支的输入不同，而不是随机数）。
- **native 侧行为**：IDA 反编译 `getSigValue(JNIEnv*, jclass?, jobject map, int i2)` 可见其通过 `GetObjectClass/GetMethodID/CallObjectMethod` 依次调用 Map 的 `entrySet()`、`size()`、`iterator()`、`hasNext()`、`next()`、`Map$Entry.getKey()/getValue()`，期间调用 `time(0)` 并把时间戳纳入签名数据，再把各键值与设备参数拼成字符串，用 `MessageDigest.getInstance("SHA224")` 的 `digest(byte[])` 计算摘要，最后 `NewStringUTF` 返回 hex 字符串。unidbg verbose 日志完整展示了这条 JNI 调用序列与最终 66 位 hex 返回值。
- **为什么要在 unidbg 里补集合环境**：unidbg 的 DalvikVM 只提供 JNI 骨架，native 代码对 `java.util.TreeMap`/`Set`/`Iterator`/`Map$Entry` 的实例方法回调默认没有实现，会抛 `UnsupportedOperationException` 导致 native 崩溃。需要在继承 `AbstractJni` 的类中覆写 `callObjectMethodV`、`callIntMethodV`、`callBooleanMethodV`：用 `dvmObject.getValue()` 取出真实挂载的 Java 对象（底层用 `TreeMap<String,String>` 承载），按签名分别返回 `entrySet()`/`iterator()`/`next()` 的结果、`size()`/`hasNext()` 的布尔/整数值，并用 `ProxyDvmObject.createObject` 包装 Entry 的 key/value，使 native 侧能继续回调 `getKey()/getValue()`。
- **黑盒的边界**：unidbg 跑通的是"给定 Map 与 int 的当前输入 → sig"这一函数级映射，并没有还原哈希拼接细节；若服务端把 sig 与时间戳、一次性 nonce、登录态强绑定，仍需按协议复刻这些变量（本例 native 内部取了当前时间，需要注意时间窗口）。该方法适用于爬虫/发包测试等需要批量生成与服务端兼容签名参数的场景。

## 触发条件

- 目标请求带 native 生成的签名参数（如 sig），Java 层只负责组装参数 Map 并调用 native 方法。
- native 方法为静态注册（`Java_...` 导出或可从 Java 声明直接 `callJniMethodObject`/`callStaticJniMethodObject` 调用），签名形如 `getSigValue(Landroid/content/Context;Ljava/util/Map;I)Ljava/lang/String;`。
- native 方法会通过 JNI 回调操作传入的 Java 集合（Map/List/Set/Iterator），需要 unidbg 侧提供对应代理实现。
- 能获取 APK 与目标 so（本例 `libconfusionzh-lib.so`），且 so 未做针对 unidbg 的强反模拟；本地有 unidbg 工程与匹配系统库（如 `AndroidResolver(23)`）。
- 设备侧有 root + Frida 用于确认入口、参数与真机返回值对照。

## 利用步骤

1. 抓包确认签名参数（如 sig）随请求变化、其他参数固定，判定 sig 为客户端生成。
2. jadx 搜索参数名/相邻参数（如 pmd5）的组装位置，跟进到 native 方法声明（本例 `com.zongheng.reader.confusion.Confusion.getSigValue`，静态块 `System.loadLibrary("confusionzh-lib")` 指明目标 so）。
3. 用 Frida hook 该 native 方法，打印三个实参：Context、Map 内容与 int 值；确认 Map 键集合（设备/业务参数）与 int 的实际取值。
4. 在 jadx 中回溯 int 参数计算链（`sigKey → DefaultKeyWrap.a(str)`），确认它只与传入字符串相关、无随机因素；对传入的 Base64 串解码核对内容，得出"该 int 可固定复用"的结论。
5. 用 IDA 加载 so，反编译 `getSigValue`，确认它遍历 Map、取时间戳并用 SHA-224 生成 hex 签名，明确 unidbg 调用需要补哪些 Java 集合回调。
6. 搭 unidbg 骨架：`AndroidEmulatorBuilder.for64Bit().setProcessName(包名).build()`、`AndroidResolver(23)`、`createDalvikVM(apk)`、`setJni(this)`、`loadLibrary(so, true)` 并 `callJNI_OnLoad`。
7. 在 Java 侧构造与抓包一致的 `TreeMap<String,String>`（含 did/installId/设备参数等），用 `ProxyDvmObject.createObject(vm, map)` 或 `vm.resolveClass("java/util/TreeMap")` 挂载，然后 `callStaticJniMethodObject(emulator, "getSigValue(Landroid/content/Context;Ljava/util/Map;I)Ljava/lang/String;", mapObject, context, i2)`。
8. 按报错补环境：继承 `AbstractJni`，实现 `java/util/TreeMap->entrySet()`、`TreeMap$EntrySet->iterator()`、`Iterator->next()`、`Map$Entry->getKey()/getValue()`、`TreeMap->size()`、`Iterator->hasNext()` 等分支，用 `ProxyDvmObject` 包装返回对象；`java.security.MessageDigest` 的 `getInstance("SHA224")/digest` 由 unidbg JNI 层透传，无需自己实现。
9. 运行至输出 66 位 hex sig 且进程正常退出；与真机/抓包的同参数 sig 对照，必要时调整时间戳或补更多 Map 键。
10. 将 sig 生成封装为本地服务/脚本，与抓包参数组合重放请求验证。

## PoC

Frida 确认 native 入口与参数（节选）：

```javascript
Java.perform(function () {
    var Confusion = Java.use("com.zongheng.reader.confusion.Confusion");
    Confusion.getSigValue.overload('android.content.Context', 'java.util.Map', 'int')
        .implementation = function (ctx, map, i2) {
            console.log("map=", map, "i2=", i2);
            return this.getSigValue(ctx, map, i2);
        };
});
```

unidbg 调用与集合代理（节选，unidbg 0.9.x）：

```java
public class Sig extends AbstractJni {
    AndroidEmulator emulator;
    VM vm;
    DvmClass confusion;

    public Sig() {
        emulator = AndroidEmulatorBuilder.for64Bit().setProcessName("com.zongheng.reader").build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
        vm = emulator.createDalvikVM(new File("target.apk"));
        vm.setJni(this);
        vm.setVerbose(true);
        emulator.getSyscallHandler().addIOResolver(this);
        DalvikModule dm = vm.loadLibrary(new File("libconfusionzh-lib.so"), true);
        dm.callJNI_OnLoad(emulator);
        confusion = vm.resolveClass("com.zongheng.reader.confusion.Confusion");
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> obj, String signature, VaList vaList) {
        switch (signature) {
            case "java/util/TreeMap->entrySet()Ljava/util/Set;":
                return ProxyDvmObject.createObject(vm, ((TreeMap<?, ?>) obj.getValue()).entrySet());
            case "java/util/TreeMap$EntrySet->iterator()Ljava/util/Iterator;":
                return ProxyDvmObject.createObject(vm, ((Set<?>) obj.getValue()).iterator());
            case "java/util/TreeMap$EntryIterator->next()Ljava/lang/Object;":
                return ProxyDvmObject.createObject(vm, ((Iterator<?>) obj.getValue()).next());
            case "java/util/Map$Entry->getKey()Ljava/lang/Object;":
                return ProxyDvmObject.createObject(vm, ((Map.Entry<?, ?>) obj.getValue()).getKey());
            case "java/util/Map$Entry->getValue()Ljava/lang/Object;":
                return ProxyDvmObject.createObject(vm, ((Map.Entry<?, ?>) obj.getValue()).getValue());
        }
        return super.callObjectMethodV(vm, obj, signature, vaList);
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> obj, String signature, VaList vaList) {
        if ("java/util/TreeMap->size()I".equals(signature)) {
            return ((TreeMap<?, ?>) obj.getValue()).size();
        }
        return super.callIntMethodV(vm, obj, signature, vaList);
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> obj, String signature, VaList vaList) {
        if ("java/util/TreeMap$EntryIterator->hasNext()Z".equals(signature)) {
            return ((Iterator<?>) obj.getValue()).hasNext();
        }
        return super.callBooleanMethodV(vm, obj, signature, vaList);
    }

    public String getSign() {
        TreeMap<String, String> map = new TreeMap<>();
        map.put("apn", "wlan");
        map.put("appId", "ZHXXS");
        map.put("installId", "1b4d2393bc87a2c97819c4e318518a6d");
        map.put("sigKey", "566");   // 与 int 参数同源
        // ... 其余与抓包一致的键值
        return confusion.callStaticJniMethodObject(emulator,
                "getSigValue(Landroid/content/Context;Ljava/util/Map;I)Ljava/lang/String;",
                ProxyDvmObject.createObject(vm, map),
                vm.resolveClass("android/content/Context").newObject(null),
                566).getValue().toString();
    }
}
```

原文实测该流程跑通，输出 `08712b1713836dc6e97253769ed2627999a690a68b63ed5c61bbd582b826f6782e`，进程 exit code 0；本卡不运行样本。

## 变体与关联

- 变体（参数形态）：native 方法参数可能是 `Object` 承载的 HashMap/List，代理时按实际类名与接口签名（`java/util/HashMap->keySet()`、`java/util/List->get(I)` 等）逐一补 `callObjectMethodV`/`callIntMethodV`。
- 变体（动态注册）：so 用 `JNI_OnLoad + RegisterNatives` 注册时，先用 Frida hook RegisterNatives 定位真实函数与签名，再按 [[mobile-android-unidbg-dynamic-jni-registernatives-abstractjni]] 的流程调用。
- 变体（算法可还原）：若 native 函数不大，可直接阅读源码还原拼接与 SHA-224 流程，在本地/python 复刻签名，摆脱 unidbg 依赖；unidbg 黑盒只适合快速出结果。
- 变体（时间戳/一次一签）：native 内部取当前时间或有 nonce 时，注意 unidbg 的时钟与真实时间偏差，并按协议补充对应字段。
- 关联：[[mobile-android-unidbg-jni-static-method-blackbox-call]]（静态注册 unidbg 黑盒调用的基础流程）、[[mobile-android-unidbg-dynamic-jni-registernatives-abstractjni]]（设备字段补环境）、[[mobile-android-sig3-unidbg-trace-crc32-whitebox-aes-hmac]]（unidbg trace 定位算法）、[[mobile-android-sign-treemap-salts-both-ends-md5-uppercase]]（Java 层 TreeMap+盐值签名的另一种形态）。

## 检测与防御

- 服务端：签名参数应绑定时间戳/一次性 nonce/会话并做频率与设备一致性校验，避免固定设备参数 + 固定 int 可长期重放；对同一 sig 的重复使用做去重。
- 客户端：native 签名只提高分析成本；可加入反调试/反模拟检测（Unidbg 内存布局、进程名、`/proc/self/maps`、JNI 调用栈）、对关键参数做完整性校验。
- 检测信号：同一账号短时间出现不同 installId/did 组合、同一 sig 跨请求复用、签名时间戳窗口异常、请求参数与真实设备画像不符。
- 边界：unidbg 补环境只能复现本地可模拟的逻辑；服务端持有的密钥、设备证明与行为风控无法绕过，结论应结合抓包与服务端响应验证。
