---
id: code-analysis-reverse-obfuscation-ollvm-string-decrypt-timing-frida-dump
title: OLLVM 字符串混淆三形态识别（.init_array 启动解密/伪 std::string 名/运行时映射表解码）与 Frida 定点 dump
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ollvm-string-obfuscation-timing-identify-frida-dump
tags:
- reverse
- obfuscation
- ollvm
- string-encryption
- frida
- android
- jni
- init-array
- registernatives
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1042
  verified_at: '2026-12-10T12:18:03+08:00'
  notes: 对照原文与25张图片核对：三形态识别、init_array 加载、伪 std__string___ 名、byte_22E80 映射表解码与 JNI_OnLoad 明文 dump 均与图文一致；已修正 JNI_OnLoad 中方法名/格式化串为明文 strcpy 的表述
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ollvm-string-decrypt-timing-frida-dump/
draft: false
kb_aliases:
- OLLVM 字符串混淆
- .datadiv_decode
- datadiv_decode 导出表特征
- std__string___ 伪名解密函数
- 运行时字符串解密 mapping table
- byte_22E80 映射表异或解码
- JNI_OnLoad 栈上字符串解码
- Frida dump 解密后字符串
---

## 一句话结论

OLLVM 字符串混淆不止“导出表里出现 `.datadiv_decode` + `.init_array` 启动解密”一种形态：同一套编译期加密会演化出“解密函数伪装成 `std::string___<随机数>` 符号（64 位常见）”与“`.init_array` 只清缓冲区、真正解码内联在业务函数/JNI_OnLoad 里按次用 rodata 映射表异或”两种变体；先按解密时机分类，再用 Frida 在对应时机按“模块基址+偏移”读取目标缓冲区，即可还原全部明文。

## 原理

- **编译期替换**：OLLVM 字符串加密 Pass 把字符串常量替换为密文，同时生成解密例程。密文与解密 key 固化在 `.data`/`.rodata`，静态反编译只能看到乱码或映射表；明文只在运行时出现。
- **形态一：导出表可见 + 启动解密**。解密函数以 `.datadiv_decode<随机数>` 命名且出现在导出表，解密体是对目标数据块的逐字节 `^= key` 与 NEON 向量异或（如 `veorq_s8(stru_37010, 0x57…)`），函数地址被放进 `.init_array` 指针数组。动态链接器加载 `.so` 时先遍历执行 `.init_array`，早于 `JNI_OnLoad` 与任何 Java 调用，因此进程起来后字符串区任意时刻都是明文。看到导出表出现 `.datadiv_decode` 即可作为该混淆的特征。
- **形态二：隐藏导出 + 启动解密**。同一套解密逻辑被改名成 `std__string___<随机长数字>` 这类模仿 libc++ `std::string` 内部符号的名字，导出表里搜不到 `datadiv_decode`，但 `.init_array` 中仍能看到它；函数体结构不变（向量异或 + 逐字节 XOR，只是 key 不同，如 0xC6）。该伪装形态只在 64 位库中出现。
- **形态三：运行时按次解码**。`.init_array` 里只剩清零缓冲区的初始化函数（把目标 qword 数组写 0），不再有解密例程。真正的解码内联在使用点：`stringFromJNI` 每次调用执行 `byte_3E160[i] = byte_22E80[i + 21 - 18*(i/0x12)] ^ byte_22E80[i + 39]` 之类的表达式，用 `.rodata` 中一张字节映射表 `byte_22E80` 的两段异或生成明文写入输出缓冲；`JNI_OnLoad` 同样用映射表把类名 `com/example/hellojni/HelloJni`（解码到 `byte_3E195`）与签名 `(Ljava/lang/String;)Ljava/lang/String;`（解码到 `byte_3E1BA`）写入 qword/栈缓冲，方法名 `sign1` 与 sign1 中的格式化串 `%02x` 则为明文 `strcpy`，随后 `FindClass`/`RegisterNatives`。
- **为什么 Frida 可行**：加密只保护静态文件，运行时必然出现明文。形态一/二在进程启动后即可按“基址+偏移”读；形态三必须等解码代码执行后读（业务函数被调用过，或 hook 解码循环/JNI_OnLoad 后在返回点读栈缓冲）。动态注册的方法导出表无 `Java_` 符号，可用 `RegisterNatives` hook 把 `fnPtr` 换算成“模块+偏移”定位真实实现。

## 触发条件

- 目标 Android 原生库使用 OLLVM/字符串加密 Pass：导出表有 `.datadiv_decode*`、`.init_array` 中有可疑解密函数（向量 XOR/逐字节 `^=`），或业务函数内联按映射表异或的解码循环。
- JNI 方法可能通过 `JNI_OnLoad` + `RegisterNatives` 动态注册（导出表搜不到 `Java_...` 符号）。
- 设备已 Root/可注入（frida-server 或用可调试环境），目标未启用强反调试/反 Frida/完整性校验或已被绕过。

## 利用步骤

1. 静态初判：在 IDA 导出表搜 `datadiv_decode`；没有则 `Ctrl+S` 跳到 `.init_array` 段，逐个查看指针指向的函数——函数体呈 NEON `veorq_s8` 向量异或或大量逐字节 `byte_xxx ^= k` 的即为解密函数，并注意是否被改名成 `std__string___<数字>` 一类伪符号（64 位库）。
2. 记录解密目标偏移：从解密函数或使用点（如 `NewStringUTF(env, &stru_37010)`）的交叉引用取目标数据地址（如 `0x37010`、`0x37040`、`0x37060`）。
3. 形态一/二（启动解密）：附加进程后 `Module.findBaseAddress("libhello-jni.so")` 加偏移 `readCString()` 直接得到明文；同一套偏移可批量打印格式串、拼接片段等。
4. 形态三（运行时解码）：先触发业务逻辑（启动时 `stringFromJNI` 已被调用，欢迎串缓冲区已是明文，可直接 dump）；类名/签名等在 `JNI_OnLoad` 的栈缓冲中，hook `JNI_OnLoad` 在 `RegisterNatives` 调用前读取，或 hook 解码循环后再读。
5. 动态注册定位：hook `libart.so` 的 `RegisterNatives`，遍历 `JNINativeMethod` 数组打印 name/signature/fnPtr，用 `Process.findModuleByAddress(fnPtr)` 换算 `模块!偏移`，与 IDA 中实现函数对应（示例中 `sign1` 落在 `libhello-jni.so!0xe76c`）。
6. 对 dump 出的明文与运行时界面输出/算法中间值比对，确认还原正确后进入后续算法与签名逻辑分析。

## PoC

```javascript
// 形态一/二：启动解密后按 基址+偏移 打印明文
function print_str(addr){
    var base = Module.findBaseAddress("libhello-jni.so");
    if (base) {
        var addr_str = base.add(addr);
        console.log("addr", addr_str, "str", ptr(addr_str).readCString());
    }
}
// 进程启动、.init_array 已执行后调用：
// print_str(0x37010);  // => Hello from JNI ! Compiled with ABI arm64-v8a:
// print_str(0x37040);  // => %02x
// print_str(0x37060);  // => ojni/HelloJni
// 形态三：JNI_OnLoad 解码后的栈/数据缓冲
// print_str(0x3E195);  // => com/example/hellojni/HelloJni
// print_str(0x3E1BA);  // => (Ljava/lang/String;)Ljava/lang/String;
```

```javascript
// 枚举动态注册的 JNI 方法，把 fnPtr 换算成 模块!偏移
function hook_RegisterNatives() {
    var symbols = Module.enumerateSymbolsSync("libart.so");
    var addrRegisterNatives = null;
    for (var i = 0; i < symbols.length; i++) {
        var symbol = symbols[i];
        if (symbol.name.indexOf("art") >= 0 &&
            symbol.name.indexOf("JNI") >= 0 &&
            symbol.name.indexOf("RegisterNatives") >= 0 &&
            symbol.name.indexOf("CheckJNI") < 0) {
            addrRegisterNatives = symbol.address;
        }
    }
    if (addrRegisterNatives != null) {
        Interceptor.attach(addrRegisterNatives, {
            onEnter: function (args) {
                var class_name = Java.vm.tryGetEnv().getClassName(args[1]);
                var methods_ptr = ptr(args[2]);
                var method_count = parseInt(args[3]);
                for (var i = 0; i < method_count; i++) {
                    var name_ptr = Memory.readPointer(methods_ptr.add(i * Process.pointerSize * 3));
                    var sig_ptr = Memory.readPointer(methods_ptr.add(i * Process.pointerSize * 3 + Process.pointerSize));
                    var fnPtr_ptr = Memory.readPointer(methods_ptr.add(i * Process.pointerSize * 3 + Process.pointerSize * 2));
                    var name = Memory.readCString(name_ptr);
                    var sig = Memory.readCString(sig_ptr);
                    var find_module = Process.findModuleByAddress(fnPtr_ptr);
                    console.log("class:", class_name, "name:", name, "sig:", sig,
                        "fnPtr:", fnPtr_ptr, "module:", find_module.name,
                        "offset:", ptr(fnPtr_ptr).sub(find_module.base));
                }
            }
        });
    }
}
```

## 变体与关联

- 三种形态对照：导出表 `.datadiv_decode` + `.init_array` 启动解密（形态一）→ 伪 `std::string___` 名 + `.init_array` 启动解密，仅 64 位（形态二）→ `.init_array` 仅清零、映射表内联运行时解码（形态三）。判断依据是解密时机而非函数名。
- 静态还原变体：复现逐字节 XOR/向量异或或映射表两段异或的算法，用 IDAPython/Unicorn 本地批量还原，不依赖设备。
- 使用点变体：在 `NewStringUTF`、`strcmp`、`sprintf` 等使用处 hook 取明文；或 hook `JNI_OnLoad`/解码循环返回点读栈缓冲。
- 关联：[[code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution]]（OLLVM 编译期整体原理）、[[mobile-android-jni-registernatives-static-real-function-locate]]（动态注册定位）、[[mobile-android-jni-native-unicorn-emulation-constant-extraction]]（Unicorn 提取 native 常量）。

## 检测与防御

- 检测静态特征：导出表/`.init_array` 中成组的解密函数；`veorq_s8` 等向量异或后紧跟数据 XREF；`.rodata` 中疑似映射表被循环索引异或。
- 检测运行特征：Frida 注入痕迹、进程内存出现明文敏感串、`RegisterNatives` 注册名与导出表不一致。
- 防御：字符串延迟/按需解密并用后擦除，避免整块明文常驻；运行时派生密钥而非固化常量；strip 符号、混淆解密函数命名与调用路径；反调试/反 Frida/完整性校验；敏感逻辑下沉到服务端校验。
