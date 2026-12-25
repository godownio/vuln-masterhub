---
id: mobile-android-frida-defineclass-hook-dex-memory-dump
title: 网易易盾等整体壳无 Frida 检测时：hook ART ClassLinker::DefineClass 逐类加载内存 dump dex 供 jadx 审计
type: scenario
domain: mobile
path: mobile/android
technique: frida-defineclass-hook-memory-dex-dump
tags:
- mobile
- android
- reverse
- unpacking
- frida
- hook
- dex
- art
- hardening
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T12:57:22+08:00'
  notes: 已对照原文20张图核对：网易易盾整体壳、无Frida检测、Frida16.1.4枚举libart符号命中ClassLinker::DefineClass 0x746438bc58、args5取DexFile按+ptrSize/+2ptrSize读base/size、按dex magic落盘class.dex至class13.dex均与原文一致；脚本为Android9签名但在Android10实测命中，卡已注明版本边界
url: /docs/mobile/android/mobile-android-frida-defineclass-hook-dex-memory-dump/
draft: false
kb_aliases:
- DefineClass 脱壳
- ClassLinker dump dex
- Frida 内存脱壳
- libart enumerateSymbols DefineClass
- 网易易盾脱壳
- 加固 App dump dex
---

## 一句话结论

对网易易盾等整体壳、且无 Frida 检测的 Android App，attach Frida 后枚举 `libart.so` 符号定位 `art::ClassLinker::DefineClass` 并 `Interceptor.attach`，在 onEnter 里从第 6 个参数（DexFile）读出内存中 dex 的 base/size（`base` 在 `+pointerSize`、`size` 在 `+2*pointerSize`），按 `dex\n` magic 校验后逐份写入 `/data/data/<pkg>/files/` 下，操作 App 触发壳加载真实 dex 后拉回文件、jadx 反编译即可审计业务代码。

## 原理

- **壳的运行时行为**：整体壳在启动后解密、释放真实 dex，并通过 ART 的 `ClassLinker::DefineClass(Thread*, const char*, Handle<ClassLoader>, const DexFile&, ...)` 把每个类连同其所属 DexFile 交给运行时；DexFile 对象在内存中保存着已解密的 dex 起始指针与长度（`begin_` 紧跟 vtable/对象头，`size_` 在其后一个指针处），因此 hook 该函数即可拿到所有被加载 dex 的原始字节。
- **符号定位**：`Process.findModuleByName("libart.so")` + `enumerateSymbols()`，用 `ClassLinker`、`DefineClass`、`Thread`、`DexFile` 四段子串匹配符号（不同 Android 版本 DefineClass 签名有差异，按名模糊匹配比写死完整 mangled name 稳），匹配到即取 `symbol.address`。
- **参数布局**：脚本取 `args[5]` 作为 DexFile 引用；`ptr(dexFile).add(Process.pointerSize).readPointer()` 为 `begin_`，`ptr(dexFile).add(Process.pointerSize * 2).readUInt()` 为 `size_`（依据 ART DexFile 结构布局，原文脚本注释明确指出这两处偏移）。
- **落盘**：读 `base` 处字符串，以 `dex` 开头才写入；路径用 `/proc/self/cmdline` 取当前包名，拼 `/data/data/<pkg>/files/dump_dex_<pkg>/classN.dex`，用 Frida `File` 写盘（脚本内自行 mkdir/chmod）。
- **为什么整体壳也适用**：静态形态被加密不影响运行时必须把明文 dex 交给 ART；该手法挂在公共运行时函数上，与壳的具体加密方式无关。前提是 Frida 能注入且壳未检测 Frida。
- **版本与边界**：实例环境为 Pixel 2 Android 10、Frida 16.1.4；脚本按 Android 9 的 DefineClass 签名编写，但在 Android 10 上按符号子串仍命中并成功 dump（class.dex 至 class13.dex）。Android 高版本若 DefineClass 参数顺序/数量变化，需要按实际符号与寄存器/参数重新确认 DexFile 位置。

## 触发条件

- 目标 App 有加固（如网易易盾整体壳），但未启用 Frida 检测，或检测已被绕过；Frida 可 attach/spawn。
- App 启动或使用过程中会动态加载真实业务 dex（整体壳必然如此）。
- 能以 App 进程权限写入其私有目录（Frida 脚本运行在 App 上下文，天然满足）。

## 利用步骤

1. 识别加固类型（APKiD/开发者助手查看等，见既有加固识别/脱壳卡）；确认无 Frida 检测后再用本手法。
2. 编写 Frida 脚本：枚举 `libart.so` 符号，匹配 `ClassLinker`+`DefineClass`+`Thread`+`DexFile`，attach 后按上述偏移读 base/size，magic 为 `dex` 则写盘。
3. `frida -U -p <pid> -l dump_dex.js`（或 spawn 模式）运行脚本，出现 init hook success 后操作 App（登录、切换页面等）触发壳加载尽可能多的 dex。
4. `adb pull /data/data/<pkg>/files/dump_dex_<pkg>/` 拉回全部 classN.dex（需 root 或 run-as）。
5. jadx 批量反编译，先确认能搜到业务类与字符串，再继续协议/漏洞分析。

## PoC

```javascript
// 核心逻辑（最小化）：匹配符号 + 读 DexFile 的 begin_/size_ 并落盘
var libart = Process.findModuleByName("libart.so");
var n = 0;
libart.enumerateSymbols().forEach(function (s) {
  if (s.name.indexOf("ClassLinker") >= 0 && s.name.indexOf("DefineClass") >= 0 &&
      s.name.indexOf("Thread") >= 0 && s.name.indexOf("DexFile") >= 0) {
    Interceptor.attach(s.address, {
      onEnter: function (args) {
        var dexFile = args[5];
        var base = ptr(dexFile).add(Process.pointerSize).readPointer();
        var size = ptr(dexFile).add(Process.pointerSize * 2).readUInt();
        if (ptr(base).readCString().indexOf("dex") === 0) {
          var p = "/data/data/com.example.app/files/dump_dex/class" + (n++) + ".dex";
          var f = new File(p, "wb");
          if (f) { f.write(ptr(base).readByteArray(size)); f.close(); }
        }
      }
    });
  }
});
```

```text
# 原文实例输出（苏e行 com.bwton.szfreego，Pixel 2 / Android 10 / Frida 16.1.4）
_ZN3art11ClassLinker11DefineClassEPNS_6ThreadEPKcmNS_6HandleINS_6mirror11ClassLoaderEEERKNS_7DexFileERKNS9_8ClassDefE 0x746438bc58
[dump dex]: /data/data/com.bwton.szfreego/files/dump_dex_com.bwton.szfreego/class.dex
... class2.dex ... class13.dex
```

## 变体与关联

- 变体：Android 高版本 DefineClass 签名变化时，可改查 `OpenMemory`/`DexFile::OpenMemory` 或直接使用 frida-dexdump（遍历已加载 DexFile 的成熟工具）；壳有 Frida 检测时先做反检测绕过（见 Frida 反调试绕过卡）。
- 变体：也可以 hook `DexClassLoader`/`BaseDexClassLoader` 在 Java 层找 dex，但对整体壳通常拿不到已解密的完整 dex，native DefineClass 更靠近加载点。
- 关联：[[mobile-android-packer-apkid-frida-dexdump-jadx]]（加固识别 + frida-dexdump 的通用脱壳流程）；[[mobile-android-360-hardening-fundex-lsposed-dump]]（frida-dexdump 被检测时的替代）；[[mobile-android-reflection-master-xposed-dex-dump]]（Xposed 反射大师 dump classes.dex）；[[tools-frida-enumerate-classloaders-dexclassloader-hook]]（Java 层枚举 ClassLoader 找 dex）；[[mobile-android-szfreego-login-rsa-md5-aes-ecb-header-aes-key]]（本手法产出的 dex 用于该 App 登录协议逆向）。
- 边界：壳在 native 层自解密并直接 `mmap` 执行、绕过 DefineClass 的极端情况需换用内存扫描（FART/frida-dexdump 的暴力搜索）；Frida 检测强或有 ptrace 保护时本手法不成立。

## 检测与防御

- 防守方：加固壳启用 Frida/root 检测（扫描 `/proc/<pid>/maps`、frida-server 端口、线程名、inline hook 痕迹），关键 dex 加载前后做完整性校验；对 DefineClass 等 ART 关键函数做校验或反 hook。
- 检测特征：应用进程内存中出现可读 `dex\n` 魔数页面、应用私有目录出现 classN.dex 一类新文件、Frida 默认端口与线程特征。
- 对分析方：hook DefineClass 在启动期调用频繁、日志量大，先确认注入与符号命中再操作界面；dump 后尽快关闭 hook 降低卡顿与被检测概率。
