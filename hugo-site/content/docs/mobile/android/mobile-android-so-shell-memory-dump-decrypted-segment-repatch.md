---
id: mobile-android-so-shell-memory-dump-decrypted-segment-repatch
title: SO 壳 JNI_OnLoad 加密的绕过：加载后从内存 dump 已解密代码段，回填原 so 让 IDA 解析 PLT/GOT 重定位
type: scenario
domain: mobile
path: mobile/android
technique: so-shell-memory-dump-decrypted-segment-repatch-relocation
tags:
- android
- so
- elf
- unpacking
- memory-dump
- ida
- idc
- jni-onload
- relocation
- plt
- got
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:20:24+08:00'
  notes: 已对照原文与33张图逐张核对：乐固/StubShell 3.0（libshella-3.0.0.0.so，Android 4.4 Dalvik）脱壳历程，本卡手法/参数/弹窗文本/地址与图文一致；dedup 仅自身 exact 重复，其余为 related(new)；标题别名正文无比赛名；domain=mobile=path 首段；无 sources 字段无 CVE；原文仅描述测试环境未声明受影响版本，affected_versions 省略。
url: /docs/mobile/android/mobile-android-so-shell-memory-dump-decrypted-segment-repatch/
draft: false
kb_aliases:
- 内存 dump 解密 so
- 回填解密段修复 so
- JNI_OnLoad 解密绕过
- PLT GOT 重定位 IDA 解析
- dump 已解密 so 文件
- init_array 解密后内存 dump
---

## 一句话结论

对把 `JNI_OnLoad` 等代码页加密、在 `init_array` 中解密后再调用的 SO 壳（本例 libshella-3.0.0.0.so，解密范围为 0x1000 起 0x2AB4 字节），可以不走“逆解密算法”路线：动态调试到解密完成后，用 IDC 脚本从内存把已解密的 so 区间（示例 0x75FFD000 起 32768 字节）dump 下来；但内存里的 PLT/GOT 项已被 linker 重定位改写，IDA 静态看不到导入函数地址，需把 dump 出的解密区段按相同偏移覆盖回原始 so 文件，IDA 重新打开即可识别 PLT/GOT 中的第三方函数（memset、system_property_get 等）。

## 原理

- **壳的分层设计**：so 导出表里有 `JNI_OnLoad`（地址 0x274C），但该段字节被加密；`init_array` 里的初始化函数在 `JNI_OnLoad` 被 `dvmLoadNativeCode` 调用前运行，把 `0x1000` 起 `0x2AB4` 字节就地解密（覆盖 0x274C 的 JNI_OnLoad），之后才调用真正的初始化逻辑。因此“从 init_array 的伪代码看懂算法再写解密脚本”只是路径之一。
- **内存 dump 的可行性**：so 加载完成后，内存中的代码段就是解密后的明文；用动态调试器/IDA 读内存即可得到解密代码。要注意 ELF 的 section header table 不会被 loader 装载进内存（loader 只用 program header），所以内存 dump 只有段镜像没有节表——这正是要把 dump 数据回填到原 so（保留原文件节头）而非直接用 dump 当 so 的原因。
- **为什么要回填原 so**：内存中的导入跳转表已被重定位——第一次调用第三方函数时 PLT 条目跳到解析代码，把实际函数地址写进 GOT（如 `off_3FB8` 处从 `DCD 0xCAD04C30` 变成 `__imp_memset`），静态文件里这些位置是重定位前的数据/相对偏移，IDA 无法直接识别。把解密的 0x1000–0x2AB4 区段覆盖回原 so 同样文件偏移后，IDA 的 import/GOT 解析就能正常对应到符号。
- **为什么成立**：壳只在磁盘文件里加密代码段，运行时必须解密；解密后的代码与原始未加密代码段等价（同样文件偏移），回填后静态视图与运行视图一致；重定位是 loader 在内存中做的额外改写，回填只取“解密段原始明文”，不涉及重定位值。
- **边界**：需要能把 so 加载到内存并停到解密之后（动态调试/注入）；若壳在运行时再次自修改/校验内存或解密段跨越可执行/数据段不同偏移，回填需按 segment 的 vaddr-offset 映射逐段计算。

## 触发条件

- Android so 壳把 JNI_OnLoad/代码段加密并在 `init_array`（或 constructor）中运行时解密；解密范围可从 init_array 伪代码读出（本例 0x1000 起 0x2AB4）。
- 能动态调试目标进程（IDA + android_server 等），或能把 so 加载到模拟器/真机内存。
- 原 so 文件存在（用于回填与保留节头）；解密段对应文件偏移（PIE so 中通常在文件 0x1000 附近）。

## 利用步骤

1. 先按 [[mobile-android-elf-anti-ida-section-header-repair]] 处理反 IDA 节头破坏；用 IDA 找到 `init_array`（如 0x3E84 → `DCD sub_944`）并读伪代码，确认解密起点与长度（0x1000，0x2AB4）。
2. 动态调试/附加目标，在 `init_array` 解密完成之后（或 `JNI_OnLoad` 调用前）暂停；用 `Ctrl+S` 查看 so 的 segment 边界，记下内存基址与长度（示例 0x75FFD000，32768）。
3. 执行 IDC 脚本把该内存区间 dump 到文件。
4. 将 dump 中解密段的字节按文件偏移覆盖回原始 so（注意保留原 ELF header/section header/program header；示例是 0x1000–0x2AB4 区段）。
5. 用 IDA 重新打开修复后的 so：`JNI_OnLoad` 明文可见，PLT/GOT 中 `__imp_memset`、`__imp__system_property_get`、`__imp_atoi`、`__imp_open` 等符号可被识别，可继续静态分析。
6. 如出现 `dword_4008 = i; return sub_898();` 之类（so 基址写回全局变量），说明已能进入真实 JNI_OnLoad 逻辑。

## PoC

```c
// IDA IDC：dump 内存中已解密的 so（地址/长度按实际修改）
static main()
{
    auto i,fp;
    fp = fopen("d:\\dump","wb");
    auto start = 0x75FFD000;
    auto size = 32768;
    for(i=start;i<start+size;i++)
    {
        fputc(Byte(i),fp);
    }
}
```

（dump 后需手工/脚本把解密段（0x1000–0x2AB4）按文件偏移回填到原 so，再 IDA 打开。）

## 变体与关联

- **静态逆算法路线**：[[mobile-android-so-shell-init-array-jni-onload-decrypt]]、[[mobile-android-so-shell-tail-config-inflate-block-decrypt]]（libshella 3.0.0.0.so 的 init_array 自解密与尾部附加段 inflate 解密）。
- **同类 so 脱壳**：[[mobile-android-encrypted-so-runtime-dlopen-extraction]]（App 自己解密落盘后从 /data/data 提取）、[[mobile-android-shell-so-embedded-elf-carve-extract-dat]]（静态 carve 内嵌 ELF）、[[code-analysis-reverse-unpacking-modified-upx-elf-idc-segment-dump]]（UPX ELF 按 program header IDC dump 段）。
- **关联**：[[mobile-android-elf-anti-ida-section-header-repair]]（反 IDA 节头破坏的修复）；[[mobile-android-jni-registernatives-static-real-function-locate]]（registerNatives 解析，原文后续用于定位 5 个本地方法）。
- **变体**：从内存 dump 后反汇编（节头缺失，靠 program header）；用 Frida `Memory.readByteArray`/`frida-dump` 代替 IDC；解密算法可写成脚本批量解密（不必调试）。
- **边界**：只绕过代码页加密，壳的 JNI_OnLoad 二次解密/尾部数据解密流程仍需继续分析（见关联卡）；ART/Android 版本差异不影响 ELF 层做法。

## 检测与防御

- 加固方：代码页加密只能提高静态门槛，无法阻止内存 dump；可加入内存完整性校验、解密后重新加密（按需解密）、对调试器/内存读取检测。
- 分析方：优先试“加载后内存 dump + 回填原 so”，比逆自定义解密算法省时；dump 时注意 ELF 节头不在内存中。
- 弱化风险：避免把关键逻辑放在单一可整体解密的连续区段；对静态回填做校验可检测文件篡改。
