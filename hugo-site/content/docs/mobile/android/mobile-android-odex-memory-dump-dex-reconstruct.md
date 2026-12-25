---
id: mobile-android-odex-memory-dump-dex-reconstruct
title: 从内存 ODEX 还原 DEX：dex magic 定位 + dump 0xE0 DEX 头 + ODEX 基址/dex 偏移计算 + 010 Editor 拼接替换头部
type: scenario
domain: mobile
path: mobile/android
technique: odex-memory-dump-dex-header-reconstruct
tags:
- android
- dex
- odex
- dalvik
- unpacking
- memory-dump
- ida
- idc
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:20:21+08:00'
  notes: 已对照原文与33张图逐张核对：乐固/StubShell 3.0（libshella-3.0.0.0.so，Android 4.4 Dalvik）脱壳历程，本卡手法/参数/弹窗文本/地址与图文一致；dedup 仅自身 exact 重复，其余为 related(new)；标题别名正文无比赛名；domain=mobile=path 首段；无 sources 字段无 CVE；原文仅描述测试环境未声明受影响版本，affected_versions 省略。
url: /docs/mobile/android/mobile-android-odex-memory-dump-dex-reconstruct/
draft: false
kb_aliases:
- ODEX 内存 dump DEX
- Dalvik odex 脱壳
- dex magic 内存搜索
- dump header.dex
- DEX 偏移计算 0x28
- 010 Editor select Range 替换 dex 头
---

## 一句话结论

Dalvik（4.4）加固 App 在 `load` 时把 DEX 头（前 0xE0=224 字节）解密到内存再按 ODEX 加载；脱壳时在内存中搜索 DEX magic `64 65 78 0a 30 33 35` 定位 DEX 头并 dump 0xE0 字节，读偏移 0x20 处的 `file_size`，从 `/proc/<pid>/maps` 取 ODEX 内存基址（示例 0x750DD000），按 ODex 内 dex header 的 `data_off`（a1+0x6C）/`data_size`（a1+0x68）算出 dex 偏移，DEX 内存地址 = ODex 基址 + dex 偏移 + 0x28（0x28 为 odex 内嵌 dex 头起始偏移），dump `file_size` 长度后把 dump 头部与主体拼接（010 Editor 用 Select Range 用正确头部替换错误头部），得到 jadx 可直接反编译的 `classes.dex`。

## 原理

- **为什么不能直接从磁盘拿 DEX**：加固壳把业务 DEX 加密存放，运行时在 native `load` 里解密头部到内存后交给 Dalvik，进程内存中的 DEX 头才是明文（`img/32` 中 `mencpy(v8128, DexFile..., 224)` 即把解密后的前 224 字节 DEX 头写入内存）。
- **dex magic 定位**：DEX 文件头以 `dex\n035\0` 开头（十六进制 `64 65 78 0a 30 33 35`），在进程内存中可以此 magic 快速定位已解密的 DEX 头；DEX header 偏移 0x20 是 `file_size`（整份 DEX 的长度），拿到长度后即可确定要 dump 的范围。
- **ODEX 结构**：Dalvik 的 ODEX 文件在 DEX 前有一个 `DexOptHeader`（`dey\n036` magic），其大小为 0x28（40 字节），后面才是内嵌的 DEX；所以运行时 DEX 头地址 = ODex 基址 + dex 偏移 + 0x28（原文图中的 `sub_76046C30(odex_baseAddr + 0x28)` 即取该指针）。原文还给出从 ODex 头读 `data_off`/`data_size`（a1+0x6C / a1+0x68）算出真实 dex 文件偏移（示例值 278528 = 0x44000）的方法——原文该处表述较简略，以文中“内存地址 = ODex基址 + dex偏移 + 0x28”的结论为准。
- **为什么要把头与主体分开拼**：内存 dump 出来的整段数据里 DEX 头可能在原生代码中被单独解密/改写（`0xE0` 字节），与后续 body 的来源/偏移不一致；直接按内存 dump 拼出的文件头字段（`file_size`、`data_off` 等）可能是错误的。做法是：单独 dump 正确解密后的 `0xE0` 字节 DEX 头（header.dex），再 dump 从 DEX 头之后（去除前 0xE0 字节）的剩余数据，用 010 Editor 的 Select Range 把错误头替换为正确头，即得到完整 `classes.dex`（原文 jadx 打开 header.dex 成功反编译出真实业务类）。
- **为什么在 Dalvik 4.4 上成立**：该环境 ODEX 格式固定（`DexOptHeader` 0x28 字节、内嵌 DEX 头）、内存中 DEX 以明文/解密后形式存在；ART 或更高版本 dex 2oat/oat 格式不同，需换用对应方法（如 Frida DefineClass hook dump）。

## 触发条件

- 目标为 Android 4.4（Dalvik）加固 App（原文为乐固/StubShell 类壳 + libdvm.so）。
- 可动态调试/附加进程并读取内存（IDA 连接 `android_server`、gdb 等）；能获取 `/proc/<pid>/maps` 中 ODEX 映射或直接搜内存 magic。
- 壳在 `load` 中动态解密 DEX 头到内存；进程运行后 DEX 已解密加载。

## 利用步骤

1. 在壳的 native `load` 下断点，确定 ODEX 内存基址（原文寄存器 `R1 = data@app@com.warmcar.nf.x.1.apk@classes.dex:75DD000`，即基址 0x750DD000）。
2. 在内存中搜索 `64 65 78 0a 30 33 35` 定位 DEX 头，读取偏移 0x20 的 `file_size`；或按公式用 ODex 基址 + dex 偏移 + 0x28 求 DEX 头地址（原文 `sub_76046C30(odex_baseAddr + 0x28)`，offset 示例 0x44000）。
3. 用 IDC 脚本 dump 解密后的 0xE0 字节 DEX 头到 `header.dex`（`begin=0x74fd7000, len=0xe0`）。
4. 用 IDC 脚本 dump 整段 ODEX 内存（`0x74fd7000`–`0x75b2f000` 到 `dump.odex`），按 `file_size` 截取 DEX 数据。
5. 去除 dump 数据中的前 `0xE0` 字节，把 `header.dex` 的 0xE0 字节头与剩余 body 拼接；或在 010 Editor 里用 `Ctrl+Shift+A`（Select Range）把正确 DEX 头替换到 dump 文件头部。
6. 保存为 `classes.dex`，用 jadx 打开验证（原文图 33 成功显示 `MainActivity` 等真实业务类）。

## PoC

```c
// IDA IDC：dump 解密后的 DEX 头（0xE0 字节）
static main(void)
{
    auto fp, begin, end, ptr;
    fp = fopen("d:\\header.dex", "wb");
    begin = 0x74fd7000;
    len = 0xe0;
    for ( ptr = begin; ptr < begin+len; ptr ++ )
        fputc(Byte(ptr), fp);
}
```

```c
// IDA IDC：dump 整个 ODEX 内存区间
static main(void)
{
    auto fp, begin, end, ptr;
    fp = fopen("d:\\dump.odex", "wb");
    begin = 0x74fd7000;
    end = 0x75b2f000;
    for ( ptr = begin; ptr < end; ptr ++ )
        fputc(Byte(ptr), fp);
}
```

（地址 0x74fd7000/0x75b2f000/0x750DD000 为原文测试环境示例值，实际需按目标进程重新计算；010 Editor 中用 `Ctrl+Shift+A` → Select Range 替换 DEX 头。）

## 变体与关联

- **同文前置**：[[mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass]]（免重打包开调试 + 绕 isDebuggerConnected，才能断到 load）。
- **同类 DEX 内存 dump 手法**：[[mobile-android-frida-defineclass-hook-dex-memory-dump]]（ART DefineClass hook）、[[mobile-android-360-hardening-fundex-lsposed-dump]]（FunDex/LSPosed）、[[mobile-android-reflection-master-xposed-dex-dump]]、[[mobile-android-assets-dex-magic-naga-repatch-cache-dump]]（assets dex 改 magic 落盘，非内存 dump）。
- **DEX 结构**：[[mobile-android-dex-format-manual-parse]]（DexHeader 各字段偏移）。
- **变体**：直接按 dex magic 搜内存并 dump 整个 `file_size` 即可（不需 ODEX 基址）；用 Frida `Memory.scan` 搜 magic；对 ART 的 oat/odex 用不同结构解析。
- **边界**：仅适用于 Dalvik（4.x）ODEX 结构；需已解密到内存的时机；加固壳若对内存中的 DEX 做进一步混淆（如方法体动态解密）仍需额外处理。

## 检测与防御

- 加固方：DEX 不落盘、运行时解密，内存中加壳/混淆；对调试与内存读取做检测；使用 ART/新版 Android 的 oat 格式提高移植成本。
- 分析方检测面：动态调试 `load`，监控内存中 dex magic 与 DEX 加载；dump 后校验 `file_size`/`checksum` 是否自洽。
- 防御观念：只要运行时 DEX 必须出现在内存中，内存 dump 无法被彻底阻止，只能提高定位与重建成本。
