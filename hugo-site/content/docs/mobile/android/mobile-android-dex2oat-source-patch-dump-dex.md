---
id: mobile-android-dex2oat-source-patch-dump-dex
title: 加固 APK 脱壳：改 dex2oat 源码在 dex_file 处按加固特征名（jiagu/cache/files/tx_shell/app_dex/nagain）或 dumpall_apk 开关把 DexFile 写盘（<路径>_<长度>_dump_by_<nick>），改名 .dex 交 JEB 分析
type: scenario
domain: mobile
path: mobile/android
technique: dex2oat-source-patch-dump-dex
tags:
- android
- mobile
- unpack
- dex2oat
- dex
- hardening
- reverse
- aosp
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T22:55:35+08:00'
  notes: 已对照原文全文与 19 张截图核对：01.png 的加固提示已匿名化为某加固方案 2.10.6.0；02.png 补丁代码与卡片 PoC 逐项一致（dex_file->GetLocation()、dumpall_apk==1 或 GetLocation 含 jiagu/cache/files/tx_shell/app_dex/nagain、dex_file->Size()、sprintf %s_%d_dump_by_<nick>、open(O_WRONLY|O_CREAT|O_TRUNC,S_IRWXU)、write(dex_file->Begin(),nDexLen)、成功/失败/打开失败三支 LOG），补丁作者昵称与加固品牌已去标识；原文未展开编译/替换 dex2oat 细节，卡片已如实标注边界；03.png 脱壳后类与方法可见。dedup 仅命中自身，related 均为其它脱壳机制（内存 dump、odex 重建、壳 stub 解密等）；原文未给受影响版本，未设 affected_versions；未在本机复现。
url: /docs/mobile/android/mobile-android-dex2oat-source-patch-dump-dex/
draft: false
kb_aliases:
- dex2oat 源码脱壳
- 修改 dex2oat dump dex
- dex2oat 写盘脱壳
- DexFile Begin Size dump
- 加固壳 dex 落盘脱壳
- dumpall_apk
---

## 一句话结论

加固 APK 的原 dex 被壳藏起来、直接反编译只有壳代码；但运行时真实 dex 最终仍要交给 ART 的 `dex2oat` 编译。在 dex2oat 源码处理 `dex_file` 的位置加一段代码——全局开关 `dumpall_apk == 1`，或 `dex_file->GetLocation()` 含 `jiagu`/`cache`/`files`/`tx_shell`/`app_dex`/`nagain` 任一子串时，就把 `dex_file->Begin()` 起 `dex_file->Size()` 字节写到 `<dex路径>_<长度>_dump_by_<nick>`——换成打了补丁的 dex2oat 并触发一次编译，再从落盘文件里拿出真实 dex（改名 `.dex`）交给 JEB，即可看到原始类与方法。

## 原理

- **识别加固**：把 APK 拖进 GDA，工具直接给出加固信息（原文报「加固方式：某加固方案 2.10.6.0，含其统计组件打包」），并提示「当前分析结果为加固代码，如需分析原 APK/DEX 需先对该 APK 进行脱壳处理」。
- **为什么改 dex2oat 能拿到 dex**：加固壳把原 dex 加密/隐藏，运行时再释放；Android 安装/运行流程会把 dex 交给 `dex2oat` 编译成 oat/odex。dex2oat 拿到的是 `DexFile` 对象：`dex_file->Begin()` 是 dex 字节首地址、`Size()` 是长度、`GetLocation()` 是 dex 路径。在 dex2oat 处理 `dex_file` 的位置把这段内存写出来，就等于在编译前 dump 到明文 dex。
- **原文补丁逻辑**（截图 02.png，代码夹在两条「分割线 以下/以上为添加的代码」之间）：
  - **过滤条件**：`dumpall_apk == 1`，或 `dex_name.find(...) != std::string::npos` 命中 `jiagu`、`cache`、`files`、`tx_shell`、`app_dex`、`nagain` 之一。这些是加固壳释放 dex 时常用的目录/文件名片段（其中 `cache`、`files` 是应用数据目录的常见子串，范围较宽）。
  - **输出文件名**：`sprintf(pszDexFileName, "%s_%d_dump_by_<nick>", dex_name.c_str(), nDexLen)`。
  - **写盘**：`open(pszDexFileName, O_WRONLY | O_CREAT | O_TRUNC, S_IRWXU)` 后 `write(fd, (char*)dex_file->Begin(), nDexLen)`，并按成功/失败打 `LOG(INFO)`（`<nick>--> dex2oat::write dex file success-->`）。
- **落盘产物**：文件名带 `_dump_by_<nick>` 后缀、没有 `.dex` 扩展名；去掉/改掉后缀即可用 JEB 打开（截图 03.png：类与方法都恢复出来，原文称脱壳成功）。
- **原文边界**：仅给出补丁片段并把编译/替换细节外链到论坛帖；未展开 dex2oat 如何编译、如何替换、如何触发目标 App 的 dex 编译。

## 触发条件

- 目标 APK 被加固（GDA 等工具提示「分析结果为加固代码」，直接反编译只能看到壳）。
- 能够修改并重新编译 AOSP 的 dex2oat（或拿到可替换的 dex2oat 二进制）。
- 打了补丁的 dex2oat 能在目标 App 的编译流程中执行（原文未给出具体做法）。

## 利用步骤

1. GDA 打开 APK，确认加固提示。
2. 在 dex2oat 源码处理 `dex_file` 处插入补丁（见 PoC）；需要无条件全量 dump 时置 `dumpall_apk = 1`。
3. 编译 dex2oat 并替换（原文未展开）。
4. 触发目标 App 的 dex 编译/运行，观察日志出现 `<nick>--> dex2oat::write dex file success-->`。
5. 在 dex 路径旁找到 `*_dump_by_<nick>` 文件，改名 `.dex`，用 JEB 打开分析。

## PoC

```cpp
// 原文 02.png 补丁（两条「分割线 以下/以上为添加的代码」之间为新增代码）
std::string dex_name = dex_file->GetLocation();
LOG(INFO) << "<nick>--> dex2oat::dex_file name-->" << dex_name;

LOG(INFO) << "the dumpall_apk value:" << dumpall_apk;

if (dumpall_apk == 1 ||
    dex_name.find("jiagu") != std::string::npos ||
    dex_name.find("cache") != std::string::npos ||
    dex_name.find("files") != std::string::npos ||
    dex_name.find("tx_shell") != std::string::npos ||
    dex_name.find("app_dex") != std::string::npos ||
    dex_name.find("nagain") != std::string::npos) {

    int nDexLen = dex_file->Size();
    char pszDexFileName[260] = {0};
    sprintf(pszDexFileName, "%s_%d_dump_by_<nick>", dex_name.c_str(), nDexLen);

    int fd = open(pszDexFileName, O_WRONLY | O_CREAT | O_TRUNC, S_IRWXU);
    if (fd > 0) {
        if (write(fd, (char*)dex_file->Begin(), nDexLen) <= 0) {
            LOG(INFO) << "<nick>--> dex2oat::write dex file failed-->" << pszDexFileName;
        } else {
            LOG(INFO) << "<nick>--> dex2oat::write dex file success-->" << pszDexFileName;
        }
        close(fd);
    } else {
        LOG(INFO) << "<nick>--> dex2oat::open dex file failed-->" << pszDexFileName;
    }
}
```

（原文后缀与日志前缀为补丁作者昵称，卡内以 `<nick>` 代替；`dumpall_apk` 为原文新增的全局开关变量。）

## 变体与关联

- **其他脱壳路线**：Frida 内存 dump（[[mobile-android-packer-apkid-frida-dexdump-jadx]]、[[mobile-android-frida-defineclass-hook-dex-memory-dump]]）、类加载器 dump（[[mobile-android-first-gen-dex-packer-attachbasecontext-classloader]]）、LSPosed/FunDex（[[mobile-android-360-hardening-fundex-lsposed-dump]]）、Dalvik odex 内存重建（[[mobile-android-odex-memory-dump-dex-reconstruct]]）。
- **变体**：把过滤串换成目标壳的特征路径；`dumpall_apk = 1` 时不过滤、所有 dex 都写盘（可能混入无关 dex）。
- **边界**：要求能自编/替换 dex2oat；只在 dex2oat 真的见到明文 dex 时有效（纯内存加载、不走 dex2oat 的壳不适用）。

## 检测与防御

- **检测**：设备上 dex2oat 二进制与原厂哈希/签名不一致；logcat 或 dex2oat 日志出现 `dex2oat::write dex file`；dex/oat 目录旁出现 `*_dump_by_*` 文件。
- **防御（壳/系统侧）**：加固壳做 dex2oat/系统分区完整性校验与反调试；启用 verified boot 防 `/system` 篡改；监控应用数据目录的可疑新文件。
