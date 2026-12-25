---
id: mobile-android-apk-static-multi-location-hidden-data-hunt
title: APK 静态多位置排查隐藏数据：Manifest 组件名、resources.arsc 字符串、布局属性、res/raw 与 native so
type: scenario
domain: mobile
path: mobile/android
technique: apk-static-multi-location-hidden-data-hunt
tags:
- android
- apk
- reverse
- static-analysis
- apktool
- ida
- native
- resources
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1114
  verified_at: '2026-12-13T03:50:13+08:00'
  notes: 已对照原文与图04/07/09/11/13核对：AndroidManifest中MainActivity与自定义Homo activity、resources.arsc还原strings.xml中flag2、activity_main.xml中visibility=gone的TextView text=flag3:90007、res/raw/flag4.txt、libx86_64 so中JNI strcpy常量flag5，五处静态位置与卡片一致；与既有entry-layout-resource-locate卡互补非重复；标题别名正文无比赛名
url: /docs/mobile/android/mobile-android-apk-static-multi-location-hidden-data-hunt/
draft: false
kb_aliases:
- APK 多位置找 flag
- APK 隐藏信息定位
- resources.arsc 字符串表
- AndroidManifest activity 名藏数据
- res/raw 明文文件
- native so 字符串提取
- apktool 反编译
---

## 一句话结论

APK 里的隐藏数据/flag 常被拆到多个静态位置：`AndroidManifest.xml` 的组件名（自定义 Activity 类名）、`resources.arsc` 反编译出的 `res/values/strings.xml` 字符串、`res/layout/*.xml` 控件属性（如隐藏 TextView 的 `android:text`）、`res/raw/` 下的明文文件、以及 `lib/<abi>/*.so` 原生库里的硬编码字符串；用 `apktool d` 解开后按这五处逐一排查，可快速收齐分段线索，native 部分再把 .so 丢进 IDA 看 JNI 函数。

## 原理

- **APK 本质是 zip**：`apktool d`/jadx 解包后，DEX、资源、清单与原生的 so 全部可见；隐藏数据不一定要经过加密或代码逻辑，直接以字符串/文件名形式存在这些位置即可被静态读取。
- **Manifest 的组件名可以是数据**：`<activity android:name="...">` 的自定义类名本身可承载提示或片段（如以包名后的类名传递线索），攻击者/解题者枚举所有 activity 而不只是 launcher 入口即可发现。
- **resources.arsc 是编译后的资源索引**：字符串资源编译进 `resources.arsc`，反编译后还原为 `res/values/strings.xml` 中的 `<string name="...">`；未在布局/代码引用、看似无用的字符串资源常是藏点。
- **布局属性藏数据**：`res/layout/*.xml` 是纯文本 XML，控件的 `android:text`、`android:hint`、`android:contentDescription` 等属性即使控件 `visibility="gone"` 也保留在文件里，`strings` 或直接读 XML 即可看到。
- **res/raw 原样打包**：`res/raw/` 下文件按原名进入 APK（本例为 `res/raw/flag4.txt`），不需要任何代码即可读取；同理 `assets/` 也常藏文件。
- **native 库硬编码**：`lib/<abi>/libxxx.so` 被 apktool 解出后是标准 ELF，JNI 导出函数（`Java_<包名>_<类名>_<方法名>`）里的字符串常量、strcpy 参数可直接用 IDA/strings 读出；数据不由 Java 层生成，静态 DEX 搜索会漏掉。

## 触发条件

- 拿到可解包的 APK（未加固，或已脱壳），需要静态收集分段线索/隐藏数据。
- 清单明文、资源未加密，native 库未做字符串加密或仅简单混淆。
- 分析者有 apktool/jadx/IDA 之一，能按文件类型逐个检查。

## 利用步骤

1. `apktool d target.apk -o out/` 解包，得到 `AndroidManifest.xml`（apktool 已反编译为文本）、`res/`、`resources.arsc`、`classes*.dex`、`lib/`。
2. 读 Manifest：列出所有 `<activity>`/`<service>`/`<receiver>`/`<provider>` 的 `android:name`，除 `MAIN`/`LAUNCHER` 入口外，自定义的非导出组件名也可能直接承载线索；对可疑 Activity 用 jadx 打开其代码。
3. 查资源字符串：在 `out/res/values/strings.xml`（由 `resources.arsc` 还原）中搜索 `flag`/`key`/可疑命名，注意未被布局引用的 `<string>`。
4. 查布局：遍历 `out/res/layout/*.xml`，搜索 `android:text=`、`android:hint=` 等属性，特别是 `visibility="gone"` 或尺寸为 0 的隐藏控件。
5. 查 `out/res/raw/` 与 `out/assets/`：直接列出并读取其中的 txt/json/bin 等文件。
6. 查 native：从 `out/lib/<abi>/` 取 `lib*.so` 丢进 IDA，按 JNI 命名 `Java_包名_类名_方法名` 找导出函数，读函数内 strcpy/字符串常量；也可先 `strings libxxx.so` 快速筛。
7. 汇总各位置片段，按清单/资源/布局/raw/native 的线索拼接并用题目校验逻辑复核。

## PoC

```bash
apktool d target.apk -o out/

# 1) 清单中的组件类名
grep -o 'android:name="[^"]*"' out/AndroidManifest.xml | sort -u

# 2) 资源字符串
grep -iE 'flag|key|secret' out/res/values/strings.xml

# 3) 布局属性（含隐藏控件）
grep -rn 'android:text=' out/res/layout/ | grep -iE 'flag|key'

# 4) raw 与 assets
find out/res/raw out/assets -type f 2>/dev/null

# 5) native 库
strings out/lib/*/*.so | grep -iE 'flag|key|strcpy 附近线索'
```

```text
# 案例（脱敏）：自定义 Activity 名、strings.xml 中的 flag2、activity_main.xml 中
# visibility=gone 的 TextView android:text、res/raw/flag4.txt、.so 中 JNI 函数的
# strcpy 常量，分别给出同一题目的五段线索。
```

## 变体与关联

- 入口与界面定位链（Manifest launcher → onCreate → setContentView → onClick）见 [[mobile-android-apk-static-entry-layout-resource-locate]]；本卡关注的是“数据藏在哪些位置”的排查面，二者互补。
- 多组件分段校验（Provider/广播/deep link 运行时生成片段）见 [[ctf-reverse-android-multicomponent-fragment-chain-native-verify]]；本卡为纯静态位置排查，无需运行组件。
- 变体：`assets/`、`META-INF/`、so 的 `.rodata`、dex 字符串池、`res/xml` 配置同样是常见藏点；数据可再做 Base64/XOR，需结合编码识别。
- 边界：APK 加固后 `classes.dex` 只有壳，需先脱壳；资源混淆（如 AndResGuard）会改名 `res/**`，需按资源 ID 反查；native 字符串加密需动态脱密。

## 检测与防御

- 防御（开发侧）：不要把密钥/口令/敏感数据硬编码在 APK 的清单、资源、布局、raw 或 native 字符串中；客户端数据一律视为可被读取，关键校验与机密放服务端。
- 防御：对必须客户端保存的数据做加密与完整性校验，使用资源混淆与字符串加密，提高静态提取成本。
- 检测（审计侧）：发布前扫描 APK 的 Manifest 组件名、`res/values`、布局属性、`res/raw`/`assets` 与 so 字符串，排查敏感信息与调试残留。
