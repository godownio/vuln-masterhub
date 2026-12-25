---
id: mobile-android-multidex-merge-dex-static-analysis
title: MultiDex APK 静态反编译只还原首个 dex：dex2jar ≥2.1 / JEB ≥2.2 自动 merge 全部 dex，旧版手工合并 jar 或 smali 瘦身回编
type: scenario
domain: mobile
path: mobile/android
technique: multidex-merge-dex-static-analysis
tags:
- android
- multidex
- dex
- reverse
- dex2jar
- jeb
- smali
- static-analysis
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1543
  verified_at: '2026-12-22T17:09:26+08:00'
  notes: 已对照原文与6张截图核对：DEX 16位索引/65536上限、dex2jar v2.1(52f26c6)与JEB v2.2合并dex、旧版手工合并jar、JEB 1.5 smali瘦身回编流程，以及截图classes.dex 8.0MB/classes2.dex 4.8MB均与原文一致；PoC为按原文思路整理的示意命令，未本机执行；dedup top候选均为加固脱壳dump类，非同链，保留。
url: /docs/mobile/android/mobile-android-multidex-merge-dex-static-analysis/
draft: false
kb_aliases:
- MultiDex 逆向
- 多 dex 合并
- classes2.dex 反编译
- dex2jar multidex
- JEB multidex merge
- smali 瘦身合并
- 分包 APK 静态分析
---

## 一句话结论

APK 含 `classes.dex` + `classes2.dex` 等多个 dex（MultiDex 分包）时，只处理首个 dex 的静态分析工具会丢类、交叉引用失败甚至反编译崩溃；解法是让工具合并全部 dex——dex2jar v2.1 起直接 `d2j-dex2jar.sh app.apk` 把 APK 内所有 dex 转进一个 jar，JEB v2.2 起打开 APK 即自动 merge；旧版则分别转 jar 后解压合并 class 重打包，或用「选小 dex 删依赖库 + 拷入其他 dex 主包 smali」瘦身后回编成单个 dex 再分析。

## 原理

- **为什么会分包**：DEX 文件格式的方法/字段/类索引为 16 位，单个 dex 可引用的方法总数上限 65536；大型 App 库多、方法数超限时，构建阶段把工程拆成主 dex（`classes.dex`）与分包（`classes2.dex`、`classes3.dex`…），运行时按先后顺序加载。
- **为什么会丢类**：静态分析工具默认只读第一个 dex（原文所述 dex2jar v2.1 之前、JEB v1.x 的默认行为），分包里的类和方法不出现；由此导致交叉引用无法解析、反编译失败/崩溃，动态调试下不了断点，hook 时也找不到分包里的类和方法。
- **dex2jar 的解法**：v2.1（提交 52f26c6）起支持 multidex，直接对整个 APK 执行 `d2j-dex2jar.sh <apk>`，全部 dex 合并输出到一个 jar。
- **JEB 的解法**：v2.2 起用 merge 方式把多个 dex 合并反编译，之后交叉引用在 MultiDex APK 上可正常使用。
- **手工 merge 为什么可行**：jar/class 文件没有 65536 方法数限制；把每个 dex 各自转成 jar 后解压出 class 文件，合并到同一目录再打包成 jar，即可得到包含全部类的反编译结果（旧版 dex2jar 的绕法）。
- **smali 瘦身为什么必要**：JEB 1.5 只能回编出 dex，而回编 dex 会再次撞上 65K 方法上限，所以不能简单合并所有 smali；做法是挑一个较小的 dex 做底，删除其中的依赖库/第三方 SDK（原文举例 android support、gson 等），再把其他 dex 中自有主包（通常是与 Manifest 中 Application 或入口 Activity 同路径的包）的 smali 目录拷入合并，回编出单 dex 后拖入工具分析。

## 触发条件

- 目标 APK 的 zip 目录中存在多个 dex（`classes.dex`、`classes2.dex` 等），原文截图示例中两个 dex 分别为 8.0MB 与 4.8MB。
- 使用的静态分析工具版本默认只处理首个 dex，表现为类/方法缺失、交叉引用失败、反编译崩溃。
- 手工 merge 路线需要能对单个 dex 执行转换的 dex2jar 与 zip/jar 工具；smali 瘦身路线需要 apktool 类反汇编/回编工具，且能判断哪些包是自有主包代码。

## 利用步骤

1. 解压 APK 或用 zip 工具查看目录，确认存在 `classes.dex`、`classes2.dex` 等多个 dex。
2. dex2jar v2.1+：直接 `d2j-dex2jar.sh app.apk`，所有 dex 合并进一个 jar，用 JD-GUI 等打开。
3. 旧版 dex2jar：对每个 dex 分别执行 `d2j-dex2jar.sh classesN.dex -o classesN.jar`，把所有 jar 解压出的 class 合并到同一目录，再打包成 jar。
4. JEB v2.2+：直接打开 APK，自动 merge 多个 dex，交叉引用可用。
5. JEB 1.5 等：apktool 反汇编 APK → 取较小 dex 的 smali 目录为底 → 删除其中依赖库/第三方 SDK 的包 → 把其他 dex 中主包路径的 smali 目录拷入 → apktool 回编成单 dex → 拖入 JEB 分析。

## PoC

```bash
# dex2jar >= v2.1：一条命令把 APK 内全部 dex 合并转换到一个 jar
d2j-dex2jar.sh app.apk

# 旧版 dex2jar：逐个 dex 转 jar，解压后合并 class 再重打包
for d in classes.dex classes2.dex classes3.dex; do
  [ -f "$d" ] && d2j-dex2jar.sh "$d" -o "$d.jar"
done
mkdir -p merged
for j in classes*.jar; do (cd merged && unzip -o "../$j"); done
(cd merged && zip -r ../merged-all.jar .)

# JEB 1.5 路线（原文仅描述思路，未给出脚本）
apktool d app.apk -o app
# 在较小 dex 的 smali 目录中删除依赖库/SDK 包（如 support 库、gson），
# 再把其他 dex 的主包 smali 目录拷入合并
apktool b app -o slim.apk
# 从 slim.apk 取出回编后的 classes.dex 拖入 JEB 1.5
```

## 变体与关联

- 版本即分界：dex2jar v2.1 之前 / JEB v2.2 之前需要手工 merge 或瘦身，之后一条命令或自动 merge。
- 加固壳场景：磁盘上的 dex 是壳代码、真实 dex 运行时解密加载，不是 MultiDex 分包，静态合并无意义，需先脱壳/dump，见 [[mobile-android-packer-apkid-frida-dexdump-jadx]]；第一代壳实现见 [[mobile-android-first-gen-dex-packer-attachbasecontext-classloader]]。
- DEX 文件结构手工解析见 [[mobile-android-dex-format-manual-parse]]。
- 动态侧对应问题：Xposed 在分包 dex 里找不到类，见 [[mobile-android-xposed-multidex-application-attach-classloader]]。

## 检测与防御

- 这是逆向分析手法而非攻击漏洞；防御含义是提高静态分析成本：类名/包名混淆、加固加壳、把关键逻辑放 native 或运行时动态加载。
- 分析侧自查点：APK zip 中 dex 数量；Manifest 是否声明 `MultiDexApplication` 或在 `attachBaseContext` 中调用 `MultiDex.install`；反编译结果类缺失时先核对是否 MultiDex。
