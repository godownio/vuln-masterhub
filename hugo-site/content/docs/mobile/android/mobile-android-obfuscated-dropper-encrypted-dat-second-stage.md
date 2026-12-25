---
id: mobile-android-obfuscated-dropper-encrypted-dat-second-stage
title: Android 木马两阶段投放：服务端代码混淆的 dropper 运行时解密并启动加密 DAT 第二阶段载荷，增加静态查杀与分析难度
type: scenario
domain: mobile
path: mobile/android
technique: android-obfuscated-dropper-encrypted-dat-two-stage
tags:
- android
- malware
- banker
- dropper
- obfuscation
- encrypted-payload
- two-stage
- anti-analysis
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:49:28+08:00'
  notes: 已对照原文核对：第一部分为服务端混淆的 dropper（Fyec.az 依据），解密混淆代码并启动第二部分；第二部分为加密 DAT 文件，解密后为可读主功能代码。原文未给算法/密钥/加载方式，卡片已如实标注边界。未验证点：未接触样本。
url: /docs/mobile/android/mobile-android-obfuscated-dropper-encrypted-dat-second-stage/
draft: false
kb_aliases:
- Android 两阶段木马
- 混淆 dropper
- 加密 DAT 载荷
- 服务端代码混淆
- Android dropper 第二阶段
- 多阶段载荷加载
---

## 一句话结论

该 Android 银行木马（Trojan-Banker.AndroidOS.Faketoken 新变种样本，MD5 CF401E5D21DE36FF583B416FA06231D5）采用两段式结构：第一阶段是代码在服务端做过混淆的 dropper（原文按其 dropper 家族标为 Trojan-Banker.AndroidOS.Fyec.az），运行时对自身混淆代码解密并启动第二阶段；第二阶段是一个 `.DAT` 扩展名的加密文件，承载木马主要功能，解密后才能看到可读代码——分析者要先还原 dropper 的解密例程，再解开 DAT 才能拿到完整逻辑。

## 原理

- **为什么分两段**：把主要恶意功能从 APK 主体剥离成加密的 `.DAT` 载荷，APK 只留一个 dropper。安全软件静态扫到的是混淆后的 dropper 与密文载荷，看不到真实逻辑，难以用特征/语义查杀；原文称代码混淆通常在服务端完成，样本里没有可直接还原的明文代码。
- **第一阶段是混淆的 dropper**：原文描述第一部分是"使用了代码混淆技术处理后的 dropper"（依据：Trojan-Banker.AndroidOS.Fyec.az），乍看可读性很差。该段代码的职责是"对混淆的代码进行解密操作并启动恶意软件的第二部分"——运行时把被混淆的自身/下一段代码解出来再拉起第二阶段。
- **第二阶段是加密的 DAT 文件**：第二部分是一个带 DAT 扩展名的文件，里面是恶意软件的主要功能；原文截图说明其数据是加密的，解密后才能得到"相当清晰的代码"。
- **分析路径**：原文的同事针对该混淆代码编写了解密脚本/程序，对混淆代码解密后拿到 dropper 明文逻辑；再按同样方式解密 DAT，才能分析木马的完整能力（监控应用与通话、覆盖钓鱼、短信拦截等）。
- **成立前提/边界**：dropper 必须自带解密逻辑与所需密钥/参数，第二阶段需以文件或内存方式被加载（原文未给出加密算法、密钥位置、DAT 的存放/加载方式及 dropper 的混淆类型）。

## 触发条件

- 受害者运行该样本（dropper 为入口）。
- 运行环境允许 dropper 完成解密并加载/启动第二阶段（原文未给实现细节）。
- 分析场景：分析者需同时拿到 dropper 与 DAT 载荷，并按 dropper 的解密逻辑处理，才能还原主功能代码。

## 利用步骤

（按原文的样本结构还原）

1. 攻击者在服务端对第一阶段 dropper 代码做混淆处理后生成投递样本。
2. 把加密后的主要功能写成 `.DAT` 文件，随样本或通过下载/释放方式带到设备。
3. 受害者运行 dropper → dropper 解密自身混淆代码并启动第二阶段。
4. 第二阶段解密 DAT 得到主功能代码并执行木马功能。
5. 分析者：先定位 dropper 的解密函数还原其代码，再按同逻辑解密 DAT 得到明文代码。

## PoC

无 PoC：原文为样本结构描述，未给出混淆/加密算法、密钥或样本代码；所附截图未随文提供。

## 变体与关联

- 其它 Android 两阶段/加密载荷样本卡：[[mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription]]（midi→png 两阶段 Dex + DES 加密 C2）、[[mobile-android-apk-assets-encrypted-payload-zlib-aes-extract]]（assets 加密载荷的 zlib/AES 离线提取）。
- 混淆/去混淆：[[mobile-android-apk-xor-string-batch-deobfuscation]]（字符串批量去混淆）。
- 本样本第二阶段的能力：覆盖钓鱼见 [[mobile-android-banker-overlay-fake-ui-card-binding-apps]]；指定号码通话录音见 [[mobile-android-specific-number-call-recording-post-call-exfil]]。

## 检测与防御

- 检测：APK 内只有少量混淆代码、运行时才释放/解密第二个文件（`.dat`/无扩展名等）；运行期出现解密例程、动态加载（DexClassLoader/反射）与落地文件；静态扫描看不到业务逻辑、熵异常高的数据文件；沙箱行为与静态特征不匹配。
- 防御：应用商店/终端安全软件结合动态行为检测（运行期落盘与动态加载监控）；对高风险来源安装包沙箱运行；及时更新查杀规则；分析侧可用同类样本的解密例程批量还原 DAT。
