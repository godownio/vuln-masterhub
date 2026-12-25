---
id: mobile-android-lockscreen-ransomware-manual-cleanup-static-password
title: Android 设备管理器锁屏勒索样本手动查杀：定位 /data/app 样本并用 jd-gui 从密码生成函数反推解锁密码（序号 + 固定值 8985），设置-安全-设备管理器取消激活（第二重密码）后卸载
type: scenario
domain: mobile
path: mobile/android
technique: android-lockscreen-ransomware-static-password-manual-cleanup
tags:
- android
- malware
- ransomware
- lockscreen
- device-admin
- manual-cleanup
- reverse-engineering
- jd-gui
- password-derivation
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1518
  verified_at: '2026-12-22T09:04:05+08:00'
  notes: 已对照原文核对：设备管理器锁屏勒索样本行为、/system/app 与 /data/app 提取、jd-gui 反推密码（序号+固定值 8985）、设置-安全-设备管理器取消激活过第二重密码后卸载等步骤均与原文一致；样本 MD5/家族名属原文样本特征，库内同类样本卡已有先例；原文 15 张图均为外链未本地化，细节以正文为准，confidence=low 合理
url: /docs/mobile/android/mobile-android-lockscreen-ransomware-manual-cleanup-static-password/
draft: false
kb_aliases:
- Android 锁屏勒索手动查杀
- Android 设备管理器锁屏病毒查杀
- 取消设备管理器激活 密码
- SimpleLocker 手动清除
- 锁屏样本密码生成函数
- 序号加固定值 解锁密码
---

## 一句话结论

Android 手机中了“锁屏勒索”样本（诱骗用户激活设备管理器防卸载、重置系统密码并在锁屏展示序列号与勒索信息）后，可把已安装的 APK 从 `/system/app` 或 `/data/app` 取出，用 AndroidKiller/jd-gui 反编译，读密码生成函数里的随机数（序号）与固定值（原文样本固定值为 8985），按「序号 + 8985」算出解锁密码；随后进入 设置 → 安全 → 设备管理器 取消该应用的激活（取消时弹出的第二重密码即该密码/固定值 8985），最后卸载恶意 APK 完成手动查杀。

## 原理

- **样本作恶方式（原文概况）**：该 Android 锁屏勒索样本（原文样本名“秒抢红包病毒样本”，家族标注 `a.rogue.SimpleLocker.a`，文件名 `com.h-1.apk`，MD5 `033ae1ba78676130e99acc8d9f853124`，245.38KB）安装后诱骗用户点击激活设备管理器，使自己无法被用户卸载；激活后锁屏，界面上给出序列号和勒索信息，并主动修改用户系统密码。
- **为什么不能直接卸载**：Android 中应用被激活为设备管理员（Device Admin）后，系统不允许常规卸载，必须先取消其设备管理器激活；样本再把“取消激活”做成带第二重密码校验，普通用户不知道密码就无法完成取消激活。
- **为什么能手动查杀**：样本的解锁/取消激活密码不是不可逆加密，而是简单可逆算式——jd-gui 里可直接看到“密码加密的随机数与固定值”。原文给出的解密算法为「序号 + 8985 = 6664503」（示例）；取消激活按钮点击时遇到的第二重密码，按原文输入得到的密码/固定值 8985 即可解锁。知道算式和固定值后就能自行算出密码，取消激活并卸载。
- **样本定位路径**：Android 已安装 APK 有两个目录——`/system/app`（系统 APK）与 `/data/app`（用户安装的 APK），到对应目录按包名/时间定位可疑 APK 后取出反编译。
- **原文列出的恶意组件线索**（该段为粘连文本，细节在原图）：重置密码、添加悬浮窗口、激活 ActivityForResult、窗口信息、添加 View、初始化 Intent、激活设备管理器等权限/组件；另有服务/广播注册（含自启动服务，调用 `com.h.s`）与修改系统密码、密码生成等函数。
- **边界**：原文的代码级细节（密码生成函数源码、服务/广播清单）都在外链截图中，未随文存档到本地，本卡仅依据正文文字；原文未说明锁屏状态下如何进入系统设置；固定值 8985 与「序号 + 固定值」算式是该样本特定的，其它样本需重新反编译。

## 触发条件

- Android 设备安装并运行了锁屏勒索类恶意 APK，用户在弹窗中同意激活其设备管理器，随后设备被锁屏/系统密码被修改。
- 需要手动查杀：手头能拿到该 APK（从 `/data/app`、`/system/app` 取出，或已有样本文件），并有 AndroidKiller、jd-gui 等反编译工具。
- 能进入手机的 设置 → 安全 → 设备管理器 页面（原文未说明如何从锁屏界面进入设置）。
- 样本的密码生成是可逆的简单算式（原文样本为 序号 + 固定值 8985）。
- 仅限自有设备或授权场景下的样本分析与清除。

## 利用步骤

1. **提取样本**：Android 中已安装的 APK 位于 `/system/app`（系统 APK）与 `/data/app`（用户安装的 APK）；到对应目录按包名/特征找到可疑 APK（原文样本文件名为 `com.h-1.apk`）。
2. **查找关键字 / 搜索字符串**：反编译后在样本中搜索特征字符串（原文样本特征含 `用jj戳一下也能解锁哦`，MD5 `033ae1ba78676130e99acc8d9f853124`）。
3. **算密码**：用 jd-gui 查看“密码加密的随机数与固定值”，从密码生成函数计算密码；原文给出的解密算法为「序号 + 8985 = 6664503」（示例）。
4. **进入设置**：进入手机 设置 → 安全 → 设备管理器，点击取消恶意应用的激活勾选。
5. **过第二重密码**：点击取消激活时会要求输入第二重密码，按原文输入得到的密码/固定值 8985 即可解锁。
6. **卸载**：取消设备管理器激活后卸载该恶意 APK（原文最终成功卸载）。

## PoC

无独立 PoC（原文为设备设置操作 + 反编译定位，未给出可执行代码/命令）。原文可直接复现的关键片段：

```text
样本：com.h-1.apk（MD5 033ae1ba78676130e99acc8d9f853124，家族标注 a.rogue.SimpleLocker.a）
特征字符串（Unicode 转义）：用jj戳一下也能解锁哦
密码算法（原文）：序号 + 8985 = 6664503（示例）
取消设备管理器激活的第二重密码：8985
```

## 变体与关联

- 同类 Android 设备管理器锁屏病毒的样本行为分析：[[mobile-android-device-admin-lockscreen-overlay-call-unlock]]（该样本用 resetPassword/lockNow + type=2010 全屏悬浮窗 + 来电号码解锁）；本卡侧重“手动查杀/解锁流程”（静态分析密码生成函数 → 取消设备管理器 → 卸载），场景与目的不同。
- 设备管理器抗撤销/抗卸载的其它手法：[[mobile-android-rotexy-device-admin-poll-revoke-lockscreen]]（轮询 + 撤销时熄屏）、[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]（短信木马设备管理器抗卸载）。
- 解锁/取消激活密码不可静态推导时的其它清除途径（安全模式、ADB 卸载、恢复出厂等）原文未涉及，本卡不作展开。

## 检测与防御

- 检测：AndroidManifest 中出现设备管理器声明（`BIND_DEVICE_ADMIN` + `DEVICE_ADMIN_ENABLED`）并请求重置密码等策略的应用；锁屏界面出现“序列号 + 勒索信息”样式；样本特征 MD5 `033ae1ba78676130e99acc8d9f853124`、字符串 `用jj戳一下也能解锁哦`、`/data/app` 下出现 `com.h-1.apk` 等可疑 APK。
- 防御：不安装来源不明的“抢红包/外挂/破解”类 APK；不随意勾选激活设备管理器；发现可疑立即卸载并修改锁屏密码；企业可用 MDM 限制设备管理员白名单；已中招时可按本卡流程静态推导密码→取消设备管理器激活→卸载。
